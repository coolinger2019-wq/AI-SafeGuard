//! 应用自更新：签名清单 + 后台静默检查/下载 + 持久化待安装缓存。
//!
//! 设计参考 Argus 的更新管线（检查与安装解耦、缓存跨重启、验签后再运行）：
//! - **签名清单** `aisafeguard-update.json` + `.sig`：清单包含版本、tag 与
//!   Linux/Windows 两个产物的文件名/sha256/大小；ECDSA P-256 签名与版本绑定，
//!   镜像只能拒绝/延迟更新，不能篡改或降级（客户端只接受版本高于当前且验签通过）。
//! - **检查**：Gitee 优先（国内直连稳）、GitHub 兜底；每个源先直连再环境代理。
//! - **下载与缓存**：产物先写 `.part`，校验 size + sha256 后原子落到
//!   `%LOCALAPPDATA%\\aisafeguard\\updates`（Linux 为 XDG data 目录），并写
//!   `pending.json`。缓存跨重启存在，启动/安装前都重新校验；已安装版本对应的
//!   旧缓存自动清理。
//! - **后台**：Windows GUI 启动约 60 秒后检查一次，之后每日一次；失败 6 小时
//!   重试；发现新版本自动后台下载，就绪后提示。安装仍由用户点击触发（一次 UAC），
//!   与服务停止/备份/替换/重启 + 失败回滚解耦。
//! - **Linux**：headless 无安装器，共用同一清单/缓存核心，通过
//!   `aisafeguard self-update` 在 CLI 中原子替换 `/usr/local/bin/aisafeguard`
//!   并重启 systemd 服务（失败回滚）。不在 systemd 服务进程内自重启，避免被
//!   自身 cgroup 停止误杀。
//!
//! 退出码/错误：签名缺失、校验不符、版本不符均为硬失败；不复用旧版无清单路径。

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::mpsc;
#[cfg(windows)]
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MANIFEST_NAME: &str = "aisafeguard-update.json";
#[cfg(any(target_os = "linux", test))]
const LINUX_ASSET: &str = "aisafeguard";
#[cfg(any(windows, test))]
const WINDOWS_ASSET: &str = "aisafeguard-windows-x64.zip";

const GITEE_API_LATEST: &str =
    "https://gitee.com/api/v5/repos/coolinger/ai-safe-guard/releases/latest";
const GITEE_DOWNLOAD: &str = "https://gitee.com/coolinger/ai-safe-guard/releases/download";
const GITHUB_LATEST_DOWNLOAD: &str =
    "https://github.com/coolinger2019-wq/AI-SafeGuard/releases/latest/download";
const GITHUB_TAG_DOWNLOAD: &str =
    "https://github.com/coolinger2019-wq/AI-SafeGuard/releases/download";

const MANIFEST_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_SIG_BYTES: usize = 1024;

#[cfg(windows)]
const FIRST_CHECK: Duration = Duration::from_secs(60);
#[cfg(windows)]
const CHECK_EVERY: Duration = Duration::from_secs(24 * 3600);
#[cfg(windows)]
const RETRY_AFTER: Duration = Duration::from_secs(6 * 3600);
const PENDING_FILE: &str = "pending.json";
const MANIFEST_FILE: &str = MANIFEST_NAME;
const SIG_FILE: &str = "aisafeguard-update.json.sig";

/// 发布签名公钥：ECDSA P-256 非压缩点（04||X||Y，130 hex），由
/// `aisafeguard gen-signing-key` 生成，随二进制分发（流程见 docs/RELEASE.md）。
const SIGNING_PUBKEY_HEX: &str = "049251dd540b62a828fc720403da48fee715c4e44e5e8ac57709d49aefd8b40612596d3ffd71157bf8e99fba24d6d578c374070088b72253e5af98e8e44a3f7658";

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// 解析 "v0.8.2" / "0.8.2" / "0.8.2-pre" → (0,8,2)；解析失败返回 None。
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let core = s.trim().trim_start_matches(['v', 'V']);
    let core = core.split(['-', '+']).next()?;
    let mut it = core.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    let patch = it.next()?.parse().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(c), Some(cur)) => c > cur,
        _ => false,
    }
}

// ---------- 签名清单 ----------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Artifact {
    pub file: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateManifest {
    pub schema: u32,
    pub version: String,
    pub tag: String,
    #[serde(default)]
    pub linux: Option<Artifact>,
    #[serde(default)]
    pub windows: Option<Artifact>,
}

fn platform_artifact(manifest: &UpdateManifest) -> Result<Artifact> {
    #[cfg(windows)]
    let (expected, artifact) = (WINDOWS_ASSET, manifest.windows.as_ref());
    #[cfg(target_os = "linux")]
    let (expected, artifact) = (LINUX_ASSET, manifest.linux.as_ref());
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = manifest;
        bail!("当前平台不支持应用内更新");
    }
    #[cfg(any(windows, target_os = "linux"))]
    {
        let art = artifact
            .cloned()
            .ok_or_else(|| anyhow!("更新清单缺少当前平台（{expected}）产物"))?;
        if art.file != expected {
            bail!("更新清单产物名不符：期望 {expected}，实际 {}", art.file);
        }
        if art.sha256.len() != 64 || !art.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("更新清单 sha256 非法");
        }
        if art.size == 0 {
            bail!("更新清单产物大小非法（0 字节）");
        }
        Ok(art)
    }
}

fn validate_manifest(manifest: &UpdateManifest) -> Result<()> {
    if manifest.schema != 1 {
        bail!("不支持的更新清单 schema：{}", manifest.schema);
    }
    if parse_version(&manifest.version).is_none() {
        bail!("更新清单版本号非法：{}", manifest.version);
    }
    if manifest.tag != format!("v{}", manifest.version) {
        bail!(
            "更新清单 tag/version 不一致：tag={} version={}",
            manifest.tag,
            manifest.version
        );
    }
    let _ = platform_artifact(manifest)?;
    Ok(())
}

/// 验签（对清单原始字节）→ 解析 → 校验 schema/版本/平台产物。
/// 客户端固定使用嵌入公钥；测试用显式公钥参数走同一条路径。
fn verify_manifest_with_key(pub_hex: &str, bytes: &[u8], sig_hex: &str) -> Result<UpdateManifest> {
    crate::signing::verify_signature(pub_hex, bytes, sig_hex.trim())
        .map_err(|e| anyhow!("更新清单签名验证失败：{e}"))?;
    let manifest: UpdateManifest =
        serde_json::from_slice(bytes).context("更新清单 JSON 解析失败")?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

fn verify_embedded_manifest(bytes: &[u8], sig_hex: &str) -> Result<UpdateManifest> {
    verify_manifest_with_key(SIGNING_PUBKEY_HEX, bytes, sig_hex)
}

// ---------- HTTP 源 ----------

fn build_client(no_proxy: bool) -> Result<reqwest::blocking::Client> {
    let mut b = reqwest::blocking::Client::builder()
        .user_agent(format!("aisafeguard-updater/{}", current_version()))
        .connect_timeout(Duration::from_secs(15))
        .timeout(DOWNLOAD_TIMEOUT);
    if no_proxy {
        b = b.no_proxy();
    }
    b.build().context("构建更新 HTTP 客户端失败")
}

fn read_limited(mut resp: reqwest::blocking::Response, max: usize) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max as u64
    {
        bail!("响应过大（{len} 字节，上限 {max}）");
    }
    let mut buf = Vec::new();
    resp.by_ref()
        .take(max as u64 + 1)
        .read_to_end(&mut buf)
        .context("读取响应失败")?;
    if buf.len() > max {
        bail!("响应超过上限（{max} 字节）");
    }
    Ok(buf)
}

fn http_get_bytes(
    client: &reqwest::blocking::Client,
    url: &str,
    timeout: Duration,
    max: usize,
) -> Result<Vec<u8>> {
    let resp = client
        .get(url)
        .timeout(timeout)
        .send()
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("GET {url} 失败"))?;
    read_limited(resp, max).with_context(|| format!("读取 {url} 失败"))
}

fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 64
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn resolve_gitee_tag(clients: &[&reqwest::blocking::Client]) -> Result<String> {
    let mut last_err = None;
    for client in clients {
        match http_get_bytes(
            client,
            GITEE_API_LATEST,
            MANIFEST_TIMEOUT,
            MAX_MANIFEST_BYTES,
        ) {
            Ok(raw) => match serde_json::from_slice::<serde_json::Value>(&raw) {
                Ok(v) => {
                    let tag = v
                        .get("tag_name")
                        .and_then(|t| t.as_str())
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    if valid_tag(&tag) {
                        return Ok(tag);
                    }
                    last_err = Some(anyhow!("Gitee latest tag 非法：{tag:?}"));
                }
                Err(e) => last_err = Some(anyhow!("Gitee API JSON 解析失败：{e}")),
            },
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("Gitee API 不可达")))
}

fn fetch_manifest_from_base(
    client: &reqwest::blocking::Client,
    base: &str,
) -> Result<(UpdateManifest, Vec<u8>, String)> {
    let manifest_url = format!("{base}/{MANIFEST_NAME}");
    let sig_url = format!("{manifest_url}.sig");
    let bytes = http_get_bytes(client, &manifest_url, MANIFEST_TIMEOUT, MAX_MANIFEST_BYTES)
        .context("下载更新清单失败")?;
    let sig_bytes = http_get_bytes(client, &sig_url, MANIFEST_TIMEOUT, MAX_SIG_BYTES)
        .context("下载更新清单签名失败")?;
    let sig = String::from_utf8(sig_bytes)
        .context("更新清单签名不是 UTF-8")?
        .trim()
        .to_string();
    let manifest = verify_embedded_manifest(&bytes, &sig)?;
    Ok((manifest, bytes, sig))
}

fn download_bases(tag: &str, prefer_github: bool) -> Vec<String> {
    let gitee = format!("{GITEE_DOWNLOAD}/{tag}");
    let github = format!("{GITHUB_TAG_DOWNLOAD}/{tag}");
    if prefer_github {
        vec![github, gitee]
    } else {
        vec![gitee, github]
    }
}

#[derive(Debug, Clone)]
struct UpdateCandidate {
    manifest: UpdateManifest,
    manifest_bytes: Vec<u8>,
    manifest_sig: String,
    source: String,
    bases: Vec<String>,
}

fn requested_source() -> String {
    std::env::var("AISAFEGUARD_UPDATE_SOURCE")
        .unwrap_or_else(|_| "auto".into())
        .to_ascii_lowercase()
}

/// 扫描所有可用源，返回最高版本的、签名有效且高于当前版本的候选。
/// 任一源返回有效但旧的清单 → 仍继续扫描其他源（Gitee 可能滞后于 GitHub）。
fn check_update() -> Result<Option<UpdateCandidate>> {
    let direct = build_client(true).ok();
    let proxied = build_client(false).ok();
    let mut clients: Vec<&reqwest::blocking::Client> = Vec::new();
    if let Some(c) = &direct {
        clients.push(c);
    }
    if let Some(c) = &proxied {
        clients.push(c);
    }
    if clients.is_empty() {
        bail!("无法构建更新 HTTP 客户端");
    }

    let src = requested_source();
    let want_gitee = src != "github";
    let want_github = src != "gitee";
    let mut best: Option<UpdateCandidate> = None;
    let mut valid_seen = false;
    let mut errors: Vec<String> = Vec::new();

    if want_gitee {
        match resolve_gitee_tag(&clients) {
            Ok(tag) => {
                let base = format!("{GITEE_DOWNLOAD}/{tag}");
                for client in &clients {
                    match fetch_manifest_from_base(client, &base) {
                        Ok((manifest, bytes, sig)) => {
                            valid_seen = true;
                            if is_newer(&manifest.version, current_version()) {
                                let bases = download_bases(&manifest.tag, false);
                                let take = best
                                    .as_ref()
                                    .map(|b| is_newer(&manifest.version, &b.manifest.version))
                                    .unwrap_or(true);
                                if take {
                                    best = Some(UpdateCandidate {
                                        manifest,
                                        manifest_bytes: bytes,
                                        manifest_sig: sig,
                                        source: "Gitee".into(),
                                        bases,
                                    });
                                }
                            }
                            break;
                        }
                        Err(e) => errors.push(format!("Gitee: {e}")),
                    }
                }
            }
            Err(e) => errors.push(format!("Gitee: {e}")),
        }
    }
    if want_github {
        let base = GITHUB_LATEST_DOWNLOAD.to_string();
        // GitHub 优先环境代理（国内常需要），再直连兜底。
        let mut order: Vec<&reqwest::blocking::Client> = Vec::new();
        if let Some(c) = &proxied {
            order.push(c);
        }
        if let Some(c) = &direct {
            order.push(c);
        }
        for client in order {
            match fetch_manifest_from_base(client, &base) {
                Ok((manifest, bytes, sig)) => {
                    valid_seen = true;
                    if is_newer(&manifest.version, current_version()) {
                        let bases = download_bases(&manifest.tag, true);
                        let take = best
                            .as_ref()
                            .map(|b| is_newer(&manifest.version, &b.manifest.version))
                            .unwrap_or(true);
                        if take {
                            best = Some(UpdateCandidate {
                                manifest,
                                manifest_bytes: bytes,
                                manifest_sig: sig,
                                source: "GitHub".into(),
                                bases,
                            });
                        }
                    }
                    break;
                }
                Err(e) => errors.push(format!("GitHub: {e}")),
            }
        }
    }

    if let Some(c) = best {
        return Ok(Some(c));
    }
    if valid_seen {
        return Ok(None);
    }
    bail!("检查更新失败：{}", errors.join("; "));
}

// ---------- 持久化缓存 ----------

#[derive(Debug, Clone)]
pub struct CachedUpdate {
    pub version: String,
    pub artifact: PathBuf,
    pub sha256: String,
    pub cache_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Pending {
    version: String,
    tag: String,
    file: String,
    sha256: String,
    size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(windows)]
pub enum UpdatePhase {
    Idle,
    Checking,
    UpToDate,
    Downloading,
    Ready,
    Error,
}

#[derive(Debug, Clone)]
#[cfg(windows)]
pub struct UpdateStatus {
    pub phase: UpdatePhase,
    pub latest: Option<String>,
    pub progress: Option<u8>,
    pub message: Option<String>,
    pub checked_at: Option<i64>,
    pub cached: Option<CachedUpdate>,
}

#[cfg(windows)]
impl Default for UpdateStatus {
    fn default() -> Self {
        Self {
            phase: UpdatePhase::Idle,
            latest: None,
            progress: None,
            message: None,
            checked_at: None,
            cached: None,
        }
    }
}

pub fn cache_dir() -> PathBuf {
    if let Ok(p) = std::env::var("AISAFEGUARD_UPDATE_DIR")
        && !p.trim().is_empty()
    {
        return PathBuf::from(p);
    }
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("aisafeguard")
        .join("updates")
}

fn write_bytes(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, data).with_context(|| format!("写入 {} 失败", tmp.display()))?;
    replace_file(&tmp, path)
}

fn replace_file(tmp: &Path, dest: &Path) -> Result<()> {
    // Windows std::fs::rename 不保证覆盖既有文件：先移除再原子改名。
    if dest.exists() {
        let _ = fs::remove_file(dest);
    }
    fs::rename(tmp, dest).with_context(|| format!("替换 {} 失败", dest.display()))
}

fn sha256_hex(path: &Path) -> Result<String> {
    let data = fs::read(path).with_context(|| format!("读取 {} 失败", path.display()))?;
    let mut h = Sha256::new();
    h.update(&data);
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn read_manifest_file(dir: &Path) -> Result<Option<(Vec<u8>, String)>> {
    let manifest = match fs::read(dir.join(MANIFEST_FILE)) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("读取更新缓存清单失败: {dir:?}")),
    };
    let sig = fs::read_to_string(dir.join(SIG_FILE)).context("读取更新缓存签名失败")?;
    Ok(Some((manifest, sig.trim().to_string())))
}

/// 校验目录内的清单签名、pending 记录与产物；不比较当前版本。
/// 测试用显式公钥走同一路径。
fn verified_cache_at(dir: &Path, pub_hex: &str) -> Result<Option<CachedUpdate>> {
    let Some((manifest_bytes, sig)) = read_manifest_file(dir)? else {
        return Ok(None);
    };
    let manifest = verify_manifest_with_key(pub_hex, &manifest_bytes, &sig)?;
    let got = platform_artifact(&manifest)?;
    let pending: Pending = match fs::read(dir.join(PENDING_FILE)) {
        Ok(v) => serde_json::from_slice(&v).context("更新缓存 pending.json 解析失败")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("读取更新缓存 pending.json 失败"),
    };
    if pending.version != manifest.version
        || pending.tag != manifest.tag
        || pending.file != got.file
        || pending.sha256 != got.sha256
        || pending.size != got.size
    {
        bail!("更新缓存 pending 与已签名清单不一致");
    }
    let artifact = dir.join(&got.file);
    let meta = fs::metadata(&artifact)
        .with_context(|| format!("更新缓存产物缺失: {}", artifact.display()))?;
    if meta.len() != got.size {
        bail!(
            "更新缓存产物大小不符：期望 {}，实际 {}",
            got.size,
            meta.len()
        );
    }
    let actual = sha256_hex(&artifact)?;
    if actual != got.sha256.to_ascii_lowercase() {
        bail!(
            "更新缓存产物 sha256 不符：期望 {}，实际 {actual}",
            got.sha256
        );
    }
    Ok(Some(CachedUpdate {
        version: manifest.version,
        artifact,
        sha256: got.sha256,
        cache_dir: dir.to_path_buf(),
    }))
}

#[cfg(windows)]
fn cached_update_at(dir: &Path) -> Option<CachedUpdate> {
    match verified_cache_at(dir, SIGNING_PUBKEY_HEX) {
        Ok(Some(c)) if is_newer(&c.version, current_version()) => Some(c),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!("更新缓存校验失败，清理后重新检查：{e}");
            let _ = fs::remove_dir_all(dir);
            None
        }
    }
}

#[cfg(windows)]
fn cleanup_obsolete_cache() {
    let dir = cache_dir();
    if let Ok(Some(c)) = verified_cache_at(&dir, SIGNING_PUBKEY_HEX) {
        if !is_newer(&c.version, current_version()) {
            let _ = fs::remove_dir_all(&dir);
        }
    } else if dir.exists() && read_manifest_file(&dir).ok().flatten().is_none() {
        // 无清单的空/半截目录：可安全清理
        let _ = fs::remove_dir_all(&dir);
    }
}

fn cached_for_candidate(cand: &UpdateCandidate) -> Option<CachedUpdate> {
    let dir = cache_dir();
    match verified_cache_at(&dir, SIGNING_PUBKEY_HEX) {
        Ok(Some(c)) => {
            let art = platform_artifact(&cand.manifest).ok()?;
            if c.version == cand.manifest.version && c.sha256.eq_ignore_ascii_case(&art.sha256) {
                Some(c)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn download_to(
    client: &reqwest::blocking::Client,
    url: &str,
    dest: &Path,
    expected_total: u64,
    progress: &dyn Fn(u8),
) -> Result<()> {
    let mut resp = client
        .get(url)
        .timeout(DOWNLOAD_TIMEOUT)
        .send()
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("下载 {url} 失败"))?;
    let mut file = std::io::BufWriter::new(
        fs::File::create(dest).with_context(|| format!("创建 {} 失败", dest.display()))?,
    );
    let mut received: u64 = 0;
    let mut last_percent: Option<u8> = None;
    let mut buf = [0u8; 65536];
    loop {
        let n = resp.read(&mut buf).context("下载中断")?;
        if n == 0 {
            break;
        }
        received += n as u64;
        if expected_total > 0 && received > expected_total {
            bail!("下载内容超出清单大小（{} > {expected_total}）", received);
        }
        file.write_all(&buf[..n])?;
        if expected_total > 0 {
            let p = received
                .min(expected_total)
                .saturating_mul(100)
                .checked_div(expected_total)
                .unwrap_or(100) as u8;
            if last_percent != Some(p) {
                last_percent = Some(p);
                progress(p);
            }
        }
    }
    file.flush()?;
    Ok(())
}

fn download_update(cand: &UpdateCandidate, progress: &dyn Fn(u8)) -> Result<CachedUpdate> {
    let art = platform_artifact(&cand.manifest)?;
    let dir = cache_dir();
    fs::create_dir_all(&dir).with_context(|| format!("创建更新目录失败: {dir:?}"))?;

    // 先落签名清单（产物/pending 后落；不完整缓存启动时按无效清理）
    write_bytes(&dir.join(MANIFEST_FILE), &cand.manifest_bytes)?;
    write_bytes(&dir.join(SIG_FILE), cand.manifest_sig.as_bytes())?;

    let direct = build_client(true).ok();
    let proxied = build_client(false).ok();
    let clients: Vec<&reqwest::blocking::Client> = [proxied.as_ref(), direct.as_ref()]
        .into_iter()
        .flatten()
        .collect();
    if clients.is_empty() {
        bail!("无法构建下载 HTTP 客户端");
    }
    let mut errors: Vec<String> = Vec::new();
    let artifact_path = dir.join(&art.file);
    for client in &clients {
        for base in &cand.bases {
            let url = format!("{base}/{}", art.file);
            let part = dir.join(format!("{}.part", art.file));
            let _ = fs::remove_file(&part);
            match download_to(client, &url, &part, art.size, progress) {
                Ok(()) => {
                    let size = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
                    if size != art.size {
                        errors.push(format!("{url}: 大小不符（期望 {}，实际 {size}）", art.size));
                        let _ = fs::remove_file(&part);
                        continue;
                    }
                    let got = sha256_hex(&part).unwrap_or_default();
                    if !got.eq_ignore_ascii_case(&art.sha256) {
                        errors.push(format!(
                            "{url}: sha256 不符（期望 {}，实际 {got}）",
                            art.sha256
                        ));
                        let _ = fs::remove_file(&part);
                        continue;
                    }
                    replace_file(&part, &artifact_path)?;
                    let pending = Pending {
                        version: cand.manifest.version.clone(),
                        tag: cand.manifest.tag.clone(),
                        file: art.file.clone(),
                        sha256: art.sha256.to_ascii_lowercase(),
                        size: art.size,
                    };
                    write_bytes(
                        &dir.join(PENDING_FILE),
                        &serde_json::to_vec(&pending).context("序列化 pending.json 失败")?,
                    )?;
                    return verified_cache_at(&dir, SIGNING_PUBKEY_HEX)?
                        .ok_or_else(|| anyhow!("更新缓存写入后校验失败"));
                }
                Err(e) => {
                    let _ = fs::remove_file(&part);
                    errors.push(format!("{url}: {e}"));
                }
            }
        }
    }
    bail!("所有更新源下载失败：{}", errors.join("; "));
}

// ---------- 后台检查句柄（GUI 使用；核心也可独立测试） ----------

#[cfg(windows)]
enum WorkerMsg {
    CheckNow,
}

#[derive(Clone)]
#[cfg(windows)]
pub struct UpdateHandle {
    state: Arc<Mutex<UpdateStatus>>,
    tx: mpsc::Sender<WorkerMsg>,
}

#[cfg(windows)]
fn env_duration(name: &str, default: Duration) -> Duration {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(default)
}

#[cfg(windows)]
impl UpdateHandle {
    /// 启动后台更新检查线程，并尝试恢复上次已验证的待安装缓存。
    pub fn start() -> Self {
        cleanup_obsolete_cache();
        let cached = cached_update_at(&cache_dir());
        let mut init = UpdateStatus::default();
        if let Some(c) = cached {
            init.phase = UpdatePhase::Ready;
            init.latest = Some(c.version.clone());
            init.message = Some(format!(
                "已从缓存恢复 v{}（已通过签名与 SHA-256 校验）",
                c.version
            ));
            init.cached = Some(c);
        }
        let state = Arc::new(Mutex::new(init));
        let (tx, rx) = mpsc::channel::<WorkerMsg>();
        let worker_state = Arc::clone(&state);
        if let Err(e) = std::thread::Builder::new()
            .name("aisafeguard-updater".into())
            .spawn(move || worker_loop(worker_state, rx))
            && let Ok(mut s) = state.lock()
        {
            s.phase = UpdatePhase::Error;
            s.message = Some(format!("后台更新线程启动失败: {e}"));
        }
        Self { state, tx }
    }

    pub fn status(&self) -> UpdateStatus {
        self.state.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn check_now(&self) {
        let _ = self.tx.send(WorkerMsg::CheckNow);
    }
}

#[cfg(windows)]
fn worker_loop(state: Arc<Mutex<UpdateStatus>>, rx: mpsc::Receiver<WorkerMsg>) {
    let mut wait = env_duration("AISAFEGUARD_UPDATE_FIRST_CHECK_SECS", FIRST_CHECK);
    loop {
        match rx.recv_timeout(wait) {
            Ok(WorkerMsg::CheckNow) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        // 丢弃检查期间堆积的重复点击（一次检查就够）
        while matches!(rx.try_recv(), Ok(WorkerMsg::CheckNow)) {}
        let ok = run_update_cycle(&state);
        wait = if ok {
            env_duration("AISAFEGUARD_UPDATE_INTERVAL_SECS", CHECK_EVERY)
        } else {
            env_duration("AISAFEGUARD_UPDATE_RETRY_SECS", RETRY_AFTER)
        };
    }
}

#[cfg(windows)]
fn set_status(state: &Arc<Mutex<UpdateStatus>>, f: impl FnOnce(&mut UpdateStatus)) {
    if let Ok(mut s) = state.lock() {
        f(&mut s);
    }
}

/// 网络/下载失败时若本地已有校验通过的待安装缓存，继续保留 Ready（可安装），
/// 只把错误写进 message；没有缓存才落到 Error。
#[cfg(windows)]
fn set_cycle_error(state: &Arc<Mutex<UpdateStatus>>, msg: String) {
    let cached = cached_update_at(&cache_dir());
    set_status(state, |s| {
        s.progress = None;
        s.checked_at = Some(aisafeguard_core::now_ts());
        s.message = Some(msg);
        if let Some(c) = cached {
            s.phase = UpdatePhase::Ready;
            s.latest = Some(c.version.clone());
            s.cached = Some(c);
        } else {
            s.phase = UpdatePhase::Error;
            s.cached = None;
        }
    });
}

#[cfg(windows)]
fn run_update_cycle(state: &Arc<Mutex<UpdateStatus>>) -> bool {
    set_status(state, |s| {
        s.phase = UpdatePhase::Checking;
        s.progress = None;
        s.message = Some("正在检查更新（Gitee → GitHub）…".into());
    });
    let now = aisafeguard_core::now_ts();
    match check_update() {
        Ok(None) => {
            set_status(state, |s| {
                s.phase = UpdatePhase::UpToDate;
                s.latest = None;
                s.progress = None;
                s.cached = None;
                s.checked_at = Some(now);
                s.message = Some(format!("已是最新版本 v{}", current_version()));
            });
            true
        }
        Ok(Some(cand)) => {
            let ver = cand.manifest.version.clone();
            if let Some(c) = cached_for_candidate(&cand) {
                set_status(state, |s| {
                    s.phase = UpdatePhase::Ready;
                    s.latest = Some(ver.clone());
                    s.progress = None;
                    s.checked_at = Some(now);
                    s.message = Some(format!("v{ver} 已下载并通过签名校验"));
                    s.cached = Some(c);
                });
                return true;
            }
            set_status(state, |s| {
                s.phase = UpdatePhase::Downloading;
                s.latest = Some(ver.clone());
                s.progress = Some(0);
                s.cached = None;
                s.message = Some(format!("正在后台下载并校验 v{ver}…"));
            });
            let state_for_progress = Arc::clone(state);
            let res = download_update(&cand, &|p| {
                set_status(&state_for_progress, |s| {
                    if s.phase == UpdatePhase::Downloading {
                        s.progress = Some(p);
                    }
                });
            });
            match res {
                Ok(c) => {
                    set_status(state, |s| {
                        s.phase = UpdatePhase::Ready;
                        s.latest = Some(ver.clone());
                        s.progress = None;
                        s.checked_at = Some(now);
                        s.cached = Some(c);
                        s.message = Some(format!("v{ver} 已下载并通过签名校验"));
                    });
                    true
                }
                Err(e) => {
                    set_cycle_error(state, format!("下载更新失败：{e}"));
                    false
                }
            }
        }
        Err(e) => {
            set_cycle_error(state, format!("检查更新失败：{e}"));
            false
        }
    }
}

// ---------- Windows 安装 ----------

#[cfg(windows)]
fn ps_quote(p: &Path) -> String {
    format!("'{}'", p.display().to_string().replace('\'', "''"))
}

#[cfg(windows)]
fn extract_zip_exe(zip_path: &Path, dest: &Path) -> Result<PathBuf> {
    fs::create_dir_all(dest).with_context(|| format!("创建解压目录失败: {dest:?}"))?;
    let script = format!(
        "Expand-Archive -LiteralPath {} -DestinationPath {} -Force",
        ps_quote(zip_path),
        ps_quote(dest)
    );
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .output()
        .context("启动 PowerShell 解压失败")?;
    if !out.status.success() {
        bail!("解压失败: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let exe = fs::read_dir(dest)?
        .filter_map(|e| e.ok())
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("aisafeguard.exe")
        })
        .map(|e| e.path())
        .ok_or_else(|| anyhow!("解压后没有 aisafeguard.exe"))?;
    Ok(exe)
}

#[cfg(windows)]
fn verify_exe_version(exe: &Path, version: &str) -> Result<()> {
    let out = std::process::Command::new(exe)
        .arg("--version")
        .output()
        .with_context(|| format!("运行 {} --version 失败", exe.display()))?;
    if !out.status.success() {
        bail!("{} --version 退出非零", exe.display());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let want = format!("aisafeguard {version}");
    if !text.contains(&want) {
        bail!("版本校验失败：期望包含 `{want}`，实际 `{}`", text.trim());
    }
    Ok(())
}

/// 把已验签的 Windows zip 解出 exe 并执行一次 `--version` 校验。
#[cfg(windows)]
pub fn stage_windows_exe(cached: &CachedUpdate) -> Result<PathBuf> {
    let rechecked = verified_cache_at(&cached.cache_dir, SIGNING_PUBKEY_HEX)?
        .ok_or_else(|| anyhow!("更新缓存已失效"))?;
    if rechecked.version != cached.version {
        bail!("更新缓存版本发生变化");
    }
    let stage = cached.cache_dir.join(format!("staged-{}", cached.version));
    let exe = stage.join("aisafeguard.exe");
    if !exe.exists() {
        let _ = fs::remove_dir_all(&stage);
        let extracted = extract_zip_exe(&cached.artifact, &stage)?;
        if extracted != exe {
            bail!("解压目录结构异常");
        }
    }
    verify_exe_version(&exe, &cached.version)?;
    Ok(exe)
}

/// 以管理员身份启动新版 exe 执行替换（UAC 弹窗）。
/// `workdir` 对下载更新为缓存目录，对"把服务升级到界面版本"为临时目录。
#[cfg(windows)]
pub fn spawn_elevated_apply(
    new_exe: &Path,
    workdir: &Path,
    relaunch_gui: bool,
) -> std::result::Result<(), String> {
    let mut args = vec![
        ps_quote(new_exe),
        "--apply-update".to_string(),
        ps_quote(workdir),
    ];
    if let Ok(gui) = std::env::current_exe() {
        args.push("--gui-path".to_string());
        args.push(ps_quote(&gui));
    }
    if relaunch_gui {
        args.push("--relaunch-gui".to_string());
    }
    let script = format!(
        "Start-Process -Verb RunAs -FilePath {} -ArgumentList {}",
        ps_quote(new_exe),
        args.join(",")
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if msg.is_empty() {
            "UAC 升级未完成（可能已取消）".to_string()
        } else {
            msg
        })
    }
}

/// GUI「立即升级」：重新校验缓存 → 解压校验 → UAC 提权替换。
#[cfg(windows)]
pub fn install_cached(
    cached: &CachedUpdate,
    relaunch_gui: bool,
) -> std::result::Result<(), String> {
    let exe = stage_windows_exe(cached).map_err(|e| e.to_string())?;
    spawn_elevated_apply(&exe, &cached.cache_dir, relaunch_gui)
}

/// 临时工作目录（仅供"服务端版本落后于界面"时承载当前 exe）。
#[cfg(windows)]
pub fn update_workdir() -> PathBuf {
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
    std::env::temp_dir().join(format!("aisafeguard-update-{ts}-{}", std::process::id()))
}

/// 提权后的替换执行体：`aisafeguard --apply-update <workdir> [--gui-path <p>] [--relaunch-gui]`。
/// 必须已提权；由 spawn_elevated_apply 拉起的新版 exe 自己运行。
#[cfg(windows)]
pub fn cmd_apply(workdir: &Path, gui_path: Option<&Path>, relaunch_gui: bool) -> Result<()> {
    if !aisafeguard_firewall::create_backend().is_elevated() {
        bail!("需要管理员权限：请从 GUI 的「设置 → 关于 → 更新」发起升级");
    }
    let new_exe = std::env::current_exe()?;
    let new_ver = current_version();
    // 下载更新路径：缓存目录里必须有可复验的清单/产物且版本等于正在运行的新版 exe；
    // 临时目录（服务升级）没有清单，按本地可执行直接替换。
    if let Some(cached) = verified_cache_at(workdir, SIGNING_PUBKEY_HEX)? {
        if cached.version != new_ver {
            bail!(
                "升级进程 v{new_ver} 与缓存清单 v{} 不一致，拒绝替换",
                cached.version
            );
        }
        let rechecked = stage_windows_exe(&cached)?;
        let same = match (fs::canonicalize(&rechecked), fs::canonicalize(&new_exe)) {
            (Ok(a), Ok(b)) => a == b,
            _ => rechecked == new_exe,
        };
        if !same {
            bail!("升级进程不在预期缓存路径，拒绝替换");
        }
    }

    println!("AI-SafeGuard v{new_ver} 升级中（停服务 → 备份 → 替换 → 重启服务）...");

    // 1) 服务侧
    let mut svc_path: Option<PathBuf> = None;
    match crate::service::binary_path() {
        Ok(svc) => {
            println!("  服务二进制: {}", svc.display());
            crate::service::stop()?;
            crate::service::wait_state(windows_service::service::ServiceState::Stopped, 60)?;
            let backup_dir = svc.parent().unwrap_or(workdir).join("backup");
            fs::create_dir_all(&backup_dir)?;
            let backup = backup_dir.join(format!(
                "aisafeguard-{}.exe",
                chrono::Local::now().format("%Y%m%d-%H%M%S")
            ));
            fs::copy(&svc, &backup)
                .with_context(|| format!("备份旧 exe 失败: {}", svc.display()))?;
            println!("  旧版已备份: {}", backup.display());
            let mut copied = false;
            for _ in 0..20 {
                if fs::copy(&new_exe, &svc).is_ok() {
                    copied = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            if !copied {
                let _ = crate::service::start();
                bail!(
                    "覆盖服务二进制失败（文件被占用）：已尝试恢复旧服务，请关闭所有 aisafeguard 窗口后重试"
                );
            }
            let started = crate::service::start().and_then(|_| {
                crate::service::wait_state(windows_service::service::ServiceState::Running, 90)
            });
            if let Err(e) = started {
                println!("  新服务启动失败（{e}），正在回滚旧版本...");
                let _ = crate::service::stop();
                let _ =
                    crate::service::wait_state(windows_service::service::ServiceState::Stopped, 30);
                let mut restored = false;
                for _ in 0..10 {
                    if fs::copy(&backup, &svc).is_ok() {
                        restored = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
                let restarted = restored
                    && crate::service::start().is_ok()
                    && crate::service::wait_state(
                        windows_service::service::ServiceState::Running,
                        90,
                    )
                    .is_ok();
                if restarted {
                    bail!("新版本启动失败，已回滚旧版本并重启服务：{e}");
                }
                bail!("新版本启动失败且自动回滚未成功，请人工检查服务：{e}");
            }
            println!("  服务已重启并运行（v{new_ver}）");
            svc_path = Some(svc);
        }
        Err(_) => {
            println!("  未安装 Windows 服务：跳过服务升级（只刷新界面副本）");
        }
    }

    // 2) GUI 副本（与服务不同路径时刷新；同名即服务路径本身，已替换过）
    if let Some(gui) = gui_path {
        let same_as_svc = svc_path.as_ref().is_some_and(|s| s.as_path() == gui);
        if !same_as_svc && gui.exists() {
            let mut updated = false;
            for _ in 0..20 {
                let old = gui.with_extension(format!(
                    "exe.old-{}",
                    chrono::Local::now().format("%Y%m%d-%H%M%S")
                ));
                if fs::rename(gui, &old).is_ok() {
                    match fs::copy(&new_exe, gui) {
                        Ok(_) => {
                            let _ = fs::remove_file(&old);
                            updated = true;
                            break;
                        }
                        Err(_) => {
                            let _ = fs::rename(&old, gui);
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            if updated {
                println!("  界面副本已更新: {}", gui.display());
            } else {
                println!("  界面副本未更新（文件被占用，可手动替换）");
            }
        }
    }

    // 3) 重新打开界面（经 explorer 启动 = 非提权，与服务分离）
    if relaunch_gui && let Some(exe) = svc_path.as_deref().or(gui_path) {
        let _ = std::process::Command::new("explorer.exe").arg(exe).spawn();
    }

    println!("升级完成，此窗口可关闭。");
    Ok(())
}

// ---------- Linux 安装 ----------

#[cfg(target_os = "linux")]
fn systemctl(args: &[&str]) -> Option<std::process::Output> {
    std::process::Command::new("systemctl")
        .args(args)
        .output()
        .ok()
}

#[cfg(target_os = "linux")]
fn service_active() -> bool {
    systemctl(&["is-active", "aisafeguard"])
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn wait_service_active(want_active: bool, secs: u64) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if service_active() == want_active {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(target_os = "linux")]
fn install_linux(cached: &CachedUpdate) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let rechecked = verified_cache_at(&cached.cache_dir, SIGNING_PUBKEY_HEX)?
        .ok_or_else(|| anyhow!("更新缓存已失效"))?;
    if rechecked.version != cached.version {
        bail!("更新缓存版本发生变化");
    }
    let target = std::env::current_exe()?.canonicalize()?;
    let is_root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false);
    if !is_root {
        bail!("需要 root 权限：请执行 sudo aisafeguard self-update");
    }

    let unit_installed = systemctl(&["cat", "aisafeguard"]).is_some_and(|o| o.status.success());
    let was_active = unit_installed && service_active();
    let backup = cached.cache_dir.join("aisafeguard.prev");
    fs::copy(&target, &backup)
        .with_context(|| format!("备份旧二进制失败: {}", target.display()))?;

    let tmp = target.with_file_name(format!(".aisafeguard.new-{}", std::process::id()));
    fs::copy(&cached.artifact, &tmp)
        .with_context(|| format!("写入新二进制失败: {}", tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
    if let Err(e) = verify_exe_version(&tmp, &cached.version) {
        let _ = fs::remove_file(&tmp);
        bail!("新二进制版本校验失败：{e}");
    }

    if was_active {
        let _ = systemctl(&["stop", "aisafeguard"]);
        if !wait_service_active(false, 30) {
            let _ = fs::remove_file(&tmp);
            bail!("停止 aisafeguard 服务超时，升级中止（原二进制未动）");
        }
    }
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        if was_active {
            let _ = systemctl(&["start", "aisafeguard"]);
        }
        bail!("替换 {} 失败: {e}", target.display());
    }

    if unit_installed {
        let _ = systemctl(&["reset-failed", "aisafeguard"]);
        let start_ok = systemctl(&["start", "aisafeguard"]).is_some_and(|o| o.status.success());
        let healthy = start_ok && {
            std::thread::sleep(Duration::from_secs(1));
            service_active() && verify_exe_version(&target, &cached.version).is_ok()
        };
        if !healthy {
            eprintln!("新版本服务未就绪，正在回滚旧版本...");
            let _ = systemctl(&["stop", "aisafeguard"]);
            let _ = wait_service_active(false, 30);
            let rollback_tmp =
                target.with_file_name(format!(".aisafeguard.rollback-{}", std::process::id()));
            let restored = fs::copy(&backup, &rollback_tmp)
                .ok()
                .map(|_| {
                    let _ = fs::set_permissions(&rollback_tmp, fs::Permissions::from_mode(0o755));
                    fs::rename(&rollback_tmp, &target).is_ok()
                })
                .unwrap_or(false);
            let restarted = restored
                && systemctl(&["start", "aisafeguard"]).is_some_and(|o| o.status.success())
                && wait_service_active(true, 60);
            if restarted {
                bail!("新版本服务未就绪，已回滚旧版本并重启服务");
            }
            bail!("新版本服务未就绪且自动回滚失败，请人工检查 systemctl status aisafeguard");
        }
        println!("✓ 服务已重启并运行 v{}", cached.version);
    } else {
        println!(
            "✓ 已替换 {}；未检测到 systemd 服务，请手动重启使用新版本",
            target.display()
        );
    }
    let _ = fs::remove_dir_all(&cached.cache_dir);
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_exe_version(exe: &Path, version: &str) -> Result<()> {
    let out = std::process::Command::new(exe)
        .arg("--version")
        .output()
        .with_context(|| format!("运行 {} --version 失败", exe.display()))?;
    if !out.status.success() {
        bail!("{} --version 退出非零", exe.display());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let want = format!("aisafeguard {version}");
    if !text.contains(&want) {
        bail!("版本校验失败：期望包含 `{want}`，实际 `{}`", text.trim());
    }
    Ok(())
}

// ---------- CLI ----------

pub fn cmd_self_update(check_only: bool) -> Result<()> {
    println!("检查更新（Gitee → GitHub）...");
    let Some(cand) = check_update()? else {
        println!("已是最新版本 v{}，无需升级", current_version());
        return Ok(());
    };
    println!(
        "发现新版本 v{}（来源：{}，tag {}）",
        cand.manifest.version, cand.source, cand.manifest.tag
    );
    if check_only {
        return Ok(());
    }
    let cached = if let Some(c) = cached_for_candidate(&cand) {
        println!("复用已验证缓存：{}", c.artifact.display());
        c
    } else {
        let last = std::cell::Cell::new(None);
        let cached = download_update(&cand, &|p| {
            if last.get() != Some(p) {
                last.set(Some(p));
                print!("\r下载 {p}% ");
                let _ = std::io::stdout().flush();
            }
        })?;
        println!();
        cached
    };
    println!("下载完成并通过 SHA-256 校验：{}", cached.sha256);

    #[cfg(windows)]
    {
        let exe = stage_windows_exe(&cached)?;
        println!("即将弹出 UAC 提权窗口，确认后自动完成升级（停服务 → 备份 → 替换 → 重启服务）。");
        spawn_elevated_apply(&exe, &cached.cache_dir, false).map_err(|e| anyhow!("{e}"))?;
        println!("升级进程已启动；完成后此窗口可关闭。");
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        install_linux(&cached)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = cached;
        bail!("当前平台不支持 self-update")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_manifest(version: &str) -> UpdateManifest {
        let tag = format!("v{version}");
        UpdateManifest {
            schema: 1,
            version: version.to_string(),
            tag,
            linux: Some(Artifact {
                file: LINUX_ASSET.into(),
                sha256: "a".repeat(64),
                size: 42,
            }),
            windows: Some(Artifact {
                file: WINDOWS_ASSET.into(),
                sha256: "b".repeat(64),
                size: 42,
            }),
        }
    }

    #[test]
    fn version_parse_and_compare() {
        assert_eq!(parse_version("0.8.2"), Some((0, 8, 2)));
        assert_eq!(parse_version("v0.8.2"), Some((0, 8, 2)));
        assert_eq!(parse_version("0.6.1-pre"), Some((0, 6, 1)));
        assert_eq!(parse_version("garbage"), None);
        assert!(is_newer("0.9.8", "0.9.7"));
        assert!(!is_newer("0.9.7", "0.9.7"));
        assert!(!is_newer("0.9.6", "0.9.7"));
    }

    #[test]
    fn manifest_validation_rejects_bad_shape() {
        let mut m = test_manifest("0.9.8");
        validate_manifest(&m).unwrap();
        m.schema = 2;
        assert!(validate_manifest(&m).is_err());

        let mut m = test_manifest("0.9.8");
        m.tag = "v0.9.9".into();
        assert!(validate_manifest(&m).is_err());

        let mut m = test_manifest("0.9.8");
        if let Some(w) = m.windows.as_mut() {
            w.file = "../evil.exe".into();
        }
        // Windows 下产物名校验命中（Linux 下只看 linux 字段；这里显式走平台函数）
        #[cfg(windows)]
        assert!(validate_manifest(&m).is_err());
        let _ = m;
    }

    #[test]
    fn signed_manifest_valid_and_tampered_rejected() {
        let (priv_hex, pub_hex) = crate::signing::generate_keypair().unwrap();
        let kp = crate::signing::load_keypair(&priv_hex).unwrap();
        let manifest = test_manifest("0.9.8");
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let sig = crate::signing::sign_bytes(&kp, &bytes).unwrap();

        let parsed = verify_manifest_with_key(&pub_hex, &bytes, &sig).unwrap();
        assert_eq!(parsed, manifest);

        // 版本被改 → 签名不符
        let mut tampered = manifest.clone();
        tampered.version = "9.9.9".into();
        tampered.tag = "v9.9.9".into();
        let evil = serde_json::to_vec(&tampered).unwrap();
        assert!(verify_manifest_with_key(&pub_hex, &evil, &sig).is_err());

        // 签名被改
        let bad = format!(
            "{}{}",
            if sig.starts_with('0') { "1" } else { "0" },
            &sig[1..]
        );
        assert!(verify_manifest_with_key(&pub_hex, &bytes, &bad).is_err());
    }

    #[test]
    fn verified_cache_requires_hash_size_and_pending_consistency() {
        let (priv_hex, pub_hex) = crate::signing::generate_keypair().unwrap();
        let kp = crate::signing::load_keypair(&priv_hex).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "asg-update-cache-test-{}-{}",
            std::process::id(),
            chrono::Local::now()
                .timestamp_nanos_opt()
                .unwrap_or_default()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let payload = b"verified-update-artifact";
        let sha = {
            let mut h = Sha256::new();
            h.update(payload);
            h.finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let mut m = test_manifest("0.9.8");
        #[cfg(windows)]
        if let Some(w) = m.windows.as_mut() {
            w.sha256 = sha.clone();
            w.size = payload.len() as u64;
        }
        #[cfg(target_os = "linux")]
        if let Some(l) = m.linux.as_mut() {
            l.sha256 = sha.clone();
            l.size = payload.len() as u64;
        }
        let bytes = serde_json::to_vec(&m).unwrap();
        let sig = crate::signing::sign_bytes(&kp, &bytes).unwrap();
        fs::write(dir.join(MANIFEST_FILE), &bytes).unwrap();
        fs::write(dir.join(SIG_FILE), &sig).unwrap();
        let art = platform_artifact(&m).unwrap();
        fs::write(dir.join(&art.file), payload).unwrap();
        let pending = Pending {
            version: m.version.clone(),
            tag: m.tag.clone(),
            file: art.file.clone(),
            sha256: art.sha256.clone(),
            size: art.size,
        };
        fs::write(
            dir.join(PENDING_FILE),
            serde_json::to_vec(&pending).unwrap(),
        )
        .unwrap();

        let c = verified_cache_at(&dir, &pub_hex)
            .unwrap()
            .expect("应识别缓存");
        assert_eq!(c.version, "0.9.8");
        assert_eq!(c.sha256, sha);

        // 产物被篡改 → 拒绝
        fs::write(dir.join(&art.file), b"tampered").unwrap();
        assert!(verified_cache_at(&dir, &pub_hex).is_err());
        // 恢复产物但改 pending 版本 → 拒绝
        fs::write(dir.join(&art.file), payload).unwrap();
        let mut bad_pending = pending.clone();
        bad_pending.version = "9.9.9".into();
        fs::write(
            dir.join(PENDING_FILE),
            serde_json::to_vec(&bad_pending).unwrap(),
        )
        .unwrap();
        assert!(verified_cache_at(&dir, &pub_hex).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
