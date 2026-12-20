mod api;
mod backup;
// Console trait / LiveEvent 是 GUI↔引擎的契约，headless 构建里实现仍在
// （remote.rs / EmbeddedConsole）但无调用方，免报 dead_code
#[cfg_attr(not(feature = "gui"), allow(dead_code))]
mod console;
mod corroboration;
mod engine;
mod explain;
mod fed;
mod fedproto;
mod forward;
// 桌面 GUI（eframe/egui）：P2-10 平台-形态绑定，headless 构建不编译
#[cfg(feature = "gui")]
mod gui;
mod review;
#[cfg(windows)]
mod service;
mod stix;
#[cfg(windows)]
mod update;
#[cfg(not(windows))]
mod service {
    pub fn service_data_dir() -> Option<std::path::PathBuf> {
        None
    }

    pub fn unsupported() -> anyhow::Result<()> {
        anyhow::bail!("Windows 服务管理当前仅支持 Windows")
    }
}

/// Linux systemd 服务安装：写 unit（数据目录 /var/lib/aisafeguard）+ 启用自启动。
/// systemd 未运行（如未启用 systemd 的 WSL）时照写 unit 并提示。
#[cfg_attr(windows, allow(dead_code))] // Windows 上该命令在编译期就拒绝
fn install_systemd_unit() -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let unit = format!(
        "[Unit]
Description=AI-SafeGuard Engine
After=network.target

[Service]
ExecStart={} --headless --data-dir /var/lib/aisafeguard
Restart=on-failure
RestartSec=5
User=root
# 最小权限（0.4.0 A2）：白名单式授权 + 禁止提权。
#   CAP_NET_ADMIN —— nftables 封禁（inet aisafeguard 表）
#   CAP_NET_RAW   —— AF_PACKET 采样捕获（[detect.capture].enabled=true 才需要）
#   CAP_BPF/CAP_PERFMON —— XDP 快速层附加（[xdp].enabled=true 才需要）
#   CAP_NET_BIND_SERVICE —— 蜜罐绑定特权端口（如 SMB 445；全部端口>1024 且未开
#   捕获/XDP 时可将对应项从两行中删除，服务降级为最小能力运行）。
#   进一步收权可改 User= 为专用低权用户（需 chown /var/lib/aisafeguard）。
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF CAP_PERFMON CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF CAP_PERFMON CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
",
        exe.display(),
    );
    std::fs::create_dir_all("/var/lib/aisafeguard")?;
    std::fs::write("/etc/systemd/system/aisafeguard.service", unit)?;
    let running = std::process::Command::new("systemctl")
        .args(["is-system-running"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "running")
        .unwrap_or(false);
    if !running {
        println!("unit 文件已写入 /etc/systemd/system/aisafeguard.service");
        println!(
            "⚠ systemd 未运行：启用后执行 sudo systemctl daemon-reload && sudo systemctl enable --now aisafeguard"
        );
        return Ok(());
    }
    let ok = std::process::Command::new("systemctl")
        .args(["daemon-reload"])
        .status()?
        .success()
        && std::process::Command::new("systemctl")
            .args(["enable", "--now", "aisafeguard"])
            .status()?
            .success();
    if ok {
        println!("✓ 服务已安装并启动（systemctl status aisafeguard 查看）");
        Ok(())
    } else {
        anyhow::bail!("systemctl 启用失败，请检查 systemd 日志")
    }
}
// 本体保留（service.rs 经 remote::service_data_dir 引用）；headless 构建里
// RemoteConsole/probe_service 随 gui 分支一起失去调用点，免报 dead_code
#[cfg_attr(not(feature = "gui"), allow(dead_code))]
mod remote;

/// P0-3 发布签名（ECDSA P-256）：`gen-signing-key` / `sign-manifest` /
/// `verify-manifest` 子命令与自更新（update.rs）验签共用的原语。
/// 内联在 main.rs 而非 update.rs：签名命令必须在 Linux CI 可用（release job 用
/// build-linux 产物自签发布物），而 update 整体是 `#[cfg(windows)]`（自更新仅
/// Windows 有语义）。签名格式 = ring 原生 fixed-width 64 字节 R||S，非 openssl
/// DER——CI 用本二进制自签，验签用同一实现，不存在 DER 转换歧义。
mod signing {
    use std::path::Path;

    use anyhow::{Context, Result, anyhow};
    use ring::rand::SystemRandom;
    // KeyPair trait 提供 public_key()（非压缩点 04||X||Y，与验签输入同格式）
    use ring::signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
        UnparsedPublicKey,
    };
    use sha2::{Digest, Sha256};

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// hex 解码（容忍大小写与首尾空白）。必须先逐字节校验纯 ASCII hex 再按
    /// 字节切片：多字节 UTF-8 输入（如被替换的 .sig 内容经 from_utf8_lossy
    /// 产生 U+FFFD）若直接 `&s[i..i+2]` 会切在字符边界外 panic；all 校验顺带
    /// 拒掉 from_str_radix 会接受的 `+`/`-` 符号前缀。错误文案固定、不回显
    /// 输入片段（本函数也解 --key 私钥，CI 日志公开可见）。
    fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
        let s = s.trim();
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("输入含非 hex 字符（仅接受 0-9a-fA-F）".to_string());
        }
        if !s.len().is_multiple_of(2) {
            return Err("hex 长度为奇数".to_string());
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "hex 解码失败".to_string()))
            .collect()
    }

    /// 解析公钥：非压缩点 04||X||Y（65 字节）——ring 验签的输入格式
    /// （与 fedproto 取自证书 SPKI 的公钥点同格式）。
    pub(crate) fn parse_pub_point(pub_point_hex: &str) -> Result<Vec<u8>, String> {
        let point = hex_decode(pub_point_hex)?;
        if point.len() != 65 || point[0] != 0x04 {
            return Err(format!(
                "公钥须为 65 字节非压缩点（04||X||Y），实际 {} 字节",
                point.len()
            ));
        }
        Ok(point)
    }

    /// 生成 ECDSA P-256 密钥对，返回 (PKCS#8 私钥 DER hex, 公钥点 hex)。
    pub(crate) fn generate_keypair() -> Result<(String, String)> {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|e| anyhow!("密钥对生成失败: {e:?}"))?;
        // 公钥从重载的钥对取（generate_pkcs8 只返回私钥文档）
        let kp = load_keypair(&to_hex(pkcs8.as_ref()))?;
        Ok((to_hex(pkcs8.as_ref()), to_hex(kp.public_key().as_ref())))
    }

    /// 从 PKCS#8 私钥 DER hex 加载签名钥对（gen-signing-key 的产出格式）。
    pub(crate) fn load_keypair(priv_hex: &str) -> Result<EcdsaKeyPair> {
        let der = hex_decode(priv_hex).map_err(|e| anyhow!("私钥 hex 非法: {e}"))?;
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &SystemRandom::new())
            .map_err(|e| anyhow!("私钥加载失败（须为 gen-signing-key 产出的 PKCS#8 hex）: {e:?}"))
    }

    /// 对字节签名，返回 hex（fixed-width 64 字节 R||S = 128 hex 字符）。
    pub(crate) fn sign_bytes(kp: &EcdsaKeyPair, data: &[u8]) -> Result<String> {
        let sig = kp
            .sign(&SystemRandom::new(), data)
            .map_err(|e| anyhow!("签名失败: {e:?}"))?;
        Ok(to_hex(sig.as_ref()))
    }

    /// 验签：公钥点 hex + 数据 + 签名 hex。每一步失败都带可读原因返回 Err。
    pub(crate) fn verify_signature(
        pub_point_hex: &str,
        data: &[u8],
        sig_hex: &str,
    ) -> Result<(), String> {
        let point = parse_pub_point(pub_point_hex)?;
        let sig = hex_decode(sig_hex)?;
        if sig.len() != 64 {
            return Err(format!("签名须为 64 字节 R||S，实际 {} 字节", sig.len()));
        }
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
            .verify(data, &sig)
            .map_err(|_| "ECDSA P-256 验签不通过".to_string())
    }

    /// 公钥指纹：公钥点字节的 SHA-256（发布页公示，供人工核对公钥未被调包）。
    pub(crate) fn pubkey_fingerprint(pub_point_hex: &str) -> Result<String> {
        let point = parse_pub_point(pub_point_hex).map_err(|e| anyhow!("{e}"))?;
        // sha2 0.11 的 digest 不再实现 LowerHex（digest 0.11 变更），手动转 hex
        Ok(Sha256::digest(&point)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    }

    /// `aisafeguard gen-signing-key`：生成发布签名密钥对（维护者一次性操作）。
    pub fn cmd_gen_signing_key() -> Result<()> {
        let (priv_hex, pub_hex) = generate_keypair()?;
        println!("已生成 ECDSA P-256 发布签名密钥对");
        println!("私钥 hex（只进 GitHub Secret AISAFEGUARD_SIGNING_KEY，勿提交仓库/勿入日志）:");
        println!("{priv_hex}");
        println!("公钥 hex（填入 crates/aisafeguard-app/src/update.rs 的 SIGNING_PUBKEY_HEX）:");
        println!("{pub_hex}");
        println!("公钥指纹 SHA-256（发布页公示核对用）:");
        println!("{}", pubkey_fingerprint(&pub_hex)?);
        println!();
        println!(
            "⚠ 私钥只进 GitHub Secret，公钥将嵌入二进制；私钥丢失后无法再签出可被存量客户端验签的发布物"
        );
        Ok(())
    }

    /// `aisafeguard sign-manifest <文件> --key <私钥hex>`：对文件字节签名，
    /// stdout 单行输出 hex 签名。CI 用法：
    /// `aisafeguard sign-manifest dist/x.sha256 --key "$KEY" > dist/x.sha256.sig`。
    pub fn cmd_sign_manifest(file: &Path, key_hex: &str) -> Result<()> {
        let data = std::fs::read(file).with_context(|| format!("读取 {} 失败", file.display()))?;
        let kp = load_keypair(key_hex)?;
        println!("{}", sign_bytes(&kp, &data)?);
        Ok(())
    }

    /// `aisafeguard verify-manifest <文件> --sig <签名hex> --pubkey <公钥hex>`：
    /// 手动核验下载物（流程见 docs/RELEASE.md）。失败退出码 1。
    pub fn cmd_verify_manifest(file: &Path, sig_hex: &str, pub_point_hex: &str) -> Result<()> {
        let data = std::fs::read(file).with_context(|| format!("读取 {} 失败", file.display()))?;
        // --sig 既接受签名 hex 串，也接受 .sig 文件路径（存在即读内容）——
        // 手动核验时传路径是最自然的姿势，别让用户掉进"传了路径报非 hex"的坑
        let sig = match std::fs::read_to_string(sig_hex) {
            Ok(content) => content.trim().to_string(),
            Err(_) => sig_hex.trim().to_string(),
        };
        match verify_signature(pub_point_hex, &data, &sig) {
            Ok(()) => {
                println!("✓ 发布签名验证通过（ECDSA P-256）");
                Ok(())
            }
            Err(e) => {
                eprintln!("✗ 发布签名验证失败: {e}");
                std::process::exit(1);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// gen → load → sign → verify 完整往返（代码内生成 keypair，不依赖占位公钥）。
        #[test]
        fn gen_sign_verify_roundtrip() {
            let (priv_hex, pub_hex) = generate_keypair().expect("生成密钥对");
            let kp = load_keypair(&priv_hex).expect("加载私钥");
            let manifest = b"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  aisafeguard-windows-x64.zip\n";
            let sig = sign_bytes(&kp, manifest).expect("签名");
            assert_eq!(sig.len(), 128, "ring fixed-width R||S = 64 字节 / 128 hex");
            verify_signature(&pub_hex, manifest, &sig).expect("同钥往返验签必须通过");
        }

        /// 同源替换攻击：manifest 被改、签名原样 → 必须失败。
        #[test]
        fn tampered_manifest_fails() {
            let (priv_hex, pub_hex) = generate_keypair().unwrap();
            let kp = load_keypair(&priv_hex).unwrap();
            let sig = sign_bytes(&kp, b"sha256 of original zip").unwrap();
            assert!(verify_signature(&pub_hex, b"sha256 of evil zip", &sig).is_err());
        }

        /// 签名被改 → 必须失败。
        #[test]
        fn tampered_signature_fails() {
            let (priv_hex, pub_hex) = generate_keypair().unwrap();
            let kp = load_keypair(&priv_hex).unwrap();
            let sig = sign_bytes(&kp, b"data").unwrap();
            let flip = |c: char| if c == '0' { '1' } else { '0' };
            let bad = format!("{}{}", flip(sig.chars().next().unwrap()), &sig[1..]);
            assert_ne!(bad, sig);
            assert!(verify_signature(&pub_hex, b"data", &bad).is_err());
        }

        /// 换钥验签（B 私钥签、A 公钥验）→ 必须失败。
        #[test]
        fn wrong_key_fails() {
            let (_, pub_a) = generate_keypair().unwrap();
            let (priv_b, _) = generate_keypair().unwrap();
            let sig = sign_bytes(&load_keypair(&priv_b).unwrap(), b"data").unwrap();
            assert!(verify_signature(&pub_a, b"data", &sig).is_err());
        }

        /// 畸形输入（占位 64 个 '0' / 奇数 hex / 非法字符 / 签名长度不对）全部拒绝。
        #[test]
        fn malformed_inputs_rejected() {
            let sig = "0".repeat(128);
            assert!(verify_signature(&"0".repeat(64), b"data", &sig).is_err());
            assert!(verify_signature("04abcd", b"data", &sig).is_err());
            assert!(verify_signature("zz", b"data", &sig).is_err());
            assert!(verify_signature("04", b"data", &"0".repeat(126)).is_err());
        }

        /// B1-2 回归：多字节 UTF-8 输入（被替换的 .sig 内容经 from_utf8_lossy
        /// 会产生 U+FFFD）必须被拒绝而不是 panic（逐字节 all 校验先于按字节
        /// 切片）；B1-3：from_str_radix 会接受的 '+/-' 符号前缀同样拒绝。
        #[test]
        fn non_ascii_and_sign_prefixed_hex_rejected() {
            // 60 个 hex 字符 + U+FFFD（3 字节）：修复前 &s[60..62] 切在字符
            // 边界外直接 panic
            let evil = format!("{}\u{FFFD}", "0".repeat(60));
            assert!(hex_decode(&evil).is_err());
            assert!(hex_decode("0+40").is_err());
            assert!(hex_decode("-040").is_err());
            assert!(hex_decode("04 40").is_err()); // 内部空白非法（trim 只去首尾）
            assert_eq!(hex_decode("04  \n").unwrap(), vec![0x04]); // 首尾空白容忍
        }

        /// 指纹 = 公钥点字节的 SHA-256。
        #[test]
        fn fingerprint_is_sha256_of_point() {
            let (_, pub_hex) = generate_keypair().unwrap();
            let point = parse_pub_point(&pub_hex).unwrap();
            assert_eq!(
                pubkey_fingerprint(&pub_hex).unwrap(),
                Sha256::digest(&point)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        }
    }
}

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use aisafeguard_core::config::AppConfig;
use aisafeguard_core::event::{EventBus, SecurityEvent};
// secrets 只在 Windows 凭据管理器分支用到（Linux 落文件，见 load_or_create_token）
#[cfg(windows)]
use aisafeguard_core::secrets;
use aisafeguard_store::{CredentialStore, Store};
// Console 动态分发只在 GUI 形态用到（内嵌/远程控制台都只喂给 gui::run）
#[cfg(feature = "gui")]
use console::Console;
use engine::EngineHandle;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> anyhow::Result<()> {
    let mut headless = false;
    // 提权重启的子进程标记是 GUI 形态的链路（UAC → try_relaunch_elevated），
    // headless 构建随之 cfg 掉（--uac-child 参数照常吞掉）
    #[cfg(feature = "gui")]
    let mut uac_child = false;
    let mut service_mode = false;
    let mut print_token = false;
    let mut cfg_path: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut command: Option<(String, Option<String>)> = None;
    let mut fed_sans: Vec<String> = Vec::new();
    let mut audit_format = String::from("json");
    // F740：GUI 远程控制台——连接任意节点的 API（配合 SSH 端口转发）。
    // 仅 GUI 形态使用；headless 构建照常解析，在引擎形态判定处统一拒绝并说明
    let mut remote_url: Option<String> = None;
    let mut remote_token: Option<String> = None;
    let mut remote_token_file: Option<PathBuf> = None;
    // 自更新：--apply-update 由 UAC 拉起的新版 exe 使用；GUI 发起时附带 --gui-path
    let mut apply_update_dir: Option<PathBuf> = None;
    let mut apply_gui_path: Option<PathBuf> = None;
    let mut apply_relaunch_gui = false;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--headless" => headless = true,
            // 提权重启后的子进程标记：跳过再次提权（防循环）。headless 构建
            // 无 GUI 无提权链路，标记吞掉即可
            "--uac-child" => {
                #[cfg(feature = "gui")]
                {
                    uac_child = true;
                }
            }
            "--service" => service_mode = true,
            "--print-token" => print_token = true,
            "--version" => {
                println!("aisafeguard {VERSION}");
                println!("© 2026 coolinger · vibe coding · MIT + NO CLAUDE License (MITNC-1.0)");
                return Ok(());
            }
            "--config" => {
                i += 1;
                cfg_path = args.get(i).map(PathBuf::from);
            }
            "--data-dir" => {
                i += 1;
                data_dir = args.get(i).map(PathBuf::from);
            }
            "verify-log" => command = Some(("verify-log".into(), None)),
            "canary-decode" => {
                i += 1;
                match args.get(i) {
                    Some(t) => command = Some(("canary-decode".into(), Some(t.clone()))),
                    None => {
                        eprintln!("用法: aisafeguard canary-decode <token>");
                        std::process::exit(2);
                    }
                }
            }
            "export-events" => {
                i += 1;
                match args.get(i) {
                    Some(p) => command = Some(("export-events".into(), Some(p.clone()))),
                    None => {
                        eprintln!("用法: aisafeguard export-events <输出.jsonl>");
                        std::process::exit(2);
                    }
                }
            }
            // P1-7：backup <输出目录> / restore <备份目录>（A.8.13）
            w @ ("backup" | "restore") => {
                i += 1;
                match args.get(i) {
                    Some(p) => command = Some((w.to_string(), Some(p.clone()))),
                    None => {
                        eprintln!(
                            "用法: aisafeguard {w} <目录>（backup=输出目录，restore=备份目录）"
                        );
                        std::process::exit(2);
                    }
                }
            }
            // P0-3 发布签名：gen-signing-key（无参）/ sign-manifest <文件> --key <hex>
            "gen-signing-key" => command = Some(("gen-signing-key".into(), None)),
            "sign-manifest" => {
                i += 1;
                let Some(file) = args.get(i).cloned() else {
                    eprintln!("用法: aisafeguard sign-manifest <文件> --key <私钥hex>");
                    std::process::exit(2);
                };
                let mut key = String::new();
                let mut j = i + 1;
                while let Some(a) = args.get(j) {
                    if a == "--key" {
                        key = args.get(j + 1).cloned().unwrap_or_default();
                        j += 2;
                    } else {
                        eprintln!("未知参数: {a}");
                        eprintln!("用法: aisafeguard sign-manifest <文件> --key <私钥hex>");
                        std::process::exit(2);
                    }
                }
                if key.trim().is_empty() {
                    eprintln!("sign-manifest 需要 --key <私钥hex>");
                    std::process::exit(2);
                }
                i = j.saturating_sub(1);
                command = Some(("sign-manifest".into(), Some(format!("{file}\u{1}{key}"))));
            }
            "verify-manifest" => {
                i += 1;
                let Some(file) = args.get(i).cloned() else {
                    eprintln!(
                        "用法: aisafeguard verify-manifest <文件> --sig <签名hex> --pubkey <公钥hex>"
                    );
                    std::process::exit(2);
                };
                let mut sig = String::new();
                let mut pub_key = String::new();
                let mut j = i + 1;
                while let Some(a) = args.get(j) {
                    match a.as_str() {
                        "--sig" => {
                            sig = args.get(j + 1).cloned().unwrap_or_default();
                            j += 2;
                        }
                        "--pubkey" => {
                            pub_key = args.get(j + 1).cloned().unwrap_or_default();
                            j += 2;
                        }
                        _ => {
                            eprintln!("未知参数: {a}");
                            eprintln!(
                                "用法: aisafeguard verify-manifest <文件> --sig <签名hex> --pubkey <公钥hex>"
                            );
                            std::process::exit(2);
                        }
                    }
                }
                if sig.trim().is_empty() || pub_key.trim().is_empty() {
                    eprintln!("verify-manifest 需要 --sig <签名hex> 与 --pubkey <公钥hex>");
                    std::process::exit(2);
                }
                i = j.saturating_sub(1);
                command = Some((
                    "verify-manifest".into(),
                    Some(format!("{file}\u{1}{sig}\u{1}{pub_key}")),
                ));
            }
            "fed" => {
                i += 1;
                match args.get(i).map(|s| s.as_str()) {
                    Some("init-ca") => {
                        // 可选位置参数：组织名（fed init-ca [组织名]）。下一 token
                        // 以 -- 开头 = 全局 flag，完全不推进 i、留给主循环处理
                        // （修复 fed init-ca --data-dir X 的 flag 被吃掉/越过问题）
                        let org = match args.get(i + 1) {
                            Some(a) if !a.starts_with("--") => {
                                i += 1;
                                Some(a.clone())
                            }
                            _ => None,
                        };
                        command = Some(("fed-init-ca".into(), org));
                    }
                    Some("issue-cert") => {
                        i += 1;
                        match args.get(i) {
                            Some(node) => {
                                command = Some(("fed-issue-cert".into(), Some(node.clone())))
                            }
                            None => {
                                eprintln!(
                                    "用法: aisafeguard fed issue-cert <node> [--san <dns|ip> ...]"
                                );
                                std::process::exit(2);
                            }
                        }
                    }
                    Some("revoke") => {
                        // target + 可选原因（非 flag 位置参数）：原因后仍可跟 --data-dir 等 flag
                        i += 1;
                        let Some(target) = args.get(i).cloned() else {
                            eprintln!("用法: aisafeguard fed revoke <节点名|指纹> [原因]");
                            std::process::exit(2);
                        };
                        let mut payload = target.clone();
                        if let Some(next) = args.get(i + 1)
                            && !next.starts_with("--")
                        {
                            payload.push('\u{1}');
                            payload.push_str(next);
                            i += 1;
                        }
                        command = Some(("fed-revoke".into(), Some(payload)));
                    }
                    Some("quarantine") => {
                        i += 1;
                        match args.get(i) {
                            Some(node) => {
                                let mut lift_fp = String::new();
                                let mut reason = String::new();
                                let mut j = i + 1;
                                while let Some(a) = args.get(j) {
                                    if a == "--lift" {
                                        lift_fp = args.get(j + 1).cloned().unwrap_or_default();
                                        j += 2;
                                    } else {
                                        if !reason.is_empty() {
                                            reason.push(' ');
                                        }
                                        reason.push_str(a);
                                        j += 1;
                                    }
                                }
                                i = j.saturating_sub(1);
                                command = Some((
                                    "fed-quarantine".into(),
                                    Some(format!("{node}\u{1}{lift_fp}\u{1}{reason}")),
                                ));
                            }
                            None => {
                                eprintln!(
                                    "用法: aisafeguard fed quarantine <node> [原因] | fed quarantine <node> --lift <指纹前缀>"
                                );
                                std::process::exit(2);
                            }
                        }
                    }
                    Some("audit") => {
                        i += 1;
                        match args.get(i) {
                            Some(out) => command = Some(("fed-audit".into(), Some(out.clone()))),
                            None => {
                                eprintln!("用法: aisafeguard fed audit <out.json> [窗口秒=604800]");
                                std::process::exit(2);
                            }
                        }
                    }
                    Some("expect") => {
                        i += 1;
                        match (args.get(i), args.get(i + 1)) {
                            (Some(node), Some(fp)) => {
                                i += 1;
                                command =
                                    Some(("fed-expect".into(), Some(format!("{node}\u{1}{fp}"))));
                            }
                            _ => {
                                eprintln!("用法: aisafeguard fed expect <node> <指纹>");
                                std::process::exit(2);
                            }
                        }
                    }
                    _ => {
                        eprintln!(
                            "用法: aisafeguard fed init-ca | issue-cert <node> [--san ...] | revoke <node|fp> [原因] | expect <node> <fp> | audit <out.json>"
                        );
                        std::process::exit(2);
                    }
                }
            }
            "--format" => {
                i += 1;
                match args.get(i) {
                    Some(v) if v == "json" || v == "stix" => audit_format = v.clone(),
                    _ => {
                        eprintln!("--format 需要一个值（json | stix）");
                        std::process::exit(2);
                    }
                }
            }
            "--remote" => {
                i += 1;
                match args.get(i) {
                    Some(u) if u.starts_with("http://") || u.starts_with("https://") => {
                        remote_url = Some(u.clone())
                    }
                    _ => {
                        eprintln!("--remote 需要一个 http(s):// 地址（如 http://127.0.0.1:17420）");
                        std::process::exit(2);
                    }
                }
            }
            "--token" => {
                i += 1;
                match args.get(i) {
                    Some(t) if !t.trim().is_empty() => remote_token = Some(t.trim().to_string()),
                    _ => {
                        eprintln!("--token 需要一个非空值");
                        std::process::exit(2);
                    }
                }
            }
            "--token-file" => {
                i += 1;
                match args.get(i) {
                    Some(f) => remote_token_file = Some(PathBuf::from(f)),
                    None => {
                        eprintln!("--token-file 需要一个路径");
                        std::process::exit(2);
                    }
                }
            }
            "stix-import" => {
                i += 1;
                match args.get(i) {
                    Some(p) => command = Some(("stix-import".into(), Some(p.clone()))),
                    None => {
                        eprintln!("用法: aisafeguard fed stix-import <签名包.json>");
                        std::process::exit(2);
                    }
                }
            }
            "--san" => {
                i += 1;
                match args.get(i) {
                    Some(v) => fed_sans.push(v.clone()),
                    None => {
                        eprintln!("--san 需要一个值（DNS 名或 IP）");
                        std::process::exit(2);
                    }
                }
            }
            "--apply-update" => {
                i += 1;
                match args.get(i) {
                    Some(d) => apply_update_dir = Some(PathBuf::from(d)),
                    None => {
                        eprintln!("--apply-update 需要一个目录（内含新版 aisafeguard.exe）");
                        std::process::exit(2);
                    }
                }
            }
            "--gui-path" => {
                i += 1;
                match args.get(i) {
                    Some(p) => apply_gui_path = Some(PathBuf::from(p)),
                    None => {
                        eprintln!("--gui-path 需要一个路径");
                        std::process::exit(2);
                    }
                }
            }
            "--relaunch-gui" => apply_relaunch_gui = true,
            "self-update" => {
                if matches!(
                    args.get(i + 1).map(String::as_str),
                    Some("--check" | "check")
                ) {
                    i += 1;
                    command = Some(("self-update".into(), Some("check".into())));
                } else {
                    command = Some(("self-update".into(), None));
                }
            }
            "service" => {
                i += 1;
                match args.get(i).map(|s| s.as_str()) {
                    Some(w @ ("install" | "uninstall" | "start" | "stop" | "install-systemd")) => {
                        command = Some((format!("service-{w}"), None))
                    }
                    _ => {
                        eprintln!(
                            "用法: aisafeguard service install|uninstall|start|stop (Windows)"
                        );
                        eprintln!(
                            "      aisafeguard service install-systemd        (Linux，需 root)"
                        );
                        std::process::exit(2);
                    }
                }
            }
            other => {
                eprintln!("未知参数: {other}");
                eprintln!("用法: aisafeguard [--headless] [--config <path>] [--data-dir <path>]");
                eprintln!(
                    "      aisafeguard verify-log | export-events <out.jsonl> | --print-token | --version"
                );
                eprintln!(
                    "      aisafeguard backup <输出目录> | restore <备份目录>   (A.8.13 备份/恢复)"
                );
                eprintln!("      aisafeguard canary-decode <token>                (蜜饵水印溯源)");
                eprintln!("      aisafeguard service install|uninstall|start|stop   (需管理员)");
                eprintln!(
                    "      aisafeguard self-update [--check]                 (检查/一键升级，Windows)"
                );
                eprintln!(
                    "      aisafeguard gen-signing-key                       (P0-3 生成发布签名密钥对)"
                );
                eprintln!(
                    "      aisafeguard sign-manifest <文件> --key <私钥hex>    (对发布校验和签名，CI 用)"
                );
                eprintln!(
                    "      aisafeguard verify-manifest <文件> --sig <hex> --pubkey <hex> (验发布签名)"
                );
                eprintln!(
                    "      aisafeguard --service                              (由服务管理器调用)"
                );
                std::process::exit(2);
            }
        }
        i += 1;
    }

    // 自更新提权替换体：GUI/CLI 下载好新版后，由 UAC 拉起的新版 exe 走这条路径
    if let Some(dir) = apply_update_dir {
        #[cfg(windows)]
        {
            return update::cmd_apply(&dir, apply_gui_path.as_deref(), apply_relaunch_gui);
        }
        #[cfg(not(windows))]
        {
            let _ = (&dir, &apply_gui_path, apply_relaunch_gui);
            anyhow::bail!("--apply-update 仅支持 Windows");
        }
    }

    // 子命令
    if let Some((cmd, arg)) = command {
        match cmd.as_str() {
            "verify-log" => return cmd_verify_log(resolve_cfg(cfg_path, data_dir)?),
            "canary-decode" => return cmd_canary_decode(resolve_cfg(cfg_path, data_dir)?, arg),
            "export-events" => return cmd_export_events(resolve_cfg(cfg_path, data_dir)?, arg),
            "backup" => {
                let Some(out) = arg else {
                    eprintln!("用法: aisafeguard backup <输出目录>");
                    std::process::exit(2);
                };
                let (cfg, cfg_path) = resolve_cfg(cfg_path, data_dir)?;
                return backup::cmd_backup(&cfg.data_dir(), &cfg_path, Path::new(&out));
            }
            "restore" => {
                let Some(dir) = arg else {
                    eprintln!("用法: aisafeguard restore <备份目录>");
                    std::process::exit(2);
                };
                let (cfg, cfg_path) = resolve_cfg(cfg_path, data_dir)?;
                return backup::cmd_restore(Path::new(&dir), &cfg.data_dir(), &cfg_path);
            }
            "gen-signing-key" => return signing::cmd_gen_signing_key(),
            "sign-manifest" => {
                let Some(joined) = arg else {
                    eprintln!("用法: aisafeguard sign-manifest <文件> --key <私钥hex>");
                    std::process::exit(2);
                };
                let (file, key) = joined
                    .split_once('\u{1}')
                    .expect("参数解析阶段已保证 file\\u{1}key 两段");
                return signing::cmd_sign_manifest(Path::new(file), key);
            }
            "verify-manifest" => {
                let Some(joined) = arg else {
                    eprintln!(
                        "用法: aisafeguard verify-manifest <文件> --sig <签名hex> --pubkey <公钥hex>"
                    );
                    std::process::exit(2);
                };
                let parts: Vec<&str> = joined.split('\u{1}').collect();
                let [file, sig, pub_key] = parts.as_slice() else {
                    eprintln!(
                        "用法: aisafeguard verify-manifest <文件> --sig <签名hex> --pubkey <公钥hex>"
                    );
                    std::process::exit(2);
                };
                return signing::cmd_verify_manifest(Path::new(file), sig, pub_key);
            }
            "self-update" => {
                #[cfg(windows)]
                {
                    return update::cmd_self_update(arg.as_deref() == Some("check"));
                }
                #[cfg(not(windows))]
                {
                    let _ = arg;
                    anyhow::bail!("self-update 仅支持 Windows（Linux 用 install.sh / deploy.sh）");
                }
            }
            "service-install"
            | "service-uninstall"
            | "service-start"
            | "service-stop"
            | "service-install-systemd" => {
                #[cfg(windows)]
                {
                    let r = match cmd.as_str() {
                        "service-install" => service::install(),
                        "service-uninstall" => service::uninstall(),
                        "service-start" => service::start(),
                        "service-stop" => service::stop(),
                        _ => {
                            eprintln!("service install-systemd 仅支持 Linux");
                            std::process::exit(2);
                        }
                    };
                    match r {
                        Ok(()) => println!("✓ 服务操作成功: {}", &cmd["service-".len()..]),
                        Err(e) => {
                            eprintln!("✗ {e}");
                            std::process::exit(1);
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let r = match cmd.as_str() {
                        "service-install-systemd" => install_systemd_unit(),
                        _ => service::unsupported(),
                    };
                    return match r {
                        Ok(()) => Ok(()),
                        Err(e) => {
                            eprintln!("✗ {e}");
                            std::process::exit(1);
                        }
                    };
                }
                #[cfg(windows)]
                return Ok(());
            }
            "fed-init-ca" => {
                // 可选组织名（公章上刻的字，展示用）：fed init-ca [组织名]
                let org_name = arg.unwrap_or_default();
                return fed::cmd_init_ca(&resolve_cfg(cfg_path, data_dir)?.0.data_dir(), &org_name);
            }
            "fed-issue-cert" => {
                let Some(node) = arg else {
                    eprintln!("用法: aisafeguard fed issue-cert <node> [--san <dns|ip> ...]");
                    std::process::exit(2);
                };
                return fed::cmd_issue_cert(
                    &resolve_cfg(cfg_path, data_dir)?.0.data_dir(),
                    &node,
                    &fed_sans,
                );
            }
            "fed-revoke" => {
                let Some(joined) = arg else {
                    eprintln!("用法: aisafeguard fed revoke <节点名|指纹> [原因]");
                    std::process::exit(2);
                };
                let (target, reason) = joined.split_once('\u{1}').unwrap_or((joined.as_str(), ""));
                return match fed::cmd_revoke(
                    &resolve_cfg(cfg_path, data_dir)?.0.data_dir(),
                    target,
                    reason,
                ) {
                    Ok(fp) => {
                        println!("✓ 已吊销 {fp}（协调者立即拒绝其连接）");
                        Ok(())
                    }
                    Err(e) => {
                        eprintln!("✗ {e}");
                        std::process::exit(1);
                    }
                };
            }
            "fed-audit" => {
                let Some(out) = arg else {
                    eprintln!("用法: aisafeguard fed audit <out.json> [--format json|stix]");
                    std::process::exit(2);
                };
                let (cfg, _) = resolve_cfg(cfg_path, data_dir)?;
                return fed::cmd_audit(
                    &cfg.data_dir(),
                    &cfg.fed.node,
                    env!("CARGO_PKG_VERSION"),
                    Path::new(&out),
                    604_800,
                    &audit_format,
                )
                .map_err(|e| anyhow::anyhow!("{e}"));
            }
            "stix-import" => {
                let Some(p) = arg else {
                    eprintln!("用法: aisafeguard stix-import <签名包.json>");
                    std::process::exit(2);
                };
                let data_dir = resolve_cfg(cfg_path, data_dir)?.0.data_dir();
                return fed::cmd_stix_import(&data_dir, Path::new(&p))
                    .map_err(|e| anyhow::anyhow!("{e}"));
            }
            "fed-quarantine" => {
                let Some(joined) = arg else {
                    eprintln!("用法: aisafeguard fed quarantine <node> [原因]");
                    std::process::exit(2);
                };
                let parts: Vec<&str> = joined.split('\u{1}').collect();
                let node = parts.first().copied().unwrap_or_default();
                let lift_fp = parts.get(1).copied().unwrap_or_default();
                let reason = parts.get(2).copied().unwrap_or_default();
                return fed::cmd_quarantine(
                    &resolve_cfg(cfg_path, data_dir)?.0.data_dir(),
                    node,
                    lift_fp,
                    reason,
                )
                .map_err(|e| anyhow::anyhow!("{e}"));
            }
            "fed-expect" => {
                let Some(joined) = arg else {
                    eprintln!("用法: aisafeguard fed expect <node> <指纹>");
                    std::process::exit(2);
                };
                let (node, fp) = joined.split_once('\u{1}').unwrap_or((joined.as_str(), ""));
                return fed::cmd_expect(&resolve_cfg(cfg_path, data_dir)?.0.data_dir(), node, fp)
                    .map_err(|e| anyhow::anyhow!("{e}"));
            }
            _ => unreachable!(),
        }
    }

    if print_token {
        // 供部署脚本取回本地 API token（本机操作员自用）
        let (cfg, _) = resolve_cfg(cfg_path, data_dir)?;
        println!("{}", load_or_create_token(&cfg.data_dir())?);
        return Ok(());
    }

    if service_mode {
        #[cfg(windows)]
        return service::dispatch();
        #[cfg(not(windows))]
        return service::unsupported();
    }

    // ---------- 引擎形态 ----------
    if headless {
        let (cfg, cfg_path) = resolve_cfg(cfg_path, data_dir)?;
        let bundle = assemble_engine(cfg, cfg_path)?;
        println!("AI-SafeGuard {VERSION} headless 运行中");
        println!(
            "  API:      http://127.0.0.1:{}  (Bearer token: 凭据管理器 AISafeGuard/api-token，或 --print-token)",
            bundle.cfg.api.port
        );
        println!("  数据目录: {:?}", bundle.cfg.data_dir());
        println!("  Ctrl+C 退出");
        rt_wait_ctrl_c(&bundle)?;
        println!("正在停止…");
        bundle.engine.honeypot.stop();
        Ok(())
    } else {
        #[cfg(feature = "gui")]
        {
            // GUI：显式 --remote → 连任意节点 API（SSH 隧道场景，最高优先）；
            // 已提权 → 内嵌引擎；未提权 → 优先连接提权服务；
            // 无服务 → 自动弹 UAC 请求管理员权限（拒绝则未提权内嵌回退，防火墙功能受限）
            let console: Arc<dyn Console> = if let Some(url) = remote_url.clone() {
                let token = match (remote_token.clone(), remote_token_file.clone()) {
                    (Some(t), _) => t,
                    (None, Some(f)) => std::fs::read_to_string(&f)
                        .map(|s| s.trim().to_string())
                        .map_err(|e| anyhow::anyhow!("读取 {} 失败: {e}", f.display()))?,
                    (None, None) => {
                        anyhow::bail!(
                            "--remote 需要 --token <值> 或 --token-file <路径> 提供节点 token"
                        )
                    }
                };
                let rc = remote::RemoteConsole::with_base(url.clone(), token);
                rc.status()
                    .map_err(|e| anyhow::anyhow!("远程节点 {url} 不可达: {e}"))?;
                println!("远程控制台模式：{url}");
                Arc::new(rc)
            } else if aisafeguard_firewall::create_backend().is_elevated() {
                let (cfg, cfg_path) = resolve_cfg(cfg_path, data_dir)?;
                println!("内嵌引擎模式（管理员）");
                embedded_console(cfg, cfg_path)?
            } else if let Some(rc) = remote::probe_service() {
                println!("远程控制台模式：已连接 AI-SafeGuard 服务");
                Arc::new(rc)
            } else {
                #[cfg(windows)]
                if !uac_child && try_relaunch_elevated() {
                    // UAC 已同意、提权实例已拉起：本进程退出
                    return Ok(());
                }
                if uac_child {
                    println!("提权未成功，以普通权限继续（防火墙功能受限）");
                } else {
                    println!("未检测到提权服务，回退内嵌模式（防火墙功能需管理员）");
                }
                let (cfg, cfg_path) = resolve_cfg(cfg_path, data_dir)?;
                embedded_console(cfg, cfg_path)?
            };
            gui::run(console)
        }
        #[cfg(not(feature = "gui"))]
        {
            // P2-10 平台-形态绑定：headless 构建（Linux musl 产物）未编译桌面
            // GUI——裸跑没有窗口可开，--remote 远程控制台是桌面 GUI 的连接模式，
            // 同样没有承载面。打印用法后退出（exit 2 = 用法错误），不静默。
            if remote_url.is_some() || remote_token.is_some() || remote_token_file.is_some() {
                eprintln!(
                    "--remote/--token/--token-file 在本产物不可用：headless 构建未编译桌面 GUI，远程控制台依赖 GUI 承载"
                );
            }
            eprintln!("本产物为 headless 构建（未编译桌面 GUI），桌面窗口模式不可用。");
            eprintln!("用法：");
            eprintln!("  aisafeguard --headless               前台运行引擎（Ctrl+C 退出）");
            eprintln!(
                "  aisafeguard service install-systemd  注册 systemd 服务开机自启（Linux，需 root）"
            );
            eprintln!(
                "  管理界面：引擎运行后浏览器打开 Web 控制台 http://127.0.0.1:<api.port>/（端口 = 配置 [api].port，默认 7420）"
            );
            std::process::exit(2)
        }
    }
}

/// Windows：以管理员身份重启自身（UAC 弹窗，0.5.12）。PowerShell Start-Process
/// -Verb RunAs 触发系统提权对话框；std CommandExt::creation_flags 是安全 API，
/// 不破 forbid(unsafe_code)。返回 true = 提权实例已拉起（调用方应退出本进程）；
/// false = 用户拒绝 UAC 或 PowerShell 不可用（调用方按未提权继续）。
#[cfg(all(windows, feature = "gui"))] // 仅 GUI 形态走 UAC 提权链
fn try_relaunch_elevated() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--uac-child")
        .chain(["--uac-child".to_string()])
        .collect();
    // PowerShell 单引号字符串不插值：' → '' 转义，避免路径里的 $ / 空格踩坑
    let ps_quote = |v: &str| format!("'{}'", v.replace('\'', "''"));
    let arglist = args
        .iter()
        .map(|a| ps_quote(a))
        .collect::<Vec<_>>()
        .join(", ");
    let script = format!(
        "Start-Process -FilePath {} -ArgumentList @({}) -Verb RunAs",
        ps_quote(&exe.to_string_lossy()),
        arglist
    );
    let status = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    match status {
        Ok(s) if s.success() => {
            println!("已请求管理员权限…");
            true
        }
        _ => false,
    }
}

/// 内嵌控制台组装。runtime 故意泄漏：所有引擎后台任务（蜜罐监听/API/事件入库/
/// TTL 清扫）都跑在 `EngineBundle.rt` 上，bundle 在本函数返回后即销毁——若 runtime
/// 随之 drop，任务全部被中止，引擎只剩同步读（GUI 显示的「监听中」来自配置快照，
/// 是假象；0.2 服务化引入 bundle 起的静默僵尸）。GUI 进程生命周期 = runtime
/// 生命周期，泄漏先例同 init_tracing 的 guard（std::mem::forget）。
#[cfg(feature = "gui")] // 仅被 GUI 形态的 else 分支调用
fn embedded_console(cfg: AppConfig, cfg_path: PathBuf) -> anyhow::Result<Arc<dyn Console>> {
    let bundle = assemble_engine(cfg, cfg_path)?;
    std::mem::forget(bundle.rt);
    Ok(Arc::new(engine::EmbeddedConsole(bundle.engine)))
}

fn resolve_cfg(
    cfg_path: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> anyhow::Result<(AppConfig, PathBuf)> {
    let cfg_path = cfg_path.unwrap_or_else(AppConfig::default_path);
    let (mut cfg, created) = AppConfig::load(&cfg_path)?;
    if let Some(d) = data_dir {
        cfg.general.data_dir = d; // CLI 优先于配置文件，但不写回
    }
    std::fs::create_dir_all(cfg.data_dir())?;
    if created {
        println!("已生成默认配置: {}", cfg_path.display());
    }
    Ok((cfg, cfg_path))
}

/// H210 蜜饵水印溯源：`aisafeguard canary-decode <token>`。
/// 密钥来源与引擎侧一致：配置 [honeypot.canary].key 优先，否则读
/// <data_dir>/honeypot/canary.key（跨节点溯源需拷贝密钥文件或配相同密钥）。
fn cmd_canary_decode((cfg, _): (AppConfig, PathBuf), token: Option<String>) -> anyhow::Result<()> {
    let Some(token) = token.filter(|t| !t.trim().is_empty()) else {
        anyhow::bail!("缺少 token 参数（用法: aisafeguard canary-decode <token>）");
    };
    let key = if !cfg.honeypot.canary.key.is_empty() {
        cfg.honeypot.canary.key.clone()
    } else {
        let path = cfg.data_dir().join("honeypot").join("canary.key");
        std::fs::read_to_string(&path)
            .map(|s| s.trim().to_string())
            .map_err(|e| {
                anyhow::anyhow!(
                    "读取水印密钥失败 {}: {e}（跨节点溯源需拷贝密钥文件，或用 --data-dir 指向密钥所在数据目录）",
                    path.display()
                )
            })?
    };
    let payload = aisafeguard_core::canary::decode_token(key.as_bytes(), token.trim())
        .map_err(|e| anyhow::anyhow!("解码失败: {e}"))?;
    let ts = chrono::DateTime::from_timestamp(payload.ts, 0)
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| payload.ts.to_string());
    println!("蜜饵水印解码成功");
    println!("  来源节点: {}", payload.node);
    println!("  投放时间: {ts}");
    println!("  蜜饵资源: {}", payload.res);
    Ok(())
}

fn cmd_verify_log((cfg, _): (AppConfig, PathBuf)) -> anyhow::Result<()> {
    let store = Store::open(&cfg.db_path())?;
    let report = store.verify_chain()?;
    if report.ok {
        println!(
            "✓ 哈希链完整：{}/{} 条事件校验通过",
            report.rows, report.rows
        );
        println!("{}", aisafeguard_store::ChainReport::OFF_CHAIN_NOTE);
    } else {
        eprintln!(
            "✗ 哈希链损坏：第 {} 条事件校验失败（共检查 {} 条）——事件可能被篡改或删除",
            report.broken_at.unwrap_or_default(),
            report.rows
        );
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_export_events((cfg, _): (AppConfig, PathBuf), out: Option<String>) -> anyhow::Result<()> {
    let out = PathBuf::from(out.expect("export 输出路径"));
    let store = Store::open(&cfg.db_path())?;
    let rows = store.recent_events(u32::MAX, None)?;
    // 导出件默认再洗一遍凭据：AI 攻击面为了「按需查看真实 key」在 payload 里保留了
    // Bearer 形态的明文，而导出件是最容易流出去的形态（发厂商分析、上传工单、拷进
    // 别处）。这里按外发口径统一脱敏；本地库、DB 备份与归档保留完整证据。
    let mut f =
        std::fs::File::create(&out).map_err(|e| anyhow::anyhow!("创建导出文件失败: {e}"))?;
    let mut n = 0usize;
    for mut r in rows {
        r.payload = crate::forward::redact_secret_fields(&r.payload);
        r.summary = crate::forward::redact_secret_fields(&r.summary);
        let line = serde_json::to_string(&r)?;
        use std::io::Write as _;
        writeln!(f, "{line}").map_err(|e| anyhow::anyhow!("写入导出失败: {e}"))?;
        n += 1;
    }
    println!("已导出 {n} 条事件（含哈希字段）→ {}", out.display());
    println!("凭据已按外发口径脱敏（本地库保留完整证据；需要原文请直接查本地 DB）");
    Ok(())
}

/// 服务模式：引擎钉死在 ProgramData 数据目录（LocalSystem 的 LOCALAPPDATA
/// 是 systemprofile 私有目录，DB/日志落那里用户无法 inspect），token 发布为
/// 用户可读文件供 GUI 远程模式使用，直到 SCM 发出停止信号。
/// `set_running` 在引擎就绪后被调用（向 SCM 报告 Running）。
pub fn run_engine_until_stop(
    stop: &std::sync::mpsc::Receiver<()>,
    set_running: &dyn Fn(),
) -> anyhow::Result<()> {
    let data_dir =
        service::service_data_dir().ok_or_else(|| anyhow::anyhow!("PROGRAMDATA 环境变量不可用"))?;
    std::fs::create_dir_all(&data_dir)?;
    let cfg_path = data_dir.join("config.toml");
    let (mut cfg, _) = AppConfig::load(&cfg_path)?;
    cfg.general.data_dir = data_dir.clone(); // 钉死：LocalSystem 的默认目录不可用
    let bundle = assemble_engine(cfg, cfg_path)?;
    std::fs::write(data_dir.join("api-token"), &bundle.engine.token)?;
    set_running();
    loop {
        match stop.recv_timeout(Duration::from_millis(500)) {
            Ok(()) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    bundle.engine.honeypot.stop();
    Ok(())
}

struct EngineBundle {
    engine: Arc<EngineHandle>,
    cfg: AppConfig,
    #[allow(dead_code)]
    rt: tokio::runtime::Runtime,
}

fn assemble_engine(cfg: AppConfig, cfg_path: PathBuf) -> anyhow::Result<EngineBundle> {
    let data_dir = cfg.data_dir();
    std::fs::create_dir_all(&data_dir)?;
    init_tracing(&data_dir)?;

    let store = Arc::new(Store::open(&cfg.db_path())?);
    // 审计 run-1 F2：进程崩溃可能遗留 applying 状态的建议（无人持有认领），
    // 启动时退回 pending；迁移/重链已在 Store::open 完成
    store.sweep_stuck_applying()?;
    // 事件保留与归档（F795 方案 B）：retention_days=0 = 永不修剪；
    // 归档目录空 = <数据目录>/archive，被修剪事件先整行 JSONL 追加再删除
    let retention = cfg.store.event_retention_days;
    if retention > 0 {
        let archive_dir = if cfg.store.archive_dir.is_empty() {
            data_dir.join("archive")
        } else {
            std::path::PathBuf::from(&cfg.store.archive_dir)
        };
        let pruned = store.prune_events(retention, Some(&archive_dir))?;
        if pruned > 0 {
            tracing::info!(
                "清理 {pruned} 条超过 {retention} 天的事件（已归档至 {}）",
                archive_dir.display()
            );
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let bus = EventBus::new(2048);
    // 防火墙执行器：平台后端兜底；Linux 上 [xdp].enabled 时叠加 XDP 快速层
    // （组合执行器：全部规则 nftables 兜底，IP 级入站规则镜像进 eBPF map 微秒级生效）
    let (firewall, xdp): (
        std::sync::Arc<dyn aisafeguard_firewall::Firewall>,
        Option<std::sync::Arc<aisafeguard_xdp::composite::CompositeFirewall>>,
    ) = {
        let base = aisafeguard_firewall::create_backend();
        #[cfg(target_os = "linux")]
        {
            if cfg.xdp.enabled {
                use aisafeguard_xdp::composite::{CompositeFirewall, XdpMode};
                if !cfg.xdp.valid_mode() {
                    bus.publish(SecurityEvent::engine(
                        "error",
                        format!(
                            "XDP 模式非法：{}（可用 skb | native），快速层未启用",
                            cfg.xdp.mode
                        ),
                    ));
                    (base, None)
                } else {
                    let composite = std::sync::Arc::new(CompositeFirewall::new(base));
                    let mode = XdpMode::parse(&cfg.xdp.mode).unwrap_or(XdpMode::Skb);
                    match composite.attach_fast(&cfg.xdp.iface, mode) {
                        Ok(()) => {
                            tracing::info!(
                                "XDP 快速执行层已附加（{} / {} 模式）",
                                cfg.xdp.iface,
                                mode.as_str()
                            );
                            bus.publish(SecurityEvent::engine(
                                "info",
                                format!(
                                    "XDP 快速执行层已附加（{} / {} 模式）：IP 级入站封禁内核直丢",
                                    cfg.xdp.iface,
                                    mode.as_str()
                                ),
                            ));
                            let xdp = std::sync::Arc::clone(&composite);
                            (composite, Some(xdp))
                        }
                        Err(e) => {
                            tracing::error!("XDP 快速执行层未启用: {e}");
                            bus.publish(SecurityEvent::engine(
                                "error",
                                format!("XDP 快速执行层未启用（nftables 兜底不受影响）: {e}"),
                            ));
                            (composite, None)
                        }
                    }
                }
            } else {
                (base, None)
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            (base, None)
        }
    };
    let token = load_or_create_token(&data_dir)?;

    // 事件流水 → SQLite（含哈希链计算，失败只记日志不拖垮总线）。
    // F310：stix 导入的 IOC 命中本地事件流时打 ioc-hit 标签（只告警不改行为）。
    // P0-2：先在此订阅占住起点（启动期事件不丢），任务在 EngineHandle 建好后
    // 拉起——lag 要走 engine::handle_bus_lag，需要引用共享计数器
    let mut persist_rx = bus.subscribe();

    let honeypot = rt.block_on(async {
        aisafeguard_honeypot::start(&cfg.honeypot, bus.clone(), &cfg.data_dir())
    });
    if !cfg.honeypot.enabled {
        bus.publish(SecurityEvent::engine("info", "蜜罐功能已禁用"));
    }

    // 凭证库（0.5.10 H200）：与主库同级的独立文件，启动失败按配置错误处理
    let credentials = Arc::new(CredentialStore::open(
        &cfg.data_dir().join("honeypot").join("credentials.db"),
    )?);
    let engine = Arc::new(EngineHandle {
        cfg: RwLock::new(cfg.clone()),
        cfg_path: cfg_path.clone(),
        store,
        bus: bus.clone(),
        firewall: firewall.clone(),
        detect: Arc::new(aisafeguard_detect::FreqEngine::new()),
        capture: Arc::new(engine::CaptureState::default()),
        rules: Arc::new(engine::RulesState::default()),
        xdp,

        rt: rt.handle().clone(),
        started: Instant::now(),
        ai_running: Arc::new(AtomicBool::new(false)),
        bus_lag_total: AtomicU64::new(0),
        honeypot,
        local_accounts: Arc::new(std::sync::RwLock::new(std::collections::HashSet::new())),
        credentials,
        credential_profile_cache: engine::CredentialProfileCache::new("凭证观测画像"),
        listener_stats_cache: engine::ListenerStatsCache::new("listener 产出"),
        corroboration: Arc::new(std::sync::Mutex::new(
            corroboration::CorroborationEngine::default(),
        )),
        // F500：fed 协议计数（恒 Some；agent/off 角色不增计数，面板展示为空）
        fed_stats: Some(Arc::new(crate::fed::FedStats::default())),
        token,
        version: VERSION,
    });

    // 持久化消费者（订阅点在上面）：事件入库 + IOC 打标；lag 走 handle_bus_lag
    // （计数 + error 留痕 + 空窗事件回流总线，经本消费者入库 = 哈希链留痕）
    {
        let eng = Arc::clone(&engine);
        rt.spawn(async move {
            let mut ioc_cache: (i64, std::collections::HashSet<String>) = (0, Default::default());
            loop {
                match persist_rx.recv().await {
                    Ok(mut ev) => {
                        engine::tag_ioc_hit(&eng.store, &mut ioc_cache, &mut ev);
                        if let Err(e) = eng.store.insert_event(&ev) {
                            tracing::error!("事件入库失败: {e}");
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        engine::handle_bus_lag(&eng, "persist", n);
                    }
                    Err(_) => break,
                }
            }
        });
    }

    // 快路径频次检测 + TTL 自动解封
    engine::spawn_detect_task(&engine);
    engine::spawn_expiry_janitor(&engine);

    // 凭证采集与本地喷洒检测（0.5.10 H200，默认开；[honeypot.credentials] 门控）
    engine::spawn_credential_task(&engine);

    // 规则子集引擎（0.5.0 Batch F，默认关闭）：启动加载 + 文件签名变化整包热重载
    engine::spawn_rules_task(&engine);

    // 采样捕获（检测平台 MVP，默认关闭；不可用时只降级并留痕）
    engine::spawn_capture_task(&engine);

    // 事件外发（0.3.5，默认关闭）：syslog 转发 / webhook 告警 / 暴露面定时扫描
    forward::spawn_syslog_task(&engine);
    forward::spawn_notify_task(&engine);
    forward::spawn_exposure_task(&engine);

    // AI 定时分析（0.4.0 A4 接线）：任务自门控 [ai].enabled，interval/enabled 全热更
    engine.spawn_ai_task();

    // F760-B 系统自审：每日一轮把 7 天指标交给 AI 出改进建议（写评审工单，人工决策）
    engine.spawn_review_task();

    // 威胁情报（默认关闭）：任务自门控 [intel].enabled 且每轮重读配置——
    // 无条件 spawn，热开启才能生效（否则「保存即热更」的提示是状态谎言）
    engine::spawn_intel_task(&engine);
    if !cfg.intel.enabled {
        bus.publish(SecurityEvent::engine(
            "info",
            "威胁情报未启用（[intel].enabled，热开启无需重启）",
        ));
    }

    // 启动时把 DB 中已启用的来源 IP 封禁同步回防火墙
    // （nftables 的 set 是易失的；Windows COM 规则持久，resync 为空实现）
    if let Ok(rules) = engine.store.list_rules() {
        let specs: Vec<aisafeguard_firewall::BlockSpec> = rules
            .iter()
            .filter(|r| r.enabled && !r.remote_ip.is_empty())
            .map(|r| aisafeguard_firewall::BlockSpec {
                direction: if r.direction == "in" {
                    aisafeguard_firewall::Direction::In
                } else {
                    aisafeguard_firewall::Direction::Out
                },
                protocol: r
                    .protocol
                    .parse()
                    .unwrap_or(aisafeguard_firewall::Protocol::Any),
                remote_ip: r.remote_ip.parse::<std::net::IpAddr>().ok(),
                local_port: r.local_port,
                note: r.note.clone(),
                tag: r.tag.clone(),
            })
            .collect();
        if let Err(e) = engine.firewall.resync(&specs) {
            tracing::warn!("防火墙规则同步失败: {e}");
        }
    }

    if cfg.api.enabled {
        let engine = engine.clone();
        rt.spawn(async move { api::serve(engine).await });
    }

    // 组织协同（0.3）：coordinator 起独立 mTLS 监听面（fed 角色属重启项）；
    // agent 上报任务无条件 spawn——任务循环自门控（enabled/role/coordinator
    // 每轮重读），入伙向导（join_import 热写 [fed] 配置）才能「无需重启」兑现
    fed::spawn_fed_agent_task(&engine);
    if cfg.fed.enabled {
        if !cfg.fed.valid_role() || cfg.fed.node.is_empty() {
            bus.publish(SecurityEvent::engine(
                "error",
                format!(
                    "组织协同配置无效：role={} node={:?}",
                    cfg.fed.role, cfg.fed.node
                ),
            ));
        } else {
            match cfg.fed.role.as_str() {
                "coordinator" => {
                    bus.publish(SecurityEvent::engine(
                        "info",
                        format!(
                            "组织协同：本节点为协调者（{}），mTLS 面监听 {}",
                            cfg.fed.node, cfg.fed.listen_addr
                        ),
                    ));
                    // C5 绑定建议（0.4.0）：监听公网地址或所有地址时提示——
                    // 组织面应绑内网；暴露面盘点已把该端口计入
                    if let Ok(addr) = cfg.fed.listen_addr.parse::<std::net::SocketAddr>() {
                        let ip = addr.ip();
                        let public = !ip.is_loopback()
                            && !aisafeguard_core::is_protected_ip(ip)
                            && !ip.is_unspecified();
                        if public || ip.is_unspecified() {
                            bus.publish(SecurityEvent::engine(
                                "warn",
                                "协同面绑定到非内网地址：建议改为内网地址（组织同步不需要公网可达；已入暴露面盘点）",
                            ));
                        }
                    }
                    let eng = engine.clone();
                    let bus = bus.clone();
                    rt.spawn(async move {
                        if let Err(e) = fed::serve_coordinator(eng).await {
                            // 材料缺失/端口占用等只降级留痕，不影响引擎其余功能
                            bus.publish(SecurityEvent::engine(
                                "error",
                                format!("组织协同 mTLS 面未启动：{e}"),
                            ));
                        }
                    });
                }
                "agent" => {
                    if cfg.fed.coordinator.is_empty() {
                        bus.publish(SecurityEvent::engine(
                            "error",
                            "组织协同：agent 需要 coordinator 地址（https://协调者:7421）",
                        ));
                    } else {
                        bus.publish(SecurityEvent::engine(
                            "info",
                            format!(
                                "组织协同：agent {} → {}（mTLS）",
                                cfg.fed.node, cfg.fed.coordinator
                            ),
                        ));
                        fed::spawn_fed_agent_task(&engine);
                    }
                }
                _ => {}
            }
        }
    }

    bus.publish(SecurityEvent::engine(
        "info",
        format!(
            "AI-SafeGuard {VERSION} 已启动：防火墙后端 {}（提权: {}），蜜罐 {} 个监听，频次检测 {}",
            firewall.backend(),
            firewall.is_elevated(),
            engine.honeypot.listeners().len(),
            if cfg.detect.enabled {
                "开启"
            } else {
                "关闭"
            },
        ),
    ));

    Ok(EngineBundle { engine, cfg, rt })
}

fn rt_wait_ctrl_c(bundle: &EngineBundle) -> anyhow::Result<()> {
    bundle.rt.block_on(async {
        // SIGINT（Ctrl+C）+ SIGTERM（systemctl stop/restart——含产品自己的
        // /api/service/restart）：只听 ctrl_c 会让 systemd 停机走默认硬杀，
        // honeypot.stop() 等优雅收尾永不执行
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate())?;
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        #[allow(unreachable_code)]
        {
            Ok::<(), anyhow::Error>(())
        }
    })
}

/// 把已有 token 文件的权限收紧到 0600（仅属主可读写）。
///
/// 读取路径也走这里：升级自旧版本的 0644 文件在命中时被就地收紧。失败带路径
/// 上下文向上抛（fail-fast——不带着同机其他用户可读的 token 继续跑）。
#[cfg(not(windows))]
fn enforce_api_token_perm(path: &Path) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("API token 权限收紧失败: {path:?}"))
}

/// 写入 token 文件并收紧到 0600。
///
/// 创建即 0600（`OpenOptionsExt::mode`，消除 write 后 chmod 的暴露窗口），随后
/// `set_permissions` 兜底「文件此前已存在且 mode 不对」的场景；收紧失败删除
/// 刚写入的文件再报错，不留半成品。
#[cfg(not(windows))]
fn write_api_token_file(path: &Path, token: &str) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("API token 写入失败: {path:?}"))?;
    file.write_all(token.as_bytes())
        .with_context(|| format!("API token 写入失败: {path:?}"))?;
    drop(file);
    if let Err(e) = enforce_api_token_perm(path) {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod token_file_tests {
    use super::{load_or_create_token, write_api_token_file};
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn tmp_data_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aisafeguard-token-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// 创建路径：文件从创建起就是 0600，内容正确。
    #[test]
    fn write_api_token_file_creates_0600() {
        let dir = tmp_data_dir("write");
        let path = dir.join("api-token");
        write_api_token_file(&path, "tok-123").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "tok-123");
        assert_eq!(mode_of(&path), 0o600, "token 文件必须 0600");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 读取路径：旧版本遗留的 0644 文件在命中时被收紧，内容不变。
    #[test]
    fn load_or_create_token_tightens_existing_0644() {
        let dir = tmp_data_dir("load");
        let path = dir.join("api-token");
        std::fs::write(&path, "existing-token").unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        assert_eq!(mode_of(&path), 0o644, "预置旧版本 0644 文件");

        let token = load_or_create_token(&dir).unwrap();
        assert_eq!(token, "existing-token", "命中已有 token 不重写");
        assert_eq!(mode_of(&path), 0o600, "读取路径必须就地收紧权限");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "existing-token",
            "只 chmod，不改内容"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 本地 API token 存凭据管理器（AISafeGuard/api-token），内嵌模式使用。
/// 服务模式不用此函数（token 发布为 ProgramData 文件，见 run_engine_until_stop）。
// Windows 走凭据管理器（data_dir 仅 Linux 分支使用），平台分支各自以块值为返回
#[cfg_attr(windows, allow(unused_variables, clippy::needless_return))]
fn load_or_create_token(data_dir: &Path) -> anyhow::Result<String> {
    // Windows：凭据管理器（跨进程可见）。Linux：keyring v3 无平台特性时是
    // 进程内 mock——token 跨进程不可见且 set 静默"成功"，绝不能用；一律落文件。
    #[cfg(windows)]
    {
        if let Some(t) = secrets::api_token() {
            return Ok(t);
        }
        // 0.1 遗留文件 → 迁入凭据管理器
        let legacy = dirs::data_local_dir()
            .map(|d| d.join("aisafeguard").join("api-token"))
            .filter(|p| p.exists());
        if let Some(p) = legacy {
            let t = std::fs::read_to_string(&p)?.trim().to_string();
            if !t.is_empty() {
                if secrets::set_api_token(&t).is_ok() {
                    std::fs::remove_file(&p)?;
                    tracing::info!("已将 API token 从文件迁入凭据管理器");
                    return Ok(t);
                }
                return Ok(t);
            }
            let _ = std::fs::remove_file(&p);
        }
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        secrets::set_api_token(&token)?;
        return Ok(token);
    }
    #[cfg(not(windows))]
    {
        let p = data_dir.join("api-token");
        if let Ok(t) = std::fs::read_to_string(&p) {
            let t = t.trim().to_string();
            if !t.is_empty() {
                // 升级自旧版本的文件可能仍是 0644：命中即收紧，失败中止启动。
                enforce_api_token_perm(&p)?;
                return Ok(t);
            }
        }
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        write_api_token_file(&p, &token)?;
        tracing::info!("API token 写入 {p:?}（权限已收紧为 0600，仅属主可读写）");
        Ok(token)
    }
}

use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

fn init_tracing(data_dir: &Path) -> anyhow::Result<()> {
    let log_dir = data_dir.join("logs");
    std::fs::create_dir_all(&log_dir)?;
    let appender = tracing_appender::rolling::daily(&log_dir, "aisafeguard.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);
    std::mem::forget(guard); // 程序生命周期与进程一致

    let filter = || {
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"))
    };
    let file_layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false);

    tracing_subscriber::registry()
        .with(filter())
        .with(file_layer)
        .init();
    Ok(())
}
