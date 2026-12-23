# 发布签发流程（P0-3）

发布完整性 = SHA-256 清单 + ECDSA P-256 签名。CI 除对每个发布物附带 `.sha256`
签出 `.sha256.sig` 外，还生成并签名更新清单 `aisafeguard-update.json`（版本、tag、
两平台产物名/sha256/size，版本绑定）。客户端自更新只接受清单签名有效且版本高于
当前版本的发布：**缺少签名、签名不符、产物哈希/大小不符均为硬失败**，不再有
“存量 release 跳过验签”的分支。

## 密钥体系

- 算法：ECDSA P-256（ring）。签名 = fixed-width 64 字节 R||S（ring 原生格式，
  非 openssl DER——CI 用 aisafeguard 自家二进制自签自验，无 DER 转换歧义）。
- 私钥：PKCS#8 DER hex（`gen-signing-key` 产出）。只存 GitHub Secret
  `AISAFEGUARD_SIGNING_KEY`，不入库、不入日志、不进 chat。私钥丢失 = 无法再签出
  可被当前客户端验签的发布物，只能换 keypair 并重走一次性配置。
- 公钥：非压缩点 hex（65 字节，`04||X||Y`），嵌入
  `crates/aisafeguard-app/src/update.rs` 的 `SIGNING_PUBKEY_HEX`，随二进制分发。
  当前启用 keypair 的公钥指纹（2026-11-21 生成，发布页公示，供人工核对公钥未被调包）：
  `fc62496cb7385b7c857d52f4c9811082025cc6830d88dd325e3ab005ad6b8ace`
- 已知限制：私钥 hex 以 `String` 存在于 `sign-manifest`/`gen-signing-key` 进程
  内存直至退出，无法 zeroize（ring 不提供擦除接口，hex 载入即成堆上明文）。
  两个命令都是离线维护者工具、进程秒级退出，不常驻内存、不落盘，可接受；
  若未来做成常驻服务需重新评估。

## 一次性配置

1. 本机生成密钥对（离线操作）：

   ```
   aisafeguard gen-signing-key
   ```

   记下输出的私钥 hex、公钥 hex、公钥指纹。
2. GitHub 仓库 → Settings → Secrets and variables → Actions → New repository
   secret：Name 填 `AISAFEGUARD_SIGNING_KEY`，Secret 值 = 私钥 hex。
3. 把公钥 hex 填入 `update.rs` 的 `SIGNING_PUBKEY_HEX`（当前已配置真实公钥，
   指纹见上）。客户端强制校验更新清单签名，缺签名/签名不符直接拒绝更新。

## 日常发布（CI 自动签名）

```
git tag v0.9.0 && git push origin v0.9.0
```

build.yml 的 release job：双平台构建 → 下载产物 → 生成
`dist/aisafeguard-update.json`（`scripts/gen-update-manifest.py`）→ 用 build-linux
产物里的 aisafeguard 对三个 `.sha256` 与更新清单逐文件签名 → 一并上传 Release。
`AISAFEGUARD_SIGNING_KEY` 未配置时 CI 打 warning 跳过签名；客户端自更新会拒绝
无签名清单（手动下载/install.sh/deploy.sh 不受影响）。

**Gitee 镜像（国内主源，验签同样生效）**：CI 签名完成后跑
`bash scripts/gitee-release.sh <tag>`，脚本从 GitHub Release 下载产物
（含 `.sig`、`aisafeguard-update.json` 与 `aisafeguard-update.json.sig`）镜像到
Gitee Release。镜像顺序必须先 GitHub 后 Gitee：签名只发生在 GitHub CI，先镜像后
签名会漏掉 `.sig` 资产。客户端 Gitee/GitHub 源走同一条验签与版本比较路径。

## 应用内自更新（0.9.8+）

- **清单**：`aisafeguard-update.json` 必须含 `schema:1`、`version`、`tag`（`v` +
  version）及当前平台产物（`linux.file=aisafeguard` /
  `windows.file=aisafeguard-windows-x64.zip`），sha256 为 64 位 hex、size > 0。
- **Windows**：GUI 启动约 60 秒后后台检查，之后每 24 小时；失败 6 小时重试；发现
  新版本自动下载到 `%LOCALAPPDATA%\\aisafeguard\\updates` 并写 `pending.json`，
  跨重启保留，启动与安装前重新校验签名 + 大小 + sha256。就绪后侧栏/设置页提示；
  点击后弹出一次 UAC：停服务 → 备份 → 替换服务二进制 → 重启；启动失败自动回滚
  旧版并重启；界面副本同步刷新后用 explorer 非提权重开。
- **Linux**：`sudo aisafeguard self-update [--check]` 共用同一清单/缓存/验签核心；
  默认下载并验证后，若存在 systemd `aisafeguard` 服务则停服务 → 备份 → 原子替换
  → 重启并做 `--version` 检查，失败自动回滚；未安装 systemd 时仅替换当前二进制
  并提示手动重启。headless 服务内不自动重启自身（避免被自身 cgroup 停止误杀）。
- **调试**：`AISAFEGUARD_UPDATE_SOURCE=auto|gitee|github` 指定源；
  `AISAFEGUARD_UPDATE_DIR` 指定缓存目录；`AISAFEGUARD_UPDATE_FIRST_CHECK_SECS` /
  `AISAFEGUARD_UPDATE_INTERVAL_SECS` / `AISAFEGUARD_UPDATE_RETRY_SECS` 调整 GUI
  后台定时（仅调试/测试用）。

## 手动验签（下载后核对，可选）

```
# 1) 常规校验和（zip 本体）
sha256sum -c aisafeguard-windows-x64.zip.sha256

# 2) 对 .sha256 清单本身验签（清单与签名配对，防同源调包）
aisafeguard verify-manifest aisafeguard-windows-x64.zip.sha256 \
  --sig "$(cat aisafeguard-windows-x64.zip.sha256.sig)" \
  --pubkey <发布页公示的公钥 hex>
```

`verify-manifest` 退出码 0 = 通过；非 0 = 清单或签名被替换，请勿使用该发布物。

## musl 静态链接（spike 2026-11-21 → 0.9-B 已落地 2026-12）

**0.9-B 已落地（2026-12）：正式 Release 构建切 musl——v0.9.0 起的 Linux 产物
为静态 PIE（首个静态构建版本，tag 随本版打），CI 实跑与静态性验证以 v0.9.0
发布产物为准（下载产物 `ldd` 核对即可复核）**（build.yml build-linux 已加
musl-tools + rustup target + `--target` 参数，并新增 fail-closed 静态性验证
步骤；见下方「结论」）。
以下为 spike 阶段（2026-11-21）的实测记录。

plan 0.9-B 项。v0.8.3 glibc 前向不兼容事故（LESSONS 2026-11-15：runner 漂到
glibc 2.43、24.04 部署机 2.39，二进制启动即崩防护下线）的终极解验证——
当前解法是钉 `runs-on: ubuntu-24.04`，musl 若可行则连这个对 runner 漂移的
信任都可以去掉。spike 在生产 VPS（Ubuntu 24.04.5，1 核）/tmp 内完成，
未触碰生产服务与二进制；musl-tools 与 rustup target 留存无害。

### 构建结果：一次通过，零代码改动，零 CC 配置

环境：rustc 1.99.0 / musl-gcc（gcc 13.3.0 wrapper）。仓库原样浅克隆，
`cargo build --release --target x86_64-unknown-linux-musl --bin aisafeguard`
直接成功（23m08s，1 核 VPS；CI runner 会显著更快），未设任何 `CC*` 环境变量，
cc crate 自动找到 musl 工具链。预判的坑点全部没踩：

| 风险点 | 结果 |
|---|---|
| ring 0.17（rustls/rcgen/签名同栈） | musl 编译通过 |
| aya 0.13（XDP/eBPF，Linux 目标必编） | 编译通过 |
| rusqlite bundled（libsqlite3-sys C 编译） | 编译通过，运行正常 |
| eframe/egui/winit/accesskit（无 gui gate，无条件编入） | 全栈编译通过 |
| rfd / russh(ring) / rustls / reqwest(rustls) / notify / sysinfo | 编译通过 |

### 体积与静态性

- musl 产物 40,484,512 字节（40.48 MB）vs 生产 gnu 0.8.3 二进制 40,500,880
  字节（40.5 MB）——几乎持平（strip + thin LTO 两者同开）。
- `file`：static-pie linked；`ldd`：statically linked；`readelf -d`：
  无任何 NEEDED 条目。全静态 + PIE，ASLR 保留。
- 构建中间产物 target/ 约 1.6G（CI 缓存口径参考）。

### 运行验证（VPS 实测）

- `aisafeguard --version`：正常输出 0.8.3，exit 0。
- `aisafeguard verify-log --data-dir <空目录>`：exit 0，「哈希链完整：
  0/0 条事件校验通过」，并自动建库——bundled SQLite 链接与运行时行为正常。

### 注意点

- **DNS 解析**：musl 用内置 resolver，直读 `/etc/resolv.conf` 与 `/etc/hosts`，
  不走 nsswitch——静态链接二进制本来也不能 dlopen glibc NSS 模块，所以这不是
  musl 新增的限制。本项目只做普通 A/AAAA 查询（AI 端点、GitHub/Gitee、fed 节点
  域名），行为无差异；若未来遇到 systemd-resolved 通配域、LDAP/mDNS 类企业
  解析需求才需要重新评估。
- **与 gui gate（P2-10）的关系**：本 spike 未依赖 gui gate，egui 树在 musl 下
  完整编译通过——两件事正交。若日后实施 gui gate（headless 314 包 vs 全量
  417 包），musl 产物还能再瘦一圈。
- 静态二进制对 systemd 部署、deploy.sh 回滚逻辑、CI 签名流程均无影响。

### 结论：正式 Release 构建已切 musl（0.9-B 已落地，2026-12）

spike 验证为零代码改动、体积持平、全静态彻底消除「构建机 glibc ≥ 部署机」
这一整类供应链漂移事故，运行验证通过——据此正式 Release 构建切 musl。
build.yml build-linux 已实施（CI 落地步骤不是零配置）：`apt install
musl-tools` + `rustup target add x86_64-unknown-linux-musl` + `--target`
参数（target 挂到仓库根 rust-toolchain.toml 钉版链——该步之后 default 链虽已
切 nightly，但目录内 rust-toolchain.toml 优先于 default，省略 `--toolchain`
也不会装错；2026-12 起工具链由该文件钉死 1.100.1，发版构建不再随 stable 漂移）
（runner 镜像默认没有 musl-tools——spike 第一步就是装它），另加 fail-closed
静态性验证步骤：`ldd` 报 not a dynamic executable / `readelf -d` 无 NEEDED
才通过，产物回退动态链接即硬失败，挡在发布前。

ubuntu-24.04 的 runs-on 钉版随之从"必要守门"降级为"工具链一致性偏好"：静态
产物已不依赖构建机 glibc，钉版仍保留以固化 llvm-19（eBPF 重编）/musl-gcc
版本，不做自动漂移升级。

musl 构建的最终验证 = v0.9.0 tag 构建的 CI 实跑 + 发布产物 ldd 检查。
