# AI-SafeGuard 改进计划（plan.md）

> 生成于 2026-11-19，基于 software-architect 架构评估（全量 10 crates / 约 4.1 万行 Rust /
> docs 与 CI 全量通读）+ 会话遗留事项。当前版本 v0.9.2（生产 VPS 单节点运行中）。
> 完成一项就把对应条目打 ✅ 并在 CHANGELOG 留痕；本文件不替代 ROADMAP（能力向），
> 只承载「接下来要做的改进」。

## 结论先行

架构质量高于同规模独立项目平均水准：依赖图无环、Firewall trait 刻意收窄、
快/慢双路径准入有文档钉住、事件哈希链版本化、THREAT_MODEL 对残余风险诚实。
主要债务集中在三处：

1. **运维成熟度**——备份/恢复缺失（COMPLIANCE A.8.13 从 0.2 拖到现在）、
   无 metrics 端点、升级回滚只保二进制不保数据库
2. **两个上帝文件**——store/lib.rs 3,377 行（11 张表全生命期）、
   app/engine.rs 4,117 行 / fed.rs 2,941 行开始侵蚀模块化红利
3. **更新信任链未闭环**——发布物只有同源 sha256 无签名，Windows 自更新是
   产品内建路径，信任链断点最大的一处

v0.8.3 发布事故（runner glibc 前向不兼容 → 防护静默下线）实证了：
**0.9 的边际收益最高处不是新检测能力，而是"防自己下线"的运维收口。**

## 改进点 Top 10

### P0（安全 / 稳定性）

- [x] **P0-1 deploy.sh 升级流程补数据库快照 + 新二进制预检** ✅ 2026-11-21（subagent 实现 + 独立审查两轮 PASS：credentials 路径/回滚顺序/systemctl 容错/verify-log 守门 7 项修复，VPS _selftest 实测）
  - 现状：deploy.sh 只备份二进制；DB 被 v0.8.3 的全量重链改写后回滚旧 exe
    会出现新旧口径混写 verify-log 的风险（store/lib.rs:563-579 rechain_all）
  - 方案：换装前 `sqlite3 .backup` 到带版本号目录；回滚分支同时恢复 DB；
    换装前先跑 `/tmp/aisafeguard.new --version` 冷启动验证
  - 工作量 0.5-1 天，风险低

- [x] **P0-2 事件总线 lag 从"日志"升级为"信号"** ✅ 2026-11-21（第一步落地：bus_lag_total + handle_bus_lag + persist/detect/creds 三消费者统一 + StatusReport 暴露 + 订阅点前移；mpsc 迁移为后续步骤）
  - 现状：持久化与检测消费者 lag 只打 tracing warn（main.rs:924-926、
    engine.rs:1651-1653）——对哈希链审计产品意味着**证据空窗无告警**
  - 方案（两步）：先做 lag 计数器进 StatusReport + 超阈值发 Engine error 事件
    （走既有 webhook 外发）；后续把持久化消费者迁专用 mpsc（broadcast 留给
    GUI/API 这类可容忍丢失的消费者）
  - 工作量 1-2 天（专用队列含回归 2-3 天），风险中

- [x] **P0-3 发布物与自更新签名** ✅ 2026-11-21（ECDSA P-256 ring：gen-signing-key/sign-manifest/verify-manifest 三子命令 + update.rs 三态验签 + build.yml release 签名 + Gitee 镜像 .sig 同路径；审查两轮，修复 hex_decode 多字节 panic 与 Gitee .sig 镜像缺失。**用户一步**：gen-signing-key → 私钥配 GitHub Secret `AISAFEGUARD_SIGNING_KEY` → 公钥填 update.rs `SIGNING_PUBKEY_HEX`，之后 tag 即自动签名）
  - 现状：update.rs 双源下载 + 同源 sha256，sha 可被同源替换；
    ROADMAP.md:52 的签名条目悬置 4 个月
  - 方案：ECDSA P-256 签名发布 manifest（ring 已在依赖树，复用 F100 fed
    签名基建）；update.rs 应用前验签；公钥指纹进 README/发布页
  - 工作量 2-4 天，风险低；需一并写清签名密钥保管流程

### P1（架构健康）

- [x] **P1-4 store/lib.rs 按表域拆分** ✅ 2026-11-21（3,377→lib.rs 1,742+11 模块，pub 签名 100 条拆前后 diff 空、104 函数守恒、迁移一行未改、渐进式每域即测，workspace 336 测试全绿；审查 PASS 独立复验签名守恒。容错收窄=后续独立任务未动）
  - 现状：单文件 3,377 行；lib.rs:538 对迁移错误**无差别忽略**——磁盘满/
    锁死/损坏同样被吞，只留半迁移状态
  - 方案：按表域拆五模块（events含链/rules/proposals/fed_members+org/intel）；
    迁移处区分"列已存在"（可忽略）与其他错误（fail-fast）。
    **不引入迁移框架**（AGENTS 第 2 条，枚举式幂等迁移是当前正确选择）
  - 工作量 2-3 天，风险低

- [ ] **P1-5 fed 域抽 aisafeguard-fed crate（按 plan 时机暂缓：下次动 fed 协议时顺手做，Rule of Three 已满足）**
  - 现状：app/src/fed.rs 2,941 行 = 协议 + mTLS 服务端 + agent 客户端 + PKI CLI
  - 方案：收编 fed.rs + fedproto.rs + corroboration.rs + stix.rs；app 只留装配。
    时机：**下次动 fed 协议时顺手做**（Rule of Three 已满足）
  - 工作量 3-5 天，风险中（Console trait 与 FedPanel 类型归属需重新切线）

- [x] **P1-6 /api/metrics + 防护存活外显** ✅ 2026-11-21（text/plain 零依赖 Prometheus 风格、Bearer 同口径受保护、14 指标含 bus_lag/listener_up 逐项/db_size/xdp_attached；deploy.sh 健康检查消费留待下次部署时切换；cron+curl 心跳配方待补进文档）
  - 现状：无 metrics；v0.8.3 事故形态正是"防护下线无人知"
  - 方案：text/plain 输出 events_total/detections_total/auto_block_total/
    bus_lag/listener_up(11)/db_size/xdp_attached；deploy.sh 健康检查改消费它；
    文档给 cron+curl 心跳外发配方（配合既有 webhook）
  - 工作量 2-3 天，风险低

- [x] **P1-7 `aisafeguard backup` / `restore` 子命令（A.8.13 收口）** ✅ 2026-11-21（VACUUM INTO 在线快照含 WAL、restore 整体 sha256 校验不做半恢复 + zip-slip 全形态拒绝（Windows 实测）+ .restore-bak 留痕 + 恢复后自动 verify-log + 跨机 data_dir 告警 + canary.key 收录；6 单测）
  - 现状：COMPLIANCE.md:36 唯一从 0.2 拖到现在的 P0 合规项
  - 方案：一条命令打包 config.toml + DB 快照 + credentials.db + fed 证书目录；
    restore 反向；不做加密不做云上传（输出 manifest + sha256，保管是运营者的事）
  - 工作量 2-3 天，风险低

- [x] **P1-8 快路径容量预留（只记录，不动手）** ✅ 2026-11-21（NGFW_EVOLUTION.md 容量适应度函数小节：两条触发线 20 万次/日 与 p99>100ms、既定方案、观测走 /api/metrics；审查核实行号属实）
  - 现状：handle_detection 热路径同步 3 次 SQLite 查询（engine.rs:1415-1443）；
    FreqEngine 全局单锁（detect/lib.rs:63）
  - 方案：写两条适应度函数进 NGFW_EVOLUTION.md §2.4 附注——蜜罐命中 > 20 万/日
    或检测判定 p99 > 100ms 时再做（a) fp/阶梯查询出热路径 (b) 按 listener 分片。
    现在做 = 过早抽象（AGENTS 第 2 条）
  - 工作量：记录 0.5 天；真做 3-5 天

### P2（体验与效率）

- [x] **P2-9 Web 控制台加固收尾** ✅ 2026-11-21（esc 34→52 处 + 全文件核查；geo 查询默认不查、ipwho.is https 显式按钮、第三方响应仅 textContent；**顺带修复 F802 引入的 refreshDash 双 const top 白屏致命 bug**（node --check 复现）；geoQuery try/finally 已补）
  - index.html:1011 三处字段未 esc()；index.html:492-510 默认向第三方
    `http://ip-api.com` 明文查询攻击者 IP（顺带外泄运营者查询行为）
  - 方案：补 esc；geo 查询加显式开关（默认关或走 https）；esc 强制约定写进 LESSONS
  - 工作量 0.5-1 天，风险低

- [x] **P2-10 构建面钉版本与 GUI 隔离评估** ✅ 2026-11-21（build-windows 钉 windows-2022；gui gate 评估入 LESSONS：cargo tree 量化 gui-only 103 包/24.7% 包数、wgpu-glow 链拆不掉、CI 分钟近翻倍——结论暂缓到 musl 落地一并重评估）
  - **重评估完成（2026-12-02，musl 落地后触发）**：win 417/314/103 包(24.7%)与旧
    spike 持平；musl 489/296/193(39.5%)——Linux 产物 gui 死重远超旧估计（wayland/
    x11/zbus/字体栈 +90 包）。实测 8 个 RUSTSEC vuln 全在 headless 树（gui 仅剩
    unmaintained 警告）——**攻击面收益降权**，改以 musl 产物 40.48→≈18-20MB(估)
    + SBOM −193 包 + CI 净持平为主收益。旧"CI 近翻倍"前提（全平台双变体）被
    musl 落地消解：产物矩阵不变，仅 +1 headless test job。方案=平台-形态绑定
    （build-linux `--no-default-features`、windows 保持 gui），隔离面 4 处改动
    （Cargo.toml optional deps + main.rs cfg 两处 + 裸跑 fallback 5 行），
    gui/ 5,867 行零改动，半天级。**结论：0.9.x 内做**；linux 桌面 GUI 需求出现
    才重开。✅ **实施完成（v0.9.2）**：双变体 check/clippy 0 警告、测试 82/77、
    审查 PASS；musl 产物 **40.48MB→18.38MB（−54.6%）** 实测，headless fallback
    真机验证（VPS 裸跑输出完整用法 exit 2）；SBOM 依赖 489→296
  - build.yml:68 Windows 产物仍在 `windows-latest`（漂移 runner）——
    LESSONS 的教训只钉了 Linux 侧
  - 方案：Windows 钉 `windows-2022`；feature gate `gui` 做评估 spike
    （headless 瘦身 + 审计面收窄 vs CI 矩阵翻倍），先出数据再决定
  - 工作量 0.5 天 + spike 1-2 天，风险低

## 0.9 立项（建议 A + B 打包，C 并行 / D 挂起）

| 主题 | 内容 | 规模 |
|---|---|---|
| **A. 运维收口（必选）** | P0-1 + P0-2 + P1-6 + P1-7 打包 | M（1.5-2 周） |
| **B. 发布信任链（必选）** | P0-3 + P2-10 Windows 钉版本 + musl 静态链接 spike（LESSONS"需要时再做"已到"需要时"） | M-L（3-7 天） |
| **C. fed 抽取 + store 拆分（并行）** | P1-4 + P1-5——为 0.6 协同完全体（quorum/选举）铺依赖边界 | M |
| **D. eBPF 流表联动（挂起）** | 0.5.1 Batch G 遗留；单节点无横向流量，收益存疑，等多节点场景 | L |

## 会话遗留事项（与上述计划并行跟进）

- [ ] **AI 403**：VPS `[ai]` 指向 opencode Go（订阅失效）→ 等用户指定可用供应商
      后改配置验证（影响 funnel proposed/applied=0）
- [ ] **PR #8 rustix 1.1.6**：CI 绿但 AF_PACKET 路径 CI 测不到——待 WSL 本地
      验证 sockopt 行为后合并（已留言暂缓）
- [ ] **PR #6 softprops v3**：release job 只在 tag 时跑——下次发版前验证 v3 兼容
      （已留言暂缓）
- [x] **musl 静态链接 spike** ✅ 2026-11-21（VPS 实测：一次通过零代码改动、static-pie 40.48MB 体积持平、运行验证 OK；结论：正式 Release 切 musl（CI 需装 musl-tools + target + --target，RELEASE.md 有全量数据与落地步骤）；与 gui gate 正交。**0.9-B 实施待做**
- [ ] **IP 决策**：观察期已过（11-20），IPv4 渐解封 + 工单已暂缓——是否行使 $3
      换 IP 由用户决定；决定后更新本条
- [ ] **#42 后观察**：slow_scan 上线后 RDP 面转化率变化（下轮桥报看数据——F809 上线 4 天已 7 判定/4 源）

## 验收口径

- P0/P1 各项：实现 + 单测 + 双平台门禁绿 + CHANGELOG 留痕 = 完成
- 0.9 主题 A/B：可独立发版（0.9.0 起，theme 版本化）
- 所有"记录型"条目（P1-8）：写进对应 docs 后即完成，不写代码


---

# 2026-12 批次（评审自审 #45-#61 处置，12-02 评估）

> v0.8.4 部署后 AI 自审恢复产出（403 自愈），累计 16 条未决。评估后分组处置：
> **config 批处理 7 项**（VPS 热更/重启）+ **musl 落地 1 项**（0.9-B 实施）+
> **关闭注明 4 项**（已覆盖/默认设计/保留现状）+ **阻塞 1 项**（#46 等 webhook）+
> **暂缓 2 项**（#57 风险偏好、#53 code 进 ROADMAP）。

## 本轮执行

- [x] **config 批处理** ✅ 2026-12-02（subagent 1 经 VPS API 热更/重启完成 + 独立审查
  PASS：15/15 建议状态核实、7421 关闭确认、哈希链 272819/272819 完整）：
  #48 `detect.l7.ja4=true`；#49 `fed.enabled=false`（收口 7421 半开暴露，**重启生效**）；
  #50-config `ai.fp_ignore_min_severity="low"`（激活 14 天抑制窗口，解 pending=48 积压）；
  #55 intel interval 3600 已落（SSLBL 源**有意跳过**：sslipblacklist.txt 上游
  2025-01-03 已官方废弃，HTTP 200 但 12 行全注释零 IP，落地即假健康）；
  #59 `detect.ttl_secs` 7200→86400（7200 观察窗口关闭：1:1 往复未收敛，AI 12-02 复核数据 add=426/remove=387）；
  #60 `exposure.auto_scan_secs=21600`（开启暴露面盘点）；
  #56-config `event_retention_days` 365→180（磁盘 78% 防御性收缩；startup 归档 JSONL 哈希链可自验）。
  执行中发现：重启期 RDP 3389 触 TIME_WAIT 绑定竞态（listener 无 SO_REUSEADDR），
  API 热启动已恢复——代码修复进下一轮
- [x] **musl 正式落地** ✅ 2026-12-02（subagent 2，0.9-B 实施，build.yml + RELEASE.md
  已提交 04c4a1e；独立审查 PASS：YAML/步序/eBPF 双重隔离/签名链兼容/缓存交互七项核查，
  无阻塞；审查修复=readelf -h 前置守门堵 fail-open 边角）：build.yml Linux job 切
  `x86_64-unknown-linux-musl` 静态构建（musl-tools + target + --target；
  spike 已验证一次通过/体积持平/静态 PIE）；产物校验步骤（ldd 无 NEEDED）。
  **CI 实跑闭环完成（v0.9.0，run 46888563475 三 job 全绿）**：发布产物 VPS 实测
  sha256 OK / file static-pie / ldd statically linked / readelf 0 NEEDED /
  --version 0.9.0 / ECDSA 验签 PASS（静态二进制自验签，ring 在 musl 正常）；
  auditable×musl 首跑零告警（SBOM 嵌入成功）；CHANGELOG 0.9.0 已留痕
- [x] **#61 核实** ✅ 2026-12-02（API 状态 12-01 已置 rejected 终态含核实记录；
  本次 ss 实证复核一致：2375/9200/445/3389/8000 监听进程均为 aisafeguard，
  无真实服务遮蔽。全机常驻进程口径修正：aisafeguard + x-ui（xray 为其子进程）
  + sing-box（hysteria2 个人用）+ cloudflared——后三者为运营者自建代理栈）
- [x] **生产部署 v0.9.0 / v0.9.1 / v0.9.2** ✅ 2026-12-02（deploy.sh 8 步全绿 ×3，
  哈希链 273093/273206/273323 完整；v0.9.0 部署暴露孤儿态竞态 → 热启动恢复 →
  v0.9.1 长窗修复后重部署 12/12 监听零干预；v0.9.2 headless 产物上线
  （/usr/local/bin/aisafeguard = 18.38MB 静态 PIE）；产物验证链：
  sha256/static-pie/0 NEEDED/ECDSA 验签逐版全过）
- [x] **VPS 磁盘治理四项** ✅ 2026-12-02（用户授权后执行，回滚备份齐备）：
  ① x-ui/xray 日志 info→warning + access=none（洪水源头=面板 stats 轮询的
  dokodemo/dispatcher INFO 行，~95M/天 → 断流；代理端口全部恢复）；
  ② journald SystemMaxUse=200M 限帽（现 48M）；③ rsyslog logrotate daily+rotate2
  （旧 weekly 大文件 2 天自然滚出 ~300M）；④ /root 缓存清理 6.4GiB（Rust target/
  nightly 工具链/Go npm cargo registry，字节级对账吻合）——**df 68%→41%**
  （误删 journal 事故见 LESSONS 2026-12-02 条）

## 关闭 / 暂缓

- [x] **#47 关闭** ✅ 2026-12-02（API 两步 pending→adopted→completed 已推进）：
  蜜罐命中闭环已由 F802（repeat 聚合）+ F809（slow_scan）覆盖，
  证据数据为 0.8.3 前旧口径
- [x] **#54 关闭**：auto_apply 豁免 58.209.211.132 是运营者家出口（故意豁免），
  单操作员场景 P3 保留现状
- [x] **#58 关闭**：capture.enforce=false 是默认设计（抓包≠执法），driver_sha256
  为 Windows 侧概念（Linux AF_PACKET 无驱动哈希）
- [x] **#52 关闭**：driver_sha256 同上 N/A；skb→native 与 enforce 暂缓（ops 观察）
- [ ] **#57 暂缓**：min_honey_payload 降 1 会放宽自动封门槛——等 #50 抑制窗口生效、
  pending 积压消化后再议
- [ ] **#46 阻塞**：等用户提供 webhook/IM 地址（给到即配+发测试告警验证）
- [ ] **#64 待决策**（情报源扩充，subagent 初筛 12-02）：sslbl 死源勿加；Spamhaus
  DROP 是 CIDR 网段且需注册许可、feodo 解析器只收单 IP——基本无效；兼容可行的
  候选 = Tor exit bulk list（纯 IP、活跃维护）或 ET compromised-ips（纯 IP
  ~3-4 万条，**首启用即 auto_block 大量地址，爆炸半径需用户拍板**）——策略决策留用户

## ROADMAP（后续迭代）

- **#53 凭据情报能力**（code，P3）：1525 次凭据观测的熵/复用/来源画像 →
  高频弱口令源升级封禁候选；与 #47 凭据喷洒检测联动
- **musl 后续**：gui gate 重评估 ✅ 2026-12-02 已完成（结论见 P2-10 条：0.9.x 内做，
  平台-形态绑定方案）
- [x] **gui gate 实施** ✅ 2026-12-02（v0.9.2 交付）：Cargo.toml 4 依赖 optional +
  features gui(default)；main.rs 10 处 cfg（mod gui/else 分支/embedded_console/
  uac_child/try_relaunch_elevated）+ headless fallback；ci.yml test-headless
  （单测 + clippy -D warnings 防门腐烂）；build-linux `--no-default-features`——
  musl 产物 18.38MB（−54.6%）、SBOM −193 包；Windows 产物零变化
- [x] **listener 绑定健壮性** ✅ 2026-12-02（core::net 统一绑定面：蜜罐/管理 API/fed
  mTLS 三监听面共用；Unix bind 前设 SO_REUSEADDR 解 TIME_WAIT 竞态（man 7 ip 依据），
  Windows 不设——其语义是可被劫持的强制绑定（MSDN 明文），靠 AddrInUse 重试 3×500ms
  兜底；错误路径逐臂等价保留（含 Windows 10013 保留端口），workspace 339 测试全绿 +
  clippy 0 告警，独立审查 PASS；12-02 重启期 3389 触竞态即本项起因）
- [x] **依赖 PR 清理 + CI 三红修复** ✅ 2026-12-03（dependabot 7 个开放 PR 处置：
  #9 download-artifact 4→8、#6 action-gh-release 2→3、#13 russh 0.65.1、#11 toml
  1.1.6、#8 rustix 1.1.6 合入；#10 egui_extras 0.37 / #12 sha2 0.11 评估暂缓——
  均为破坏性 API 重写（egui WidgetText/Button、sha2 io::Write/LowerHex 消失），无
  安全动机，PR 留评论待整体迁移。supply-chain 8 漏洞清零：rusqlite 0.37→0.43
  （libsqlite3-sys 0.35→0.40，CVE-2026-119375）+ curve25519-dalek 5.1.0 /
  etherparse 0.18.3 / quinn-proto 0.11.19 / quinn-udp 0.5.16 / url 2.5.9 /
  pin-project-lite 0.2.19 锁更新；deny.toml 按既有政策收录 chrono unmaintained
  （RUSTSEC-2026-0543，无 CVE，迁 jiff/time 独立排期）。test-headless 红 = rust
  1.100 新 lint clippy::duplicated_attributes（proposals.rs 删重复 allow）；lint
  红 = rustfmt 1.100 漂移（net.rs:221，api.rs 之后第二次——本地 1.98 与 CI stable
  的 fmt 规则差，本地已装 1.100.1 工具链做双变体预检）；另修 v0.9.2 bump 漏更的
  Cargo.lock workspace 成员版本。**工具链钉版**：加 rust-toolchain.toml 钉
  1.100.1，成为本地/CI/发版构建唯一版本来源——ci.yml 五 job 与 build.yml 两 job
  去 dtolnay@stable 改 rustup 按文件安装，musl target 与 release 构建去
  --toolchain stable/+stable（目录内文件优先于 nightly default），bpf-linker 显式
  +nightly 保持原链；升级=手动改 channel+本地双变体预检+CI 全绿，不再自动跟
  stable）

- [x] **sha2 0.11 + egui 0.38 两项 dependabot 升级手动化** ✅ 2026-12-03（#12
  sha2：digest 0.11 破坏性——Sha256 去 io::Write（备份额校验改 64KB 分块）、
  digest 去 LowerHex（4 处指纹/测试改 {b:02x} 手动编码），迁移面 5 文件；#10
  egui：eframe/egui/egui_extras 三包统一收口到最新 0.38.0（0.37/0.38 是渐进式，
  0.36 大断层之后 gui/5867 行仅 4 处改动：Id::new→Id::unique；default_fonts
  移出 egui 默认特性但 eframe 默认仍含，字体行为不变；Panel AsIdSalt 与
  Screenshot 回调未触及；egui 树无重复版本）。两项均过 fmt/clippy 双变体
  -D warnings + 全量测试 + audit/deny，PR #10/#12 关闭）

# 2026-12-03 自审未决项处置批次（software-architect 评估 → subagent 执行）

> 自审来源：VPS `/var/lib/aisafeguard/suggestions/` 2026-11-26 ~ 12-02 共 7 份
> （库内 suggestions：completed 20 / pending 14 / rejected 2）。已修正项不重复：
> TTL 86400、JA4、fp_ignore=low、fed 关闭、exposure 21600、#61 端口核实、
> retention 180。**情报面（多源/fed）按用户指示本批不处理**。

## 数据底账（2026-12-03 只读实测）

- proposals：applied 2029 / dismissed 1071 / **pending 221**（critical 3、high 44、
  medium 130、low 44）；7d 新增 block 474、credential_spray 15、tune 1
- 近 7d 事件：蜜罐命中约 2.3 万（rdp 11784/载荷 11339、smb 2067、ssh 2047、
  mcp 1170、http 1123、es 1029、generic 831…）；detection 7499；credential_observed
  1683（payload 仅用户名，无口令明文）
- 规则在线：ai 62 / engine 30 / intel 5；磁盘 9.4G/25G（41%）；archive 目录未产生
  （retention 180d 未到龄，`archive_dir=""` 隐式 = data_dir/archive，修剪仅在启动时）
- 配置路径：`/root/.config/aisafeguard/config.toml`；热更/重启契约见
  `config.rs::restart_required`（[ai]/[detect]/[detect.rules]/[notify] 热更；
  [honeypot.shell]/[store]/监听列表/捕获需重启）

## 可行性评估（8 条未修正意见）

| # | 意见 | 处置路径 | 评估 |
|---|---|---|---|
| 1 | 待决 221 积压 / auto_apply 门槛（11-28、12-01、#57） | 配置热更 | **可做，data-gated**：先按证据广度归因，再调 min_honey_payload / max_per_day |
| 2 | 蜜罐 2.3 万命中转化低（11-26、11-28、12-01） | 阈值/代码 | **先评估**：F802 repeat(20/600s)/cred_spray(5/600s) 已在；看未转化形态再决定是否调阈值，不盲降 |
| 3 | detect.rules.auto_block=false（11-27） | 配置热更 | **data-gated**：看 engine 规则命中量与误报，再决定开不开 |
| 4 | 磁盘水位/归档（11-28、12-02） | 代码+配置 | **可做**：/api/metrics 加水位数指标 + 85% 告警事件（sysinfo 已在树）；archive_dir 显式化 |
| 5 | max_snippet_chars 200→800（12-02） | 配置热更 | **可做**：热更后观察 24h 提案转化率与 token 成本 |
| 6 | telnet shell 关闭（12-02） | 配置+重启 | **可做**：开启 + max_commands=50（与 ssh shell 同栈仿真） |
| 7 | 凭据 1525 次观测未二次利用（11-27，#53） | 代码 | **MVP 可做**：30d 来源画像（尝试数/用户名复用）进 StatusReport+API，先观测不自动封（T1 复核：7d 样本 top3 占 81.4%、231/256 仅 1 次，30d 才够复用画像） |
| 8 | notify.url 空 / xdp native（11-26、11-27） | — | **不可执行**：#46 等用户给 webhook；#52 已决定 skb 观察期 |

## 任务（每波 2 个 subagent，独立 code-reviewer 审查，问题修后提交）

- **T1 数据评估（只读 VPS）**：pending 221 逐条证据广度归因（哪道门挡）、蜜罐
  未转化形态（按 listener/来源/IP→detection→rule 联动）、规则面命中与误报、
  磁盘增长与归档现状 → 结构化结论 + 建议参数值。验收：数字可复算、结论可执行
- **T2 磁盘水位告警（code）**：/api/metrics 增 data_dir used/total/percent；
  >85% 发 engine warning 事件（1h 节流）；单测。验收：双平台编译 + metrics 测试
- **T3 凭据情报 MVP（code，#53）**：store 聚合 credentials 表（30d，非 credential_observed
  事件——该表是 0600 独立库且已有 (remote_ip,ts)/(username) 索引）→
  来源 IP 画像（尝试数、用户名去重、跨源用户名复用）；进 StatusReport + /api/status；
  仅观测不自动封；60s TTL 缓存 + 失败负缓存。验收：查询单测 + 空库/边界
- **T4 配置修正（VPS）**：max_snippet_chars 200→800（热更）；telnet_enabled=true +
  max_commands=50（重启）；store.archive_dir 显式 `/var/lib/aisafeguard/archive`
  （重启）；先备份 config，重启后验证 12/12 监听 + 哈希链连续 + 配置生效，留回滚
- **T5 策略调优（VPS，data-gated）**：依 T1 结论执行（候选：min_honey_payload、
  max_per_day、rules.auto_block、F802 阈值只记录不改代码）；每项附前后观测指标与回滚
- **T6 收尾**：plan.md/CHANGELOG 留痕、双变体 fmt/clippy -D warnings + 全量测试 +
  CI/build 双 workflow 绿、双推

## 波次编排（并发判断）

- Wave 1：T1（VPS 只读）∥ T2（repo 代码）——介质不冲突，可并发
- Wave 2：T3（repo 代码）∥ T4（VPS 配置）——介质不冲突，可并发
- Wave 3：T5（依 T1/T3 结果）→ T6（依全部结果）——顺序执行
- 审查：每个任务完成后派独立 code-reviewer；代码类审 diff/单测，运维类审配置
  diff/验证证据/回滚路径；发现问题修复后由我复核再提交

## 执行结果（2026-12-03，全部经独立审查）

- **T1 数据归因**（VPS 只读 + 独立复算通过）：日限语义 = 滚动 24h 内**仍存活**的
  origin=ai 规则数（非每日新建数）；pending 221 中 148（67%）以日限为第一失败门，
  其中 97 条证据已达标；回放 cap60 解锁 95（历史反事实）、**当前立即回扫上限仅
  约 36-38**（证据 24h 老化）；F802=20 无漏网（峰值≥20 的 29 个来源 29/29 均
  detection+7d 内封禁，100+ 慢速桶峰值最大 11）；[detect.rules] path=""、全库 0 条
  sid 命中（开 auto_block 为空操作）；磁盘 792M/41%、DB 3.06MB/天、归档未触发正常
  （最早事件 62 天 < retention 180）。**14d 均值修正为 4,832 条/天**（原 4,738 把
  06:00 起的不完整日计入，误差 2%）
- **T2 磁盘水位告警** ✅ e742af7：core::disk（u128/最长挂载点/字节级 85%/1h 节流）
  + /api/metrics 三指标 + 60s housekeeping 告警（warn 契约测试锁死）。审查 PASS
  （P0-P2 零，P3 全修）。**代码待发版生效**
- **T3 凭据观测画像** ✅ 8072ad6：发现并复用既有 0600 独立 credentials 表，30d 聚合
  （来源 attempts/去重用户名、用户名跨源复用、汇总）+ StatusReport.credential_profile
  + /api/status；60s TTL 缓存 + 失败负缓存（GUI 2s/Web 3s 轮询不扫库不刷日志）；
  仅观测。审查有条件 PASS → P1/P2/P3 全修。**代码待发版生效**
- **T4+T5 VPS 配置批次** ✅ 06:54 UTC 一次重启完成 4 项：max_snippet_chars
  200→800；auto_apply_max_per_day 20→30（实测历史 24h 活规则峰值 **20**，30 = 50%
  余量；T1 回放的 24 是 cap60 反事实值，记录以实测为准）；telnet_enabled=true
  （2323 转「中交互」）；archive_dir 显式化（与隐式默认同路径，零行为变化）。
  备份 `config.toml.bak-20261203-065402`；重启 4s 就绪、11/11 监听 all running、
  verify-log 276593/276593、journal 无告警。独立核验通过。**核验更正**：pending
  221→211——启动后首轮分析回扫补应用 10 条，证明 cap=30 已生效；额度已饱和
  30/30，首个空位 2026-12-03 07:47:23 UTC 释放（预期行为）
- **T6 回扫饥饿修复** ✅ 487ddf7：list_proposals_before 游标分页（id<before，
  ORDER BY id DESC）+ PROPOSAL_COLS/统一行映射（消除 get_proposal severity/action
  换序复用陷阱）+ engine 翻页直到穷尽（200/页、100 页防呆+1 条探针消除边界误报、
  查询失败显式 warn）。测试锁死跨页覆盖/MockFirewall 无副作用/fed 排除/循环防挂死。
  审查 PASS（P0-P2 零，P3 全修）。**代码待发版生效**

## 本批遗留（后续排期）

- **fed.rs:2730 同型饥饿（休眠路径）**：`list_proposals(None,100)` + `id>last` 游标，
  推送停滞期积压 >100 条会永久漏推；fed 重新启用前必须改升序游标查询。
  fed.rs:2662 为尽力而为上报，可留待
- **SSH 凭据证据盲区**：176.53.159.196 有 1249 次 honeypot_hit/credential_observed，
  但 honeypot_hit.payload 全空 → 证据通道 b 永不满足，cap/阈值调整均无效。若要覆盖
  慢速 SSH 撞库，需评估把 credential_observed 计入证据通道（属放宽自动封，需单独
  风险评估后再做）
- **慢速高总量检测**：100+ 命中桶 600s 峰值最大 11，F802 覆盖不到；候选
  「24h≥100 或 1800s≥30」慢窗规则（比下调 F802 对症，勿盲降阈值）
- **提案分页/筛选（展示层）**：/api/proposals 与 GUI 固定最新 100 条，pending 221 时
  界面不可见 121 条；可复用 list_proposals_before 做分页/状态筛选
- **安全备忘（既有）**：`/var/lib/aisafeguard/api-token` 0644 + 父目录 0755，本机
  任意用户可读 Bearer token 调回环管理 API，建议改 0600；0 字节历史残留
  `aisafeguard.db?mode=ro`（10-19）可清理；backups 4 套 622MB 建议保留 2-3 套
- **cap 观察**：30 是否足够、07:47 后回扫是否继续消化，24-48h 后看
  proposals_pending 与 ai_runs 回扫计数再定（60 为备选 headroom）

# 2026-12-03 第二批（12-03 自审 + v0.9.3 发版）

> 自审来源：`/var/lib/aisafeguard/suggestions/2026-12-03.md`（07:05 UTC，数据
> 窗口 7d；蜜罐 2.07 万、检测 7491、自动封禁 473、提案 491/应用 280、待决 211、
> 驳回 1071 而 fp_marks=0、存活规则 107/7d 增 483 删 419、notify.url 仍空）。
> 用户授权本批可发版（v0.9.3 收口上一批 T2/T3/T6 代码 + 本批改动）。

## 可行性评估（6 条）

| # | 意见 | 路径 | 评估 |
|---|---|---|---|
| 1 | 待决 211：cap 30→60 且 min_honey_payload 2→3（先过滤后放量） | 配置 | **data-gated**：需先量化 7d 提案 payload 分布与 honey=3 的反事实影响（避免拍脑袋放宽/收紧） |
| 2 | 驳回 1071 但 fp_marks=0，抑制链路未启用 | 代码+运维 | **可做**：驳回必填原因（API+Web）+ 误报标记闭环 + fp_marks_7d KPI；对历史驳回做抽样归因（只标注确认误报，不批量猜） |
| 3 | 7d 增 483 删 419、存活仅 107，封禁抖动 | 配置 | **data-gated**：先算每 IP add/remove 周期与重封率，再评估 TTL 86400→604800 的收益/误封滞留风险 |
| 4 | notify.url 空，自动封禁无人值守 | 配置 | **不可执行**：等用户给 webhook/IM 地址（#46 不变） |
| 5 | 蜜罐 2.07 万命中 2.4% 转提案，无 listener 维度统计 | 代码 | **可做**：7d 按 listener 统计命中/凭据/封禁，进 StatusReport + /api/metrics（先出数据，再决定关停零产出监听器） |
| 6 | 发版 | 发布 | **可做（用户已授权）**：v0.9.3 收口 T2 磁盘水位、T3 凭据画像、T6 回扫分页 + 本批改动，tag 触发 CI 双平台构建，deploy.sh 部署并全量验证 |

## 任务与波次

- **T1 数据评估（VPS 只读）**：①7d 提案 payload 分布（0/1/2/3+）与 applied/pending
  交叉，回放 min_honey_payload=3 的拦截量；②驳回 1071 条归因（可用的 reason 文本/
  严重度/来源 IP 重复度，哪些 IP 可确认为误报、哪些是低置信真攻击）；③封禁抖动
  分析（每 IP add/remove 周期、重封率、TTL=7d 模拟收益与滞留风险）→ 建议值
- **T2 按 listener 产出统计（code）**：store 7d 聚合（hits/credential/封禁按端口→
  listener 映射）；StatusReport.listener_stats + /api/metrics 逐 listener 行 +
  `fp_marks_7d` KPI；单测。仅观测
- **T3 误报反馈闭环（code）**：proposals 增 dismissed_reason 列（枚举式幂等迁移）；
  `POST /api/proposals/{id}/dismiss` 接受 reason + fp 标记（fp=true 时同步写
  fp_feedback）；Web 驳回弹原因、可选"误报"；GUI 同样处理（若 GUI 改动过大，
  报告后留 backlog）；单测
- **T4 策略调整（VPS，依 T1）**：TTL/门槛/cap 按数据结论执行；notify 留阻塞；
  备份+重启+11/11 监听+验链+回滚
- **T5 v0.9.3 发版**：workspace 0.9.2→0.9.3 + CHANGELOG 节（T2/T3/T6 + 本批）+
  tag v0.9.3 + CI release 双平台绿 + deploy.sh 部署 VPS + 产物/哈希链/监听验证
- **T6 收尾**：plan.md 记录（含 T1 结论、T4 变更、发版与部署数据、新遗留）+ 双推

## 波次编排

- Wave 1：T1（VPS 只读）∥ T2（code）——介质不冲突
- Wave 2：T3（code）∥ T4（VPS 配置）——介质不冲突；T4 用 T1 结论
- Wave 3：T5 发版（repo+CI+部署）→ T6 收尾（顺序）
- 每个任务后独立 code-reviewer；修复后提交；发版前最终门禁

## 执行结果（2026-12-03 第二批）

- **T1b 数据评估（含独立复核，有条件通过）**：①「驳回 1071」= 19 次超时归档
  合计（10-24~11-11），人工驳回 0、fp_marks=0 是无人标记——自审该论据撤回；
  ②honey=3 会拦 39/286（13.6%，35 medium+4 high；其中 2 条确认 Docker API 枚举、
  1 条 MCP 可疑、1 条 RDP/Censys 扫描器），不解决 210 条积压（155 条无证据），
  维持 2；③封禁抖动：14d 重封 IP 114（排除 5 条 feodo），存活中位 1h、重犯返回
  中位 ~3.2h，3d 覆盖 ~93% 观测返回；④**到期时点修正**：sweep 每日 00:00 UTC，
  12-04 00:00 起分批（6/54/39…），12-11 前清完；⑤`[detect].ttl_secs` 只影响
  detection 自动封禁（AI 阶梯不受影响，真实回放 3d≈157/7d≈234 条规则）
- **T2b 按 listener 产出统计** ✅ 14cdb46：7d hits/credentials 按 listener、
  blocks 按 firewall_add 目标端口（规则删除后仍计数；来源级/任意端口归 other）、
  fp_marks_7d、label 转义、监听器名校验（空/重名/保留名）、60s 共享缓存（失败
  负缓存返回稳定 0 行）
- **T3 驳回原因 + 误报闭环** ✅ 4d85d32：dismissed_reason（CREATE/ALTER 双同步）、
  API 收 `{reason,false_positive}`、原因统一规范化（控制符/200 截断/空拒绝）、
  **IP 级抑制**（先误报后驳回、可幂等重试、先 IP 级再标不降级）、无来源 IP 显式
  报错、Console/Remote 契约同步、GUI Modal/Web prompt+confirm
- **T3b 高危提案保留 + token 0600** ✅ 61c6ab8：超时归档改 allowlist 只清
  low/medium，high/critical 保留待人工（每日 warn，preserved 与归档严格互补；
  未知 severity 保留）；`proposals_pending_high_critical` 指标；Linux headless
  token 创建即 0600 + 读取路径对既有文件幂等收紧（失败拒绝启动）
- **T4 VPS 策略** ✅：`[detect].ttl_secs` 86400→259200、feodo intel 259200→604800；
  独立核验 PASS（2 行 diff、11/11、验链、pending 210 无损；新规则实测 TTL
  259200）。观察项：feodo 旧规则 12-03 23:02 到期后按 7d 重建（小时级刷新
  空窗 <1h）；3d 首/二犯滞留为原 3 倍，7 天内看 fp/人工提前解封
- **VPS 卫生** ✅：删除 0 字节历史残留（主库 inode/size/mtime 不变、quick_check
  ok）；api-token 0644→0600（内容不变；`nobody` 读取被拒；重启不会重置）；
  backups 4 套 622MB 在 keep-5 策略内不动。披露：核验时一次性把 Bearer 发到
  8000 蜜罐，捕获 header 已掩码 `Authorization: ***`，未落库
- **v0.9.3 发版与部署** ✅ 2026-12-03：tag v0.9.3 → build workflow 成功（release
  job 首次实跑 download-artifact@v8 / action-gh-release@v3，9 个资产含 3 个
  ECDSA .sig）；deploy.sh 8/8（快照 pre-20261203-175811、v0.9.3 active、verify-log
  276998/276998、12 监听口）；上线验证：11/11 listener、data_dir 43%、
  proposals_pending_high_critical 46、fp_marks_7d 0、listener 三列、30d
  credential_profile（5754 条/2290 IP/209 用户名/top10）

## 第二批遗留（后续排期）

- **notify.url 仍空（#46 阻塞）**：自动封禁与高危保留无人值守，等用户给 webhook
- **intel 误报缺口**：`apply_intel_source` 不检查 active_fp，`mark_false_positive`
  只删 engine/ai 规则不删 intel 规则——feodo TTL 7d 会放大暴露；建议加 active_fp
  门槛或运维手册写明人工删 intel 规则
- **feed 下线条目残留**：intel 只在 expires 时清理，不随 feed 消失删除；7d TTL
  下最多延长 4 天
- **高危 pending 去重副作用**：保留的 high/critical 会使 `pending_proposal_exists`
  永久压制同 IP+端口的新提案；需提案分页/人工 triage 落地后重评去重口径
- **提案分页/筛选**：/api/proposals 与 GUI 仍只显示最新 100 条（T6 的
  list_proposals_before 可直接复用）
- **SSH 凭据证据盲区**：payload=0 的高频撞库源（如 176.53.159.196）不进证据
  通道；评估 credential_observed 计入证据或慢窗检测（24h≥100/1800s≥30）
- **配置/规则细节**：config.toml 及备份 755（现无密钥，后续可收紧）；
  active_rule_exists 不过滤 expires_ts（<1 tick 竞态）；honey 分档需代码
- **cap 观察**：保持 30；12-04 00:00 首次按新归档策略 sweep（只清 low/medium），
  观察 pending/回扫/fp 后再定是否 40-45

# 2026-12-04 第三批（12-03/12-04 自审 + v0.9.4）

> 自审来源：`suggestions/2026-12-03.md`（10:09）与 `2026-12-04.md`（10:10）。
> 生产实测（12-04）：**12-04 00:00 归档策略按 T3b 生效**（warn：4 条 low/medium
> 归档、2 条 high/critical 保留）；feodo 7d 重建（12-03 23:59，expires 12-10）；
> engine 规则 3d TTL 生效（72h×29）；pending 238（medium 128 / low 53 / high 50 /
> critical 5 / 其他）；24h applied 41、add 82 / remove 62；fp_feedback 仍 0。

## 可行性评估（两份自审 9 条）

| # | 意见 | 裁决 |
|---|---|---|
| 1 | ai.analyze_interval_secs 900→300（"AI 满载"）×2 | **拒绝**：ai_run=96/天 正是 900s 固定节拍（674/7≈96.3），不是饱和；提案量受去重/证据门约束，pending 已 238 超出人工消化；降间隔=3x token 成本换更多积压。高严重度即时分析属独立特性，另立项 |
| 2 | max_per_day 30 与实际 applied=41/天矛盾 ×2 | **保持 30，补指标澄清**：cap 语义是"滚动 24h 内存活 origin=ai 规则数"（短 TTL 试封轮换允许日应用量 >30）；pending 增长主体是无证据/低严重度，提 cap 不清积压 |
| 3 | detect.ttl_secs 3d→30d（移除率 85%） | **拒绝**：移除=TTL 到期（设计内），3d 覆盖 ~93% 观测重犯返回；30d 会让规则量 ~10x 且误封滞留 30 天。保持 3d，继续观察 |
| 4 | notify.url 空（489 次封禁无外发）| **阻塞**：等用户给 webhook（#46 不变） |
| 5 | dismissed 1075 零回填（"人工驳回"） | **已澄清并修复**：1075=历史超时归档（人工 0）；T3b 已让 high/critical 保留、未来人工驳回必填原因+误报闭环。无需再动 |
| 6 | scan 阈值两层不一致（detect 5 / capture 15） | **先评估**：detect 层已覆盖 5-14 端口扫描；capture 层 enforce=false 仅观测，对齐可能产生重复信号。数据说话再定 |
| 7 | 11 监听仅 4 类可配指纹 | **可做（P3）**：smb/rdp/docker/es/mcp 增可配置横幅/版本 + 统一 hostname 叙事 |
| 8 | 提案/积压操作面（238 pending，UI 仅 100） | **可做（最高操作价值）**：API 分页/状态筛选（复用 list_proposals_before）+ Web 加载更多 |
| 9 | 高严重度保留后的待人工队列 | **可做**：/api/metrics 补 `ai_rules_live_24h` 与 `ai_applied_24h`，让 cap 口径不再被误读 |

## 任务与波次

- **T1c 数据评估（VPS 只读）**：验证 1/2/3/6 的量化事实——ai_run 节拍与事件
  到达率、cap 语义回放（first-offense 900s churn 占比）、3d vs 30d 规则稳态与
  误封风险、5-14 端口扫描在 detect/capture 两层的命中分布、高危 pending 对
  同 IP 新提案的去重抑制量 → 给 T4c 结论
- **T2c 提案分页（code）**：`GET /api/proposals?status=&limit=&before=`（复用
  list_proposals_before，校验 1..=500）；Web 提案列表加"加载更多"与状态筛选
  联动；单测 + node --check
- **T3c 指纹扩展（code）**：FingerprintConfig 增 smb/rdp/docker/es/mcp 横幅/版本
  字段（给默认值），各监听器读取；`honeypot.shell.hostname` 与各监听叙事统一；
  单测 + GUI 设置页可选（若改动过大留 backlog）
- **T4c 指标澄清（code）**：/api/metrics 增 `ai_rules_live_24h`（cap 当前占用）
  与 `ai_applied_24h`；文档/注释写明 cap 语义
- **T5c 配置/运维（依 T1c）**：仅在有数据支撑时调整（scan 阈值对齐）；否则不动，
  记录"保持"结论
- **T6c v0.9.4 发版 + 部署**：版本/CHANGELOG/tag/CI release/deploy.sh + 全量验证
- **T7c 收尾**：plan 记录 + 双推 + CI

## 波次编排

- Wave 1：T1c（VPS 只读）∥ T2c（code）
- Wave 2：T3c（code）∥ T4c（code，不同文件域）
- Wave 3：T5c（依 T1c；可能为 no-op）→ T6c 发版部署（顺序）
- Wave 4：T7c 收尾
- 每个任务后独立 code-reviewer；修复后提交；发版前最终门禁

## 执行结果（2026-12-04 第三批）

- **T1c 数据评估（含独立复核，多项修正）**：①AI 900s 是固定节拍（674 次/7d，
  ok 636），非饱和；每轮只送最新 20 条蜜罐事件，900s 窗口均值 30.7 条/15.6 IP，
  20 条导致 33.0% 窗口内 IP 漏采、7d 唯一 IP 覆盖 66.8%；**窗口 20→40** 漏采
  降到 10.9%、覆盖 86.4%（60 可到 93.7% 但成本更高，观察 1-2 周再定）②cap
  语义确认=滚动 24h 内创建且未删除的 AI 规则数；7d 应用 294（首犯 157，900s
  试封仅 4），24h 应用可超 cap；cap 保持 30（提 40 仅多解锁约 10-17 条，pending
  主体无证据）③TTL 保持 3d（复核修正：30d 稳态 836/6.5x 不可复现；无条件重封率
  约 44-59%，非 73.8%）④capture 15 保持（detect 层已覆盖 5-14；7d 该段仅 2 条、
  两层重叠 0；降阈值只增事件不增封禁，+1907 上界不可复现）⑤高危 pending 55 条
  (52 IP)，同 (IP,port) 新提案 0 是判重键结构结果，异端口 7 条
- **T2c 提案分页+状态筛选** ✅ bcd7d61：GET /api/proposals?
  status/limit/before（游标复用，无参形状不变）；Web 服务端筛选+加载更多
  （代际/身份校验、暂停切换重置、+1 探测、500 上限、批量防重入）
- **T3c 蜜罐指纹可配置化** ✅ 9327a10：FingerprintConfig 7 新字段；五协议接线；
  RDP NLA type2 与证书 CN 同源（去 AISAFEGUARD 指纹）；docker/MCP 假输出统一
  shell.hostname；**默认身份变化（有意）**：SMB 计算机名 prod-app-01→debian-11、
  RDP 证书 CN aisafeguard-rdp→debian-11（可用显式配置恢复）
- **T4c+T5c 指标与采样** ✅ ec511d6：/api/metrics 增 ai_rules_live_24h /
  ai_applied_24h（cap 语义注释收紧）；AI 窗口 20→40；prompt 64KB 总量预算
  （防 max_snippet_chars=2000 叠加超限）
- **v0.9.4 发版与部署** ✅ 2026-12-05 00:00 UTC：tag → build/release 成功；
  deploy.sh 8/8（快照 pre-20261205-000005、v0.9.4 active、verify-log
  283217/283217、12 监听口）；上线实测：ai_rules_live_24h 30 / ai_applied_24h 51
  （直观印证 cap 语义）、分页 API 正常（非法 status 400）、11/11 listener、
  proposals_pending_high_critical 55、fp_marks_7d 0、磁盘 43%
- **评审意见答复（补流程）**：通过 `POST /api/suggestions/{id}/status` 对全部
  18 条 pending 落决策——10 条采纳后完成（附 commit）、1 条采纳待配置（notify
  等 webhook）、7 条拒绝（附数据理由）；当前 suggestions：30 completed /
  9 rejected / 1 adopted / 0 pending，下一轮自审不再显示 [待决策]

## 第三批遗留（更新）

- **AI 窗口 40 观察**：1-2 周后看漏采率/提案量/token 成本，再决定是否 60
- **指纹 GUI 编辑器**：honeypot_tab 尚无 fingerprint 编辑块（settings 页只覆盖
  listener/shell/credentials/canary），新增 11 字段编辑器留 backlog
- **scan 5-14 有界实验**：若要做，用 8-10 阈值 + 开关，按 unique IP/600s 与
  事件量评估，勿直接降到 5
- **既有遗留继续**：notify webhook（阻塞）、intel 误报不解封/feed 下线残留、
  config.toml 755、active_rule_exists 过期窗口、高危 pending 去重副作用、
  SSH 凭据证据盲区、慢窗检测候选

# 2026-12-05 第四批（12-04 自审 74-78 + backlog 安全项 + v0.9.5）

> 自审来源：`suggestions/2026-12-04.md`（16:11），对应 suggestions 表 74-78
> （5 条 pending；12-05 报告尚未生成）。生产现状：pending 241（55 high/critical）、
> ai_rules_live_24h=30 / ai_applied_24h=51、fp_marks=0、v0.9.4 运行中。

## 可行性评估（74-78）

| # | 意见 | 裁决 |
|---|---|---|
| 74 | 驳回未回流误报库（P1） | **已实施并答复**：v0.9.3 已上线"驳回必填原因+FP 标记闭环"；1075 条历史 dismissed 经复核全部是超时归档（人工驳回 0），fp_marks=0 是"没有人工驳回发生"，不是闭环未接线。无需改码，答复引用 #63 证据 |
| 75 | 配额 30 偏紧，建议 60-80（P2） | **拒绝（数据复核）**：cap=滚动 24h 内存活 AI 规则数；42/天应用来自短 TTL 轮换；提 40/45 仅多解锁约 10-17 条，pending 主体无证据；保持 30 |
| 76 | TTL 3d→7d/30d（P2） | **拒绝**：3d 覆盖约 93% 观测回归；7d/30d 规则量 2.1-6.5x（复核修正后仍数量级差）且误封滞留放大；保持 3d |
| 77 | 豁免 IP 无到期/审计（P2） | **拒绝**：58.209.211.132 为运营者家出口，单操作员场景故意豁免（#54 已关闭）；无常驻审计需求 |
| 78 | capture enforce=false，未阻断（P2） | **保持观测**：抓包≠执法是默认设计；Linux AF_PACKET 无 driver_sha256（#52）；开启需独立灰度与误封评估 |

## 本轮任务（backlog 安全/可用性，不来自自审复发项）

- **T1d 数据评估（VPS 只读）**：①凭据证据通道可行性——若把 credential_observed
  计入 auto_apply 证据（阈值 3/5），当前 241 pending 中多少 IP 会获得资格、预计
  新增封禁量、误报风险代理（重犯率/扫描器判定）；②74 的前提复核（dismissed 中
  人工 vs 超时归档、fp_feedback 使用情况）；③豁免 IP 近 7d 活动量与如果移除会
  不会误封；④capture enforce 开启的前置缺口（driver_sha256/旁路比对）
- **T2d 情报安全 bundle（code）**：①`apply_intel_source` 增加 active_fp 门槛
  （被标记误报的 IP 不再被情报重新封禁）；②feed 下线条目清理（成功拉取后按源
  删除本轮不存在的条目，注意 SQLite 参数上限分批）；③`active_rule_exists` 增加
  expires_ts 过滤（避免过期未清理规则导致误判已有封禁）；测试覆盖
- **T3d GUI 提案分页（code）**：GUI AI 页沿用 100 条上限——接 `list_proposals_page`
  加"加载更多"与状态筛选，复用 Web 的交互语义；测试/双变体编译
- **T4d VPS 权限卫生（ops）**：config.toml 及 backups 目录/文件收紧（600/700；
  注意 app 保存配置可能重置，记录现状与残余风险）；不改其他
- **T5d 评审答复**：通过 suggestions API 答复 74-78（T1d 证据落地后执行）
- **T6d v0.9.5 发版 + 部署**：版本/CHANGELOG/tag/CI release/deploy + 验证
  （intel FP 门槛、GUI 分页、敏感权限）
- **T7d 收尾**：plan 记录（含 T1d 结论、答复内容、发版部署数据）+ 双推 + CI

## 波次编排

- Wave 1：T1d（VPS 只读）∥ T2d（code，engine/store 情报域）
- Wave 2：T3d（code，gui 域）∥ T4d（VPS ops）——介质/文件不冲突
- Wave 3：T5d 答复（依 T1d）→ T6d 发版部署（顺序）
- Wave 4：T7d 收尾
- 每个任务后独立 code-reviewer；修复后按显式路径提交

## 执行结果（2026-12-05 第四批）

- **12-04 自审 74-78 全部答复（suggestions pending 归零）**：当前 31 completed /
  13 rejected / 1 adopted（notify 待 webhook）。关键裁决：
  #74 前提不成立——全量 dismissed 1075 条经复核全部是超时自动归档（人工驳回 0、
  fp_feedback 0），v0.9.3 已上线驳回原因+FP 闭环；#75 cap 保持 30（活规则语义）；
  #76 TTL 保持 3d；#77 现有豁免 IP 为运营者家出口（近 7d 零活动；该豁免只作用于
  AI 路径，检测器仍会封，如需保护应加 detect.exempt_ips）；#78 capture enforce
  维持关闭（复核发现会自封本机 IPv6、观察到未配置的 202.91.32.x 目标、70% 扫描源
  为云 ASN、预计新增 40-95 规则/天；driver_sha256 Linux 不适用）
- **T1d 凭据证据通道评估**：若把 credential_observed≥3/24h 计入证据，当前仅新增
  4 条提案/2 个 IP（176.53.159.196、80.94.95.118），7d 增量约 2 IP/周；cap 饱和时
  净新增封禁为 0。**决定暂不扩通道**，改为手动作业：已应用 3 条高价值提案
  （176.53.159.196 全端口 24h；80.94.95.118 端口 22 24h + 全端口 1h）；3387 保留
  人工队列（被全端口规则覆盖）
- **T2d 情报安全 bundle** ✅ da18048（合并提交）：apply_intel_source 增 IP 级
  active_fp 门槛（fp_skipped 计数）；成功拉取后按源清理下线条目（TEMP 表分批、
  失败不清库、空/垃圾响应跳过并 warn、IP 规范化/去重）；active_rule_exists 过滤
  expires_ts；mark_false_positive 即时解封 intel 规则；拒绝保留源名；rules
  remote_ip 索引
- **T3d GUI 提案分页** ✅ da18048：状态筛选 + 游标加载更多（+1 探针判到底、
  500 上限、失败提示、Tab 感知刷新、非 pending 只读）
- **T5d 权限根治** ✅ da18048：deploy.sh 快照 umask 0700/文件 0600 分层兜底；
  AppConfig save OpenOptions 0600 + 新建配置目录 0700（空 parent/既有目录边界）
- **T4d VPS 权限收紧** ✅：config 与备份 600、backups 树 700；主库/WAL/SHM
  补刀 600（非 root 拒读）；清理核验产生的快照辅助文件
- **v0.9.5 发版与部署** ✅ 2026-12-05：tag → build/release 成功；deploy.sh 8/8
  （新快照 pre-20261205-012208 目录 700/文件 600 实测、verify-log 283429/283429、
  12 监听口）；v0.9.5 active、11/11、proposals_pending 242（high/critical 52）、
  ai_rules_live_24h 31 / ai_applied_24h 54

## 第四批遗留（更新）

- **凭据证据通道**：数据证明增量极低（+2 IP/周）且 cap 饱和时无净封禁；暂不实现。
  若未来 cap 调整或 SSH 爆破量上升，再按阈值 3/24h 评估（注意 credential_observed
  是"尝试量"非"有效凭据"）
- **capture enforce 前置条件**：修本机/方向过滤（含全局 IPv6）→ 确认 202.91.32.0/24
  归属 → 补 Censys 等扫描器白名单 → 阈值 30-50 → control 模式跑 1-2 周；满足后再评估
- **config 既有 0644 仅在下一次 save 时收紧**（启动只读不 chmod；现网已手工 600）
- **历史备份 pre-* 目录本身仍 755**（父目录 700 已阻断穿越；如需彻底在 prune 时补
  chmod）
- **指纹 GUI 编辑器**、**提案分页 Web/GUI 已齐**、SSH 凭据证据盲区、慢窗检测候选
  继续留 backlog
- **AI Agent 捕获专项**：`plan-ai-agent.md`（llmapi 诱饵网关 + 三路采集端点 + `llm_hint` 结构化捕获；已交付 T1–T6）
