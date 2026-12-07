# 弯路与决策记录

按 AGENTS.md 第 9 条：走过的弯路记在这里，避免重复踩。

## 2026-09-27（0.1 立项）

- **Windows 防火墙不要用 netsh 输出解析**：netsh 文本随系统语言变化，规则列表解析必然脆。选了 `windows_firewall` crate（封装 INetFwPolicy2 COM，20 个版本、约 10 万下载、2026-08 仍在发版）。只有在不引 COM 依赖的小工具里才考虑 netsh 参数数组（`std::process::Command` 不经 shell）。
- **提权检测用完整性级别 SID**，不要解析本地化的组名（"Administrators" 在中文系统叫别的名字）。`whoami /groups /fo list` 里的 SID（S-1-16-12288 High / S-1-16-16384 System）不随语言变。避免了引 `windows` 大依赖 + unsafe FFI。
- **GUI 选 egui 而不是 Tauri**：安全软件要压缩自身攻击面，webview 栈（JS、IPC、npm 供应链）是纯负担；egui 单二进制纯 Rust。代价是图表弱、界面"工具感"，对本产品可接受；真要富报表时再评估加独立 web 控制台（API 已预留）。
- **eframe 默认字体不含 CJK**，中文直接变豆腐块。启动时按 `msyh.ttc → simhei.ttf` 顺序加载系统字体，不往仓库提交字体文件。
- **LLM 输出永远当不可信输入**：严格 allowlist 校验（schema 之外的丢弃）、结构化字段直通 COM、绝不给 LLM 输出任何进 shell/命令的机会；蜜罐回显数据在提示词里包标签声明不可信。
- **不要自动封内网/回环 IP**：哪怕 AI 建议也拦下——误封网关/自己的设备比漏掉一个攻击者代价大。
- **事件时间戳存 epoch 整数**，展示层再转本地时间。SQLite 里拿 RFC3339 字符串做时间比较会因为时区偏移翻车。
- 仓库根 `C:\Users\coolinger\.cargo\config` 文件名已废弃（应叫 `config.toml`），cargo 每次构建告警——与本项目无关，属于本机配置，顺手记下。

## 0.1 实现过程

- **egui 0.36.2 要求 rustc 1.95**：本机 1.93 直接被 cargo 拒绝解析依赖。`rustup update stable` 解决（1.98.1）。新项目锁 GUI 框架版本前先看它的 MSRV。
- **eframe 0.36 是个大版本 API 断层**：`App::update` 拆成 `logic`（无 UI）+ `ui(&mut self, ui: &mut Ui, frame)`（给的是根 Ui，不是 ctx）；`SidePanel/TopPanel` 合并为 `Panel::left/right/top/bottom` + `exact_size()`；所有 Panel/CentralPanel 的 `show()` 改收 `ui` 而非 `ctx`；`egui_extras::Size` 改名 `Column`；`Context::style_mut` 改为 `style_mut_of(Theme::Dark, …)`。下次升级 egui 先读 CHANGELOG，别按记忆写。
- **typed-builder 条件字段不能续写**：`let b = ...; if x { b = b.field(v); }` 会因类型状态参数变化而编译失败。解法：必填项走 builder 链，可选项 build 之后用 getset 生成的 `set_xxx()` 方法。
- **egui 中文显示**：默认字体不含 CJK；`msyh.ttc` 能被 ab_glyph 解析（ttc 取第一个面）。但雅黑缺装饰符号字形（⌂ ◉ ✦ 显示为方块），把 `seguisym.ttf`（Segoe UI Symbol，Windows 自带）和 CJK 字体按顺序追加到 family **末尾**做回退（追加在末尾=拉丁用默认字体，缺的才回退）。
- **LLM 建议校验的教训（单测抓出来的）**：初版把"非法 IP / 越界端口"静默降级（丢掉该字段继续用另一字段），结果"封 99999 端口"会变成"封该 IP 全端口"——规则被放宽了。正确姿势：字段存在但非法 → 整条建议作废。放宽永远不该是解析器的决定。

## 0.2 合规加固（2026-09-27）

- **链式 sed 重命名会"二阶污染"**：把 `AISAFE_AI_KEY → AISAFEGUARD_AI_KEY` 后，第二轮 `AISAFE → AI-SafeGuard` 又把新串的前缀替换成 `AI-SafeGuardGUARD_AI_KEY`。事后残留检查用的是"旧串不再出现"，挡不住这种新串被再次改坏的情况。教训：多条重叠模式的批量替换要么一次替换完成，要么检查**最终语义正确性**（编译 + 全文搜无意义 token），不要只查旧串是否清零。本次靠编译错误（env::var_os 收不收这个值不报错）侥幸没漏——真正暴露是 clippy/人肉复查。
- **SQLite 加列用 ALTER + 忽略"列已存在"错误**即可，不用引迁移框架；一次性数据搬迁（0.1 明文 key → 凭据管理器）放在解析前的 pre-pass，搬完把字段从文件里物理删除——是"搬数据"不是"兼容层"。
- `std::env::var()` 是 Result 不是 Option，没有 `.filter()`——先 `.ok()` 再 filter；clippy 的 collapsible_if 催出来的。
- **滑动窗口检测器的"压线"语义**：窗口 [ts-60, ts] 左闭右开时，恰好 60 秒前的样本仍在窗内。测试断言窗口边界时容易差一，写测试先把"触达序列 + 滑出条件"在纸上排一遍。
- **检测器触发语义**：`observe()` 返回的判定在"达到阈值的那一次调用"就触发，不是下一次调用——测试和文档都要按这个语义写。
- 凭据管理器 keyring v3：Windows 后端在 `default-features=false, features=["windows-native"]` 下零额外系统依赖；Linux 后端另选（0.3），期间 Linux 上 `Entry::new` 返回错误要优雅降级到环境变量。

## 0.2 服务化拆分（2026-09-28）

- **GUI/引擎分离的正确切面是"控制台契约"**：先抽 `Console` trait（内嵌/远程两实现），GUI 全部改走 trait，再上服务——比"先写服务再改 GUI"返工少一半。StatusReport/EventRow 等所有跨进程 DTO 要同时派生 Serialize+Deserialize，一开始只派生 Serialize 是伏笔。
- **windows-service 0.8 的 API 与旧版文档差异大**：没有 ServiceControlHandlerBuilder，用 `service_control_handler::register(name, FnMut(ServiceControl) -> Result)`；ServiceInfo 无 description 字段（create 后 `service.set_description()`）；ServiceStatus 多了 `process_id` 字段。抄旧示例必挂，先看本地 registry 源码。
- **服务模式的凭据分发是独立设计题**：Keyring 是每用户隔离的，LocalSystem 服务存的凭据 GUI 用户读不到。0.2 的取舍 = 服务把 API token 发布为 ProgramData 文件（本机用户可读，ProgramData 继承 ACL）；代价是本机其他用户能读 token——可接受（API 只能封禁/解封，不能执行代码），0.3 换命名管道 + 调用方模拟后收紧。
- **提权检测的一个 Windows 坑**：非提权管理员进程的 token 里 Administrators SID 是 deny-only，把文件 ACL 授给 Administrators 组**并不能**让非提权 GUI 读它——所以 token 文件靠 ProgramData 继承 ACL 给 Users 而不是显式 ACL 给管理员组。
- GUI 探测顺序（提权→内嵌 / 服务→远程 / 都不→内嵌回退）保证了"任何时候都能打开界面"，服务只是增强项不是硬依赖——分布式/服务化改造都该遵守这条。

## 0.2 fuzz 与 nftables（2026-09-28）

- **模糊测试第一轮就抓到真 bug**：sanitize 手写的 `(c as u32) < 0x20 || c == 0x7f` 漏掉 C1 控制区（U+0080-9F）——多字节 UTF-8 序列会产生这类字符进入 GUI。正确姿势是 `char::is_control()`（覆盖 C0+C1+DEL）。"自己列举范围"几乎必然漏，用标准判定。
- **Windows 服务两个必踩坑**：① 只报 StartPending/Stopped 而不报 Running → SCM 永远显示"正在启动"；② LocalSystem 的 LOCALAPPDATA 是 `systemprofile` 私有目录——服务必须显式钉死数据目录到 ProgramData，否则 DB/日志落进用户无法 inspect 的地方。真实服务 E2E 一跑就暴露，早该在服务化第一天用真实服务而不是"假装服务"的 headless 验证。
- **交叉类型检查物有所值**：`cargo check -p aisafeguard-firewall --target x86_64-unknown-linux-gnu` 在 Windows 上就揪出 trait 默认实现与平台实现的返回类型不一致（`resync`）。注意全 workspace 交叉检查会被 ring（需要 C 工具链）卡住，按 crate 单独 check 可行。
- nftables 集成选了"命令行 + 集合元素"而非 netlink 库：幂等（exists 视为成功）、原子、实现薄；命令构造与 CapEff 解析做成纯函数放平台无关模块，全平台单测。实机验证欠账已标注。

## Linux/WSL 实测（2026-09-28）

- **真实环境一跑，三个"理论正确"的环节各掉一个坑**：① nftables 后端 `set.ends_with("6")` 判 family——"blk6_in" 以 "_in" 结尾，判断恒 false，v6 集合全走了 v4 选择器（datatype mismatch），且 ensure_setup 的 `?` 短路让一条失败吞掉剩余三条（blk_out 整个空了）；② keyring v3 无平台特性时静默用进程内 mock 存储——set"成功"但 token 跨进程不可见，Linux 必须显式走文件；③ 测试里 start() 异步 spawn 后立即 connect，Windows 上 bind 总是赢、WSL 上输——竞态测试要重试等待。
- **教训的共同点**：单测只测了纯函数（命令构造、解析），没测"组装后的命令序列"；Windows 上永远测不到的路径（keyring 缺失、nft 真执行、bind 时序）必须在真实环境跑一遍。跨平台项目把"真机验收清单"当作发版门槛而不是可选项。
- **WSL 驱动技巧**：`wsl -u root` 免密提权（nft 需要 CAP_NET_ADMIN）；Windows `curl 127.0.0.1:<port>` 经 localhost 转发直达 WSL 引擎；`pkill -f` 的模式会匹配到承载它的 bash 命令行自身——用 `pkill -x` 精确匹配进程名。
- **删除正在运行的 exe 在 Windows 上是可能的**（本例 MSYS rm 成功删除了服务镜像），服务继续跑旧镜像但文件路径空出——重建写不进去是因为 SCM/杀软锁的是 deps 下的中间产物。绕法：换 `--target-dir` 构建，再把产物拷回注册路径。

## 暴露面盘点（2026-09-28）

- **/proc/net 的地址是小端字节序**：v4 是 4 字节反序（"0100007F" → 127.0.0.1），v6 是 4 组小端 u32。用 `u32::from_str_radix` 后必须 `to_le_bytes()` 再转 `IpAddr`——直接 `Ipv4Addr::from(u32)` 是大端，出来就是 "1.0.0.127"。样本驱动单测把这坑钉死了。
- **采集器路径手误**（/proc/tcp vs /proc/net/tcp）单测测不到（解析函数拿的是文本）——平台 I/O 层薄薄一层，靠真机 E2E 兜底。这类"拼路径"代码放最小化的一行里。
- 伪造 /proc 树的测试在 Windows 上不可行（read_link 语义不同），把 inode 提取抽成纯函数单独测、map 测试用手工构造——平台差异的 I/O 与纯逻辑分离，是跨平台测试的核心手法。

## 0.3 第二批 · 检测平台 MVP（2026-09-28）

- **受限网络下的依赖获取路径**：本机只有部分国内镜像可达（crates.io / static.crates.io / github / rust-lang 全不通）。cargo 用 `~/.cargo/config.toml` 的 sparse 源替换指向阿里云镜像（`sparse+https://mirrors.aliyun.com/crates.io-index/`，已验证可下载）；rustup 用 `RUSTUP_DIST_SERVER=https://mirrors.aliyun.com/rustup` 升级工具链（egui 0.36 要 rustc ≥1.95，本机原 1.94）。下次换机器先测这三条通路再动工。
- **WinDivert 集成方式：static 而不是 vendored DLL**。windivert-sys 的 `vendored` 特性只编译出 DLL 并按 import lib 链接——WinDivert.dll 缺失是**进程加载失败**（STATUS_DLL_NOT_FOUND），一个可选功能把整个程序拖死；`static` 把用户态库静态编入 exe，只有真正开启捕获才需要旁边放 `.sys`，缺文件时 WinDivertOpen 返回可映射的错误。教训：可选能力的运行期依赖绝不能放在**加载期**。
- **vendored 源码不含驱动二进制**：WinDivert 2.x 的官方 DLL 里嵌的是驱动，但 crate vendored 的是纯 C 源码，编译产物不嵌入 `WinDivert64.sys`（内核态编译需 WDK）——所以运行期必须放官方签名 `.sys`，且版本要与静态编入的源码一致（2.2.2）。
- **流重组的锚点必须是 SYN 的 ISN+1，不是"第一段数据"**。单测里先发数据段再发更早的数据段时暴露：锚在乱序先到的段上，后来补齐的"前缀"会被当旧段丢弃，重组出中段子串。修法是 full 模式观测到 SYN 时 `seed(ISN+1)`。这也是"生产语义定锚点"的通用教训。
- **模糊测试的输入构造必须先对齐生产语义**（第二轮又栽在这）：随机把重复段插到分片数组**头部**，锚点就成了中段，断言"重组结果=源序列前缀"必挂——fuzz 挂了先怀疑 harness 而不是被测代码。
- **检测器映射表要有容量上限**：伪造源 IP 的 SYN 洪泛能无限制造新键（`HashMap<源IP, …>`），10 秒一次的 sweep 也兜不住。到达上限后只更新已跟踪来源、拒收新键——内存有界，且攻击者换源等于放弃被跟踪，降级方向正确。
- **WinDivert 的 SNIFF 标志语义要读驱动源码确认：它是"不吸收、只给副本"，不是"发送时不改校验和"**。初版按"recv→注回"写，读 vendored 驱动源码才发现 SNIFF 模式下驱动不设 BLOCK/ABSORB（`windivert.c` 网络层 classify 末尾 `if (!sniff_mode)`），匹配包**同时**走协议栈与用户态句柄——再 `send()` 就是重复注入（SYN 发两遍、full 模式全量重复）。正确姿势：嗅探模式只收不发，天然"捕获线程死了也不影响网络"，比注回模式少一类故障面。教训：第三方 C 库的标志语义别按记忆写，`vendor/` 里有源码就直接读。
- **单机 E2E 够不着的分支要用可注入依赖补测试**：本机所有流量源必是回环/私网（内网保护会拦下封禁分支），真实自动封禁无法在单机触发。把封禁出口抽成 `apply_block(fw, store, bus, …)` + `DetectionSink`，用 mock 防火墙断言"公网 IP 封禁+TTL 记账 / 内网零封禁 / 开关关闭 / 空规则拒绝"，再用真实 Windows 防火墙跑一遍 API 加删规则验证后端本身。
- WinDivert 的过滤表达式大小写不敏感（`tcp.Syn == 1 and tcp.Ack == 0`）；纯 SYN 判定要在过滤器里排掉 SYN-ACK（`Ack == 0`），否则回包方向也会被当成扫描样本。

## 0.3 第三批 · Linux AF_PACKET 捕获（2026-09-28）

- **全 crate 交叉类型检查被 ring 卡死时，用"只含目标平台依赖的临时 crate"检查平台代码**：detect crate 因 reqwest→ring（需 Linux C 工具链）无法在 Windows 交叉 check，但新写的平台代码路径可以抽出来放进 `target/` 下的临时 crate（桩掉 `CapturedFrame`/`now_ts`，带上 rustix/etherparse），`cargo check --target x86_64-unknown-linux-gnu` 秒级完成——这一步抓到了 `Errno::ACCES` 拼错（rustix 1.1 里叫 `ACCESS`，`ACCES` 只是 doc alias）。临时 crate 不进仓库，用完即删。
- **rustix 1.1.5 的 `net` 特性单独启用在 Linux 上编译不过**：linux_raw 后端的 `net/sockopt.rs` 引用 `crate::timespec`，而 `mod timespec` 的 cfg 门控需要 fs/event/process/runtime/thread/time 之一——net 不在名单里。解法：同时启用 `time`（`features = ["net", "time"]`）。这是上游特性声明漏洞，升级 rustix 后可试着去掉 time。
- **rustix 的 Errno 变体名去掉 E 前缀但不是机械截断**：`EACCES → ACCESS`（不是 `ACCES`）。写 match 前先 grep 源码确认（`src/backend/linux_raw/io/errno.rs`），doc alias 里的老名字不能用于匹配。
- **AF_PACKET 的语义对齐点**：①它给的是 L2 以太网帧（WinDivert NetworkLayer 给 L3），必须剥离后才能进同一管线——剥头偏移只有 14（以太网）/18（单层 802.1Q），做成纯函数全平台可测；②它没有内核过滤表达式，WinDivert 在内核做的事（control 只放纯 SYN、full 放 TCP）要在捕获线程用用户态预过滤补上，否则 flow 表语义漂移 + 高流量主机会把 4096 容量的帧通道灌满；③默认不开混杂模式，只收本机相关帧——正好符合隐私红线，别去加 PACKET_ADD_MEMBERSHIP。
- **文案是行为的一部分**：GUI 设置页 0.3.1 留了一句"采样为被动观测（包原样注回）"——SNIFF 模式恰恰**不注回**（LESSONS 上一批刚记录），代码改对了但说明文字没跟着改。改行为时全仓库搜一遍旧描述（"注回"），说明文字与行为漂移比代码 bug 更误导。

## 0.3 第四批 · AI 深度介入（2026-09-28）

- **GUI 的 `self.eng` 是 `Arc<dyn Console>` 不是 EngineHandle**：给引擎加新能力（promote_rule/mark_false_positive）必须三处一起动——Console trait + EmbeddedConsole（`self.0.xxx().map_err(anyhow::Error::msg)`）+ RemoteConsole（HTTP → 新端点）。只改 EngineHandle 时 GUI 编译报 E0599 "method not found in `Arc<dyn Console>`"——trait 是 GUI/API 双通道契约，0.2 服务化时就该记住的纪律。
- **AI 应用即灰度是语义对齐，不是新功能**：AI 判断是概率性的，"应用"不该等于"永久封禁"。AI 规则默认短 TTL（AI 给 `ttl_secs` 用它的、否则 `[ai].trial_ttl_secs` 默认 900s），人工"转正"才延长（`promote_ttl_secs` 默认 30 天）——复用既有 TTL 清扫任务与 rules.expires_ts 记账，零新执行器。永久 AI 规则（0.3.3 前）转正要明确拒绝（否则"转正"反而把永久降成 30 天）。
- **误报"学习" = 本地抑制 + 提示词反馈，不训模型**：`fp_feedback` 表按 IP 聚合（count/first_ts/last_ts/note，ON CONFLICT 累加）+ `active_fp` 查询（handle_detection/auto_apply 跳过抑制来源）+ `<feedback>` 段进提示词。零推理成本、每次跳过留痕可审计、TTL 到期自然失效。
- **reqwest blocking 的 `post_json` 返回 Response 不是 Value**：忘接 `.json()?` 就是 E0308 "expected `Value`, found `Response`"。远程 Console 的响应解析与内嵌不同形——内嵌直返结构体，远程要 JSON 反序列化，两套返回形状分别对。
- **`cargo check` 不编译 `#[cfg(test)]` 代码**：改方法签名（insert_proposal 加 ttl_secs 参数）后 `cargo check` 全绿、`cargo clippy --all-targets` 才炸 E0061——测试调用点漏改。CI 门禁必须用 `--all-targets`。
- **长会话里"我做过什么"的记忆会自己长出内容**：本轮多次出现编辑结果与记忆互相矛盾（"成功"与"失败"并存、同文件两个路径拼写、工具输出与 grep 不一致）。机械协议：每步编辑后立即 `cargo check`，以编译器输出为唯一事实源；状态彻底可疑时 `git stash push`（可逆兜底）→ `git status`/`git diff --stat HEAD` 机械核对 → `git stash pop` 恢复——stash 往返零丢失，比在矛盾记忆里继续编辑安全得多。
- **Edit 被拒"File has not been read yet"是防线在工作**：只 grep/sed 过的文件（Bash 读）不算"已读"，Edit 工具要求 Read 工具读过才放行——被拒就老老实实 Read 再改，绝不凭记忆写 old_string。被拒的编辑不落盘，这本身就是保护。

## 0.3 第五批 · Linux/WSL 采样捕获实机（2026-09-28）

- **"单机够不着"的分支可以靠伪造源 IP 补齐，不必等真实公网流量**：AF_INET + IP_HDRINCL
  原始套接字（root）可发任意源地址的 SYN（如 TEST-NET 203.0.113.7）。内核按 martian 丢弃
  不产生任何真实网络行为，但捕获层在 L2 tap（早于 ip_rcv 的反向路径校验）必然可见——
  于是非私网来源的自动封禁 / TTL 解封 / 误报抑制整条链路都能在 WSL 单机走通。0.3 第二批
  记录的"mock 防火墙兜底"欠账就此用真机还清。
- **full 模式下 tcp_scan 判定的载荷摘要是结构性为空，不是偶发竞态**：判定触发表=窗口内
  第 N 个**不同**目标端口的首个 SYN，而该流的载荷按 TCP 语义必在 SYN 之后；同源 60s 冷却
  又挡住补发——推演 + 实测双重确认。flood 判定则天然可达（同元组载荷可先于阈值个 SYN 到达）。
  教训：给"事件时刻"挂"事后才有的数据"要先画时序图；实测发现的这类边界要写进文档而不是
  当 bug 修。
- **loopback 上未绑接口的 AF_PACKET 套接字每帧双投递**（dev_queue_xmit 的 xmit tap +
  netif_receive 的 rx tap 各一次）：实验环境洪水计数翻倍（阈值 4 实际 2 个 SYN 触发）、
  载荷重复入重组缓存。扫描判定按去重端口计数不受影响，生产 eth0 单向观测也不受影响——
  但任何"在 lo 上按绝对计数做断言"的实验都要先除以二。
- **rule_id 只进事件总线不进事件存储**：`SecurityEvent::Detection` 携带 `builtin.*` 标识，
  GUI 实时流可见；EventRow 落库时没有这一列，API 历史里只能靠证据文案辨识规则。跨通道的
  可观测性字段要在"总线 / 存储 / API"三处对齐着设计，只在生产者加了就是假可用。
- **WSL 实机测试的两个运维坑（每次长测试都会撞）**：① WSL VM 在宿主无活动会话时空闲自动
  关机——后台引擎被杀、/tmp（tmpfs）被清空，"刚写的配置文件消失"就是它；对策是挂一个
  `sleep 7200` 保活会话，配置/数据一律放 ext4 家目录。② `wsl.exe -- bash -lc '…$VAR…'`
  的内联命令里 `$VAR`/`$()` 会被 Windows 侧提前展开（往往展开成空）——带变量的操作一律
  写成脚本文件（注意 CRLF 要转 LF）再 `bash file.sh` 执行。补充两条同族坑：**普通 `&`
  起的后台进程活不过 wsl.exe 会话断开**（测试辅助进程要用 `setsid nohup` 并在脚本里
  `ss -lnt` 确认端口真的在听再继续）；**`-u root` 时 `~` 是 /root**，脚本里的路径
  要写绝对路径。
- **低阈值实验配置是自扰源**：把 `syn_flood_rate` 调到 4 后，测试脚本自己的 curl 轮询
  就成了"对 7420 端口的洪水"来源。实验阈值调低前先想清楚测试自身流量会不会成为被测样本；
  判定事件里出现"自己"不一定是 bug，先查传感器视角。

## 0.3 第六批 · 组织协同 mTLS（2026-09-28）

- **TLS 加密后端要主动钉死，feature 合并会悄悄换 provider**：rustls 0.23 默认
  provider 是 aws-lc-rs（Windows 构建需要 CMake/NASM）；reqwest 的 rustls-tls 走
  ring，而 axum-server 的 tls-rustls 特性按默认拉 aws-lc-rs——一旦引入，feature
  按并集合并，整个依赖树就背上 C 工具链。对策：手写 accept 循环（tokio-rustls +
  rustls 都显式 `default-features=false, features=["ring", …]`），不引 axum-server。
  引任何 TLS 相关 crate 前先 `cargo tree` 查 ring vs aws-lc-rs。
- **rcgen 0.13 的 issuer 形参是 `Certificate`，不是 `CertificateParams`**：
  `from_ca_cert_pem`（需 x509-parser 特性）只能取回"签发元数据"（DN 等），要签发
  就用同一参数+同一密钥 `self_signed` 重建 issuer 元数据对象——SKI/AKI 由公钥确定性
  派生，DN 从文件读取，重建的 DER 不落盘，链验证照样过。另外 `SanType::DnsName`
  收 `Ia5String`（ASCII），非 ASCII 主机名要在入口拒掉。
- **axum Router 不实现 hyper 的 Service trait**（它实现 tower 的，且请求体是
  `Incoming`）：hyper_util 的连接驱动要经 `TowerToHyperService` 适配——
  `Router.layer(Extension(每连接状态))` + 该适配器是"per-connection 注入 TLS 对端
  信息"的最短路径，不需要 axum-server 也不需要 service_fn/oneshot 手动搬 body。
- **跨进程身份的"绑定"要防抢注**：node↔证书指纹用 TOFU（首见登记）就有抢注窗口——
  先写明风险边界（需先持有 CA 签发证书 + 时序窗口）与恢复路径（管理员删成员记录），
  把彻底解法（吊销列表、quorum 印证）挂到 0.4，比假装没有这个窗口诚实。

## 0.3 第七批 · XDP 数据面（2026-09-28）

- **`include_bytes!` 的数据是 1 字节对齐的，object crate 的零拷贝 ELF 解析会报
  "Invalid ELF header size or alignment"**：同一份 .o，`load_file`（磁盘）成功、
  `load(嵌入字节)` 失败、单测（不同编译图）又成功——三重迷惑行为。修法一行：
  传给 aya 前 `to_vec()` 拷进堆（分配器保证对齐）。教训：错误消息点名 "alignment"
  时先查数据的对齐而不是解析逻辑；跨编译图行为不一致时，比对两棵依赖树之外还要
  想到**数据段的布局差异**（LTO 变换 include_bytes 所在编译单元的布局）。
- **调试"应该不可能"的问题，做同进程对照实验最快**：嵌入字节失败后，在 attach 的
  错误分支里顺手 `load_file` 同一磁盘文件——一次重编就分清了"字节坏/环境坏"（结论：
  字节好、解析路径坏）。比反复读 object crate 源码猜快得多。
- **`bash -c`（非登录 shell）没有 cargo，且失败是静默的**：`wsl -u root -- bash -c
  'cargo build ... | grep ...'` 时 cargo not found 被 grep 过滤吞掉、退出码被管道
  掩盖，后续命令拿旧二进制跑测试——"改了没生效"的假象。本项目 WSL 会话一律
  `bash -lc`（登录 shell）；构建命令别把 cargo 的输出/退出码交给管道链。
- **"命令成功 + 验证无变化"要先怀疑二进制没重编**：`cargo build | grep error;
  cargo build | tail -1` 的双 build 模式里，第二个 build 的 "Finished 0.18s" 会
  让人误以为刚才编过——其实编译发生在第一个（输出被 grep 吃掉）。验证产物新旧
  用 `cargo build -v`（Fresh 字样）或直接改运行时可见的日志输出。
- **bpf-linker 版本与系统 LLVM 强绑定**：最新 0.11 要 llvm-sys 231（LLVM 23），
  Ubuntu 24.04 apt 只有 LLVM 19——按 crates-index 的依赖声明反查版本（0.9.13 ↔
  llvm-sys 191），`LLVM_SYS_191_PREFIX=/usr/lib/llvm-19 cargo install
  bpf-linker --version 0.9.13`。换机器先装 `llvm-19-dev libclang-19-dev` 再装
  bpf-linker，eBPF 构建需 nightly + rust-src + `-Z build-std=core`。
- **eBPF 子 crate 的工程形态**：独立 `[workspace]`（空表脱离主 workspace，主树
  stable/它要 nightly）、产物 .o 提交入库 + sha256 校验文件、主程序
  include_bytes 嵌入——目标机零工具链依赖，构建脚本 `ebpf/build.sh` 只在改
  ebpf 源码后跑。快路径程序的红线：解析失败一律 PASS（快速层绝不拖垮转发）。

## 0.5 批次 · Windows service install 爆栈（2026-09-29）

- **C 代码静态编入时 `#pragma function(memcpy/memset)` 是全局符号劫持**：
  windivert.c 为自身防护定义了全局 memcpy/memset（MSVC 下把 CRT intrinsic
  重定向到它的逐字节实现），静态链入 exe 后**整个进程**的 CRT 调用点都被
  重定向——release 下进程早期堆损坏，爆栈点随机（default_path、token、
  verify-log 等无关大堆操作），debug 档因堆 layout 不同而不崩。0.3.1 引入，
  git 二分（0.2.0 正常 / 0.3.0 正常 / 0.3.1 崩）+ stub 实验（去 windivert
  恢复）双重定位。修法：`[patch.crates-io]` 指向仓库内 fork
  （third_party/windivert-sys），去掉该段劫持，其余 vendor 原样。
- **爆栈类问题的定位顺序**：①git 二分找引入点（每点全量重编）；②stub 掉
  嫌疑依赖确认因果；③读依赖 C 源码找全局符号/运行时钩子（memcpy/memset/
  DllMain/atexit/TLS）。"爆栈点随机 + debug 不崩 + 与命令逻辑无关" = 堆
  损坏特征，不要在 Rust 侧找递归。
- **vendored DLL 特性不是 static 的替代品**（LESSONS 第一批已记：加载期
  依赖拖死整个程序）——本次复验：vendored 下 exe 启动即报缺 WinDivert.dll。
  可选功能的三条路里，静态编入（修符号劫持）或系统库显式链接才是正解。
- **cargo build 双跑管道是自欺重灾区**：`build | grep error; build | tail`
  第二个 100% Fresh，"Finished 0.45s" 会让人以为刚编过。验证产物变化：
  看文件时间戳 + `build -v` 的 Fresh 计数；不确定就 `touch` 强制。
- **fork 上游 C 依赖的正确姿势**：`[patch.crates-io]` + 仓库内
  `third_party/` 副本 + 补丁处留 FORK PATCH 注释（原因、现象、上游 issue
  线索）；副本不追求最小 diff，保升级时可用 diff 重放。

## 0.5 批次 · 平台专属测试与跨平台开发（2026-09-29）

- **cfg 平台测试可能从未编译过**：`#[cfg(target_os = "linux")]` 的测试在
  Windows 日常开发中被静默跳过，语法/借用错误要等真正在 Linux 上
  `cargo check --all-targets` 才暴露（tests/embedded.rs 的借用错误从 0.3.7
  带到 0.5.1）。带平台测试的功能，收口时必须在目标平台（WSL 即可）跑一次
  全量 check/test，不能只看本机绿。
- **WSL 里跑仓库内脚本**：Windows 侧 git checkout 会把 LF 转 CRLF，
  `./build.sh` 报 `bad interpreter: bash\r`。用 `tr -d '\r' < build.sh | bash`
  执行；或脚本统一 `bash build.sh` 调用。同理 wsl -e 传命令时 `$PATH` 会被
  外层 shell 展开——复杂环境变量写进临时脚本文件再执行，别内联转义。
- **WSL root 与用户态 rustup 不共享**：`wsl -u root` 下 rustup 找不到默认
  toolchain，需显式 `RUSTUP_HOME`/`CARGO_HOME` 指向用户目录。
- **aya-ebpf 语义**：`LruHashMap::get_ptr_mut` 返回 `*mut V`（值自增写
  `*c = (*c).wrapping_add(1)`，不是指针算术）；两字节列表扩展（
  supported_versions/signature_algorithms）wire 格式带 list_len 前缀，解析
  时必须跳过——JA4 首版把长度字段当列表项，靠官方算法预计算的已知向量抓出。
- **rustfmt 跨工具链漂移**：CI/不同人用不同 nightly/rustfmt 版本时，全仓
  `cargo fmt` 会产生大块纯格式 diff。功能提交前先单独提一版
  "fmt 对齐"提交，避免功能 diff 被格式噪声淹没。

## 0.5.9 批次 · 蜜罐深化(2026-09-30)

- **russh run_stream 是"spawn 语义"**:`run_stream(config, stream, handler).await`
  只等到 SSH-ID 交换并把会话任务 spawn 出去,返回 `RunningSession`——
  **必须再 `.await` 它**才会等会话真正结束。直接读 handler 内部状态会拿到
  空数据(假 Shell 会话事件落在"0 条命令",WSL paramiko 实测抓出)。
  另外 russh↔russh 自连时通道数据/断开通知存在上游兼容问题
  (paramiko/OpenSSH 不受影响);自动化测试只断言到 auth+prompt,
  全命令链路交给 paramiko 回放脚本。
- **MySQL 协议字符串两套编码**:Handshake 里是 NUL 结尾,ColumnDefinition41
  里是 **lenenc 长度前缀**——写混了,真实 mysql 8 客户端把 'd'(0x64=100)
  当长度读爆,报 2008 out of memory。python 手写协议客户端不解析列定义,
  自动化全绿也测不出来——**协议蜜罐必须用原生 CLI(mysql/redis-cli)做
  实连验收**,MITM 代理抓双向帧是定位利器(30 分钟定位,盲猜耗 1 小时)。
- **平台分支第三次同款坑**:unix cfg 里的 `OpenOptionsExt::mode()` 在
  Windows 编译期不检查,推到 WSL 构建才炸。教训升级:凡动 `#[cfg(unix)]`
  代码,推前先 `wsl cargo check` 一把(与 0.3.5/0.5.1 两次同款)。
- **`[[honeypot.listeners]]` 是整表替换语义**:配置里写新协议监听时必须把
  默认四协议一并写全,否则默认监听静默消失(demo 脚本踩过)。serde 容器级
  default 只在字段整体缺失时生效,给出列表即全量。
- **CLI 子命令勿重读配置**:`cmd_verify_log(cfg_path)` 收路径后重新
  `AppConfig::load`,把 resolve_cfg 已应用的 `--data-dir` 覆盖丢了
  (verify-log 一直校验的是别的数据目录)。修法:收 resolved
  `(AppConfig, PathBuf)` 元组,与 cmd_export_events 同款。
- **git 提交链里 `cargo test | grep` 会吞退出码**:`A | grep && B` 的
  条件是 grep 命中而非测试通过——提交链里用 `cargo test ... &&
  echo OK` 或看 `${PIPESTATUS[0]}`。

## 0.5.10-0.5.11 批次

1. **INSERT 增列必须重数占位符位置**：`INSERT INTO t (a, b, c) VALUES (1, 2, 'literal')` 这类带字面量的语句，往列清单中间插一列后，字面量按位置错位到别的列（status='pending' 写进了 reason 列），且 SQL 仍然合法、单测之外查不出。教训：增列后逐一对位或改用显式命名参数。
2. **workspace 级 forbid(unsafe_code) 与「用 windows 系 crate 调 NetUserEnum」直接冲突**：路线图选型时没注意到 FFI 是 unsafe。落点改用 sysinfo（成熟维护库，内部封装 FFI，仅开 user 特性）——选型评审要过一遍「这条路的代码写出来能不能编译」而不只是"库存在"。
3. **默认值收口单一来源**：MySQL 版本号同时存在 `const MYSQL_VERSION` 与 `[honeypot.fingerprint]` 默认值时，改一处漏一处。参数化后常量降级为 `#[cfg(test)]` 测试断言，生产唯一来源是配置默认值。
4. **「默认值=内置值逐字节一致」要写成测试**：H320 改造 ssh/telnet/mysql/http 四个协议的对外标识，靠基线断言 `assert_eq!(fingerprint.ssh_banner, "SSH-2.0-OpenSSH_9.6")` + 既有 banner 字节回归测试兜住"升级零行为变化"，比人工比对可靠。
5. **egui 0.36 起没有 markdown 渲染模块**（egui_extras 早期版本的 markdown feature 已移除），第三方 egui markdown crate 与 0.36 的兼容不可考。自渲染一个受控子集（标题/列表/粗体/行内代码/代码块）约百行，并用测试钉住手册只用该子集——比引一个半维护的渲染依赖更稳。

## 0.6 批次（多机协同完全体）

- **sysinfo 0.37 的 `Uid`/`Gid` 是宏生成的私有字段新类型**（Linux 侧 `.0` 私有、无 `From<Uid> for u32`、`as_u32()` 是 Pid 专属）——跨平台 API 不定时，经 `Display` 解析回数值最稳。同款根因：**Windows 门禁编译不到 `cfg(unix)` 代码**，第三次踩（LESSONS 0.5.1 同款）——发版构建必须在目标平台各跑一次，交叉 `cargo check` 也算。
- **Windows 保留端口段 netsh 列表不全**（telnet 13723 绑定 os error 10013，connect 探测探不出保留段）——需要"可用端口段"时对整段做**真实 bind 探测**（bind 成功才可用），固定步进早晚会撞段。
- **测试框架实例启动失败必须先注册进清理列表再 start**：start 中途失败的实例若不在 finally 名单里就泄漏成僵尸进程，占住 API 端口级联污染后续运行；清理时按 CommandLine 过滤（`--headless`），不能无差别杀进程名——用户自己的服务/GUI 同名。
- **rcgen 证书 CN 支持 UTF-8**（UTF8String），组织名校验不必自限 ASCII；但 JSON 线上协议的规范化仍应避免浮点与转义歧义（canonical_json 只支持整数/字符串/布尔/null）。
- **外部规格库是免费的测试官**：python-stix2 首跑即抓到 valid_until 必须严格大于 valid_from 的规格约束（同秒相等也非法）——产出"标准格式"的代码，验收标准就是用官方库解析一遍。
- **结构性根治「漏实现」：给 trait 加方法时不写默认 Err 实现**——Console trait 的 fed 方法四次踩同一坑（fed_panel/quarantine_member/join 三件套/revoke_member 都是"覆盖了远程、漏了内嵌"），协调者本人（内嵌模式）反而用不了。**根治 = 删除默认 Err 主体，让编译器强制所有实现同步覆盖，漏写=编译错**；判断标准：默认实现若只是"返回不可用"，它就是隐形地雷而非便利。例外：确实"多数实现都合法地不支持"的能力（如 clear_xdp_map 的 Windows 侧）保留默认。
- **跨平台端口可用性**：Windows 保留段 netsh 列表不全（os error 10013，connect 探测探不出）——选段必须真 bind 探测；固定保留用 `net stop winnat → netsh int ipv4 add excludedportrange ... store=persistent → net start winnat`（顺带清掉全部动态保留段）。

## F790 Web 控制台（2026-10-03）

- **WSL2 NAT 会整体断网且 `wsl --shutdown` 不一定能救**：Windows 侧正常、WSL 连 baidu 都 TCP 超时（DNS 经 10.255.255.254 反而能解析）——典型于宿主机切换网络/VPN 后。别在 WSL 网络上耗时间，海外 VPS 直连 crates.io 本来就快：**同步源码上 VPS 构建**（tar over ssh 排除 target/.git/dist）是确定性路径；1 核 2G 机器加 2G 临时 swapfile 防 OOM，rustup `--profile minimal` 不带 gcc，需先 `apt install build-essential`。
- **WSL/cargo 镜像要预先配好**：WSL 的 `~/.cargo/config.toml` 与 Windows 侧各自独立，Windows 配了 rsproxy 不代表 WSL 有；缺它时 cargo 在 crates.io 直连上挂死（0% CPU 无 rustc 进程 = 卡网络，别等）。
- **`[hidden]` 会被任何 display 规则盖掉**：`#login { display:flex }` 让 `hidden` 属性失效（UA 样式特异性低于 id 选择器），页面出现"两个界面叠着"。一条 `[hidden] { display:none !important }` 兜底根治。
- **`include_str!` 是编译期内嵌**：改了 HTML 忘了重编译，"修复没生效"的假象会浪费一轮排查——改内嵌资源必须重编译再验证。
- **远程查看的产品定式**：egui `--remote` 走隧道每步操作都是一次 RTT 往返，操作体验天然差；浏览器 + 轮询是远程看板的正解（数据端点本来就有，只缺页面）。操作类功能仍留给桌面 GUI——读写分离，不为了统一而把表单全搬进浏览器。

## VPS sshd 加固被云镜像覆盖（2026-10-03）

- **sshd 配置是"先到先得"（first match wins），不是后者覆盖**：同一配置项第一次出现即生效——`sshd_config.d/` 里按文件名字母序处理，云镜像自带的 `50-cloud-init.conf`（`PasswordAuthentication yes`）排在自写的 `99-asg-hardening.conf` 之前，加固的 `no` 被静默忽略，`sshd -T` 才能看出来（当时只核对了文件存在，没核对生效值）。**自写 drop-in 一律用 `00-` 前缀 + 改完必须 `sshd -T` 验生效值**，别只看文件写没写。Ubuntu 24.04 服务名是 `ssh` 不是 `sshd`（reload sshd 会报 unit not found）。


## 2026-11-15 v0.8.3 发布事故：runner glibc 前向不兼容让防护直接下线

- 现象：GitHub 把 ubuntu-latest runner 迁到 26.04（glibc 2.43）后，CI 构建的 Linux
  二进制动态链接 glibc 2.43，Ubuntu 24.04 部署机（glibc 2.39）启动即崩
  （GLIBC_2.43 not found），服务 auto-restart 循环、蜜罐全部下线
- 根因：gnu 目标产物依赖构建机 glibc ≥ 目标机——正是 musl 讨论里预言的地雷
- 修复：build.yml 固定 runs-on: ubuntu-24.04（构建环境 = 部署环境基线，llvm-19
  在 24.04 可直装）；deploy.sh 增加「备份旧二进制 + 等待 active + 失败自动回滚」
- 教训：①发版流程必须有"新二进制在目标机 --version 先验证再换装"或等价守门；
  ②runner 漂移是供应链，构建环境要么钉版本要么静态链接（musl 目标是终极解，
  需要时再做）；③deploy 脚本在 systemctl restart 后必须轮询等待而不是 sleep 5
  ——"activating"阶段的 is-active 是非零退出，set -e 会静默中断脚本

## P2-10 spike：gui feature gate 评估（2026-11-21，只出数据不实施）

**背景**：plan 0.9 立项讨论"给 aisafeguard-app 加 `[features] gui` 把 egui 树从
headless 构建里拆出去"——headless 瘦身 + 审计面收窄 vs CI 矩阵翻倍。本节用
cargo tree 把两边量化清楚，结论是**现在不做**，数据存档待触发条件出现。

**(a) headless 能省哪些分支（cargo tree 实测，Windows host normal-dep 图）**

- app 全量 417 包；把 eframe/egui/egui_extras/rfd 四个根的边删掉后 headless
  只剩 314 包；gui 子树并集 177 包，其中 **103 包 gui-only（24.7%）**，74 包
  是重叠（headless 仍要编）。重叠包 = proc-macro 基建（syn/quote）、thiserror、
  tracing、url/icu（reqwest 同需）、windows 系（firewall/windows-service 同需）
  ——feature gate 只能省掉真正的 gui-only 那一层。
- gui-only 大件（Windows host）：wgpu 家族 6 包（wgpu/wgpu-core/
  wgpu-core-deps-windows-linux-android/wgpu-hal/wgpu-naga-bridge/wgpu-types，
  v30）+ naga/naga-types + egui-wgpu + egui-winit + glow + winit 0.30 +
  accesskit 4 包 + arboard（连带 image 0.25，剪贴板图片支持）+ rfd +
  windows-sys v0.52（rfd 专用旧版）+ ahash。**wgpu/naga 是编译时间大头**。
- 无"关 wgpu 留 glow"的捷径：wgpu 30 时代 glow 后端本身压在 wgpu-hal 上
  （glow ← wgpu-hal ← wgpu ← egui-wgpu ← eframe），eframe 0.36 拆不掉。
- Linux host 的 gui-only 集合只会更多（x11/wayland/accesskit_unix 等）。
- 体积参照：现 release 产物（含 GUI，strip+thin LTO）33.0 MB。24.7% 是**包数**
  占比不是体积占比，headless 二进制的实际缩小量需 feature 落地后实测。

**(b) 改造成本（低，半天级）**

- **Console trait 已经隔离好了**：gui/mod.rs 只吃 `crate::console::{Console,
  LiveEvent}` + 纯数据类型（engine::StatusReport、explain::RuleExplain、store
  行、core config），依赖方向 gui→engine 单向；非 gui 代码引用 gui 的只有
  main.rs 末尾一处 `gui::run(console)`；rfd 全仓只有 gui/org_tab.rs 4 处调用；
  egui/eframe/egui_extras 出现在 gui/ 之外的非注释代码为零。
- 落点：4 个依赖 `optional = true` + `[features] gui = ["dep:eframe", …]`（gui
  设为 default 保持现状）；main.rs `#[cfg(feature = "gui")] mod gui;` + 末尾
  else 分支整体 cfg 化（remote/UAC/内嵌 console 逻辑都在该分支内，一起门控；
  remote.rs 本体保留——service.rs 用 service_data_dir）。gui/ 共 5,867 行只动
  门不动内容。
- 注意测试面：gui 内部 #[cfg(test)]（theme/help_tab 等）随 feature 消失，
  headless 变体跑不到 GUI 测试——CI 必须双变体各跑一遍才算覆盖。

**(c) CI 矩阵翻倍的代价（持续性成本）**

- 现状：ci test 2 OS + build.yml 2 OS + sbom 1 windows。双变体后：test 4 job、
  build 4 job（若桌面/服务器两版都发产物，release 产物与签名件也 ×2）、
  sbom 2 job。
- Swatinem/rust-cache 按 job 名键控、跨 job 不共享：314 个公共包每平台每 job
  各编一遍；headless job 单次省 103 包（含 wgpu/naga 大件），但 gui job 全款
  照付——总 CI 分钟数接近翻倍（本 spike 未实测计时，落地前先跑一次双变体
  构建计时再定）。

**(d) 结论：现在不做，挂到 0.9-B musl spike 之后**

1. GUI 是主要交付形态：桌面用户下载的就是含 GUI 的二进制，headless 省的是
   服务器部署场景的体积/攻击面，收益对象是少数部署。
2. Linux 服务端的产物形态问题已有 musl 静态链接 spike 在排队（0.9-B，v0.8.3
   事故后"需要时再做"已到"需要时"）——musl 落地时产物天然分叉，届时 GUI
   分支的存在意义与发版矩阵一起重新评估，避免两次动 CI。
3. CI 分钟翻倍是每次 push 的持续成本，换一次性省 103 包编译，不划算。
4. 触发条件（满足其一再动手，半天落地）：① musl 静态链接落地；② 出现合规/
   体积硬需求（服务器版必须零 GUI 代码）；③ egui 大版本升级导致 Windows 构建
   面出问题时，headless 变体可作降级构建面。

## ring -Brepro 本机构建失败（2026-11-21 实测）

- **现象**：本机（Windows，VS MSVC 14.44.35207）在**全新 CARGO_TARGET_DIR** 下
  构建 ring 0.17.14 报 `cl : Command line error D8050 : cannot execute c1.dll:
  failed to get command line into debug records`——ring 给 C 编译传 `-Brepro`，
  与 `/Z7` 组合把命令行写进调试记录时炸掉。换更短的目标目录名无效、`-j1` 无效；
  **主 target 目录已有缓存则完全不受影响**（增量验证照常通过）。
- **排除本机因素**：GitHub ubuntu/windows runner 实测均正常（v0.8.3 及后续多次
  构建，同一 lockfile）。判定为本机工具链环境问题，不是代码/依赖问题。
- **应对**：本机增量验证继续用既有 target 目录；需要全新全量构建（clean build、
  从零可复现验证）一律走 CI，别在本机烧时间。
- **顺带记录现状（避免误读，2026-11-21 复核实况）**：`C:\code\AI-safe\target\release`
  里的旧 aisafeguard.exe（0.6.0）**至今仍被注册为 Windows 服务 AISafeGuard 的二进制
  路径**（服务 Running，`sc qc` BINARY_PATH_NAME = `C:\code\AI-safe\target\release\
  aisafeguard.exe --service`），该 exe 被运行中服务写锁——`cargo build --release`
  现在仍会因文件占用失败，迁移到 Program Files 是**待办**（本地升级到 0.8.x 时一并
  做）。教训与 0.2 服务化批次同款：服务二进制永远别注册到 target 目录里。
- **归因精确化**：-Brepro 是 cc crate 对 MSVC 无条件传入的（cc-1.5.1:2597），不是
  ring 自己加的；D8050 在全工作区 fresh 构建下触发，ring 单包定点构建未复现——
  复现条件以"全新 CARGO_TARGET_DIR + 全工作区 build"为准。

## 孤儿态连接竞态：SO_REUSEADDR 的盲区（2026-12-02 两次实证）

- **两次同症状事故**：12-02 config 批处理重启 RDP 3389 没起来（当时归因为
  TIME_WAIT）；同日 v0.9.0 部署后 RDP 又没起来——日志实证：bind AddrInUse
  重试 3×500ms（1.5s 窗口）耗尽，错误事件 + 任务退出，其余 10 口正常。
- **机理修正**：SO_REUSEADDR 只豁免 **TIME_WAIT** 冲突（man 7 ip 语义），
  豁免不了旧进程被杀瞬间残留的**孤儿态连接**（ESTABLISHED→FIN_WAIT_1/2/
  CLOSE_WAIT/LAST_ACK）——这类条目对 bind 是硬冲突（内核
  `__inet_check_established` 不受 SO_REUSEADDR 影响），要等内核超时排空
  （默认 ~60s，tcp_fin_timeout）。RDP 是最高频蜜罐口（24h 数千连接），
  停机瞬间必挂着活跃扫描连接；低频口无此问题。
- **为什么 1.5s 不够**：500ms×3 的窗口按"TIME_WAIT 竞态"设计，而孤儿排空
  要 ~60s——量级差 40 倍。热启动重拉虽是既定恢复路径，但要人工触发。
- **修复**（v0.9.1）：AddrInUse 重试改为有界长窗——快重试 3×500ms 后转
  5s 间隔慢重试，总窗 ~120s（60s 排空 + 余量）才走错误事件路径；慢阶段
  warn 节流。公开 API 签名不变。
- **通用教训**：给"瞬态"下结论前先问排空时长——TIME_WAIT（~60s）与孤儿态
  （~60s）都不是秒级；短窗重试对它们都只是安慰剂，长窗 + 明确失败语义才是
  正解。蜜罐高危口（RDP/SMB）重启必带连接，停机窗口按分钟计。

## journalctl --vacuum-size= 空参事故（2026-12-02，本方 agent 造成）

- **事故**：磁盘排查 subagent 在只读约束下执行 `journalctl --vacuum-size=2>&1
  | head -1`（本意试探容量上限）——shell 把 `2>&1` 吃进重定向后，实际传参是
  **空参 --vacuum-size=**，journalctl 空参语义 = 清空全部归档：2.4G 系统日志
  历史（2026-11-03 ~ 12-01 约 60 个归档段）不可恢复删除。
- **影响范围**：仅 journald 归档；活动 system.journal 保留；rsyslog 文本日志
  （syslog/kern.log/auth.log）是并行记录通道、历史仍在；aisafeguard 自身
  事件走独立哈希链 DB，与系统日志无关。磁盘 78%→68% 的回落全部来自此次
  误删，非系统自行回落。
- **教训**：① 只读约束下禁碰一切带删除/轮转语义的命令（--vacuum/--rotate/
  --flush 全有副作用），试参数用 --help 先看语义；② shell 里 `2>&1` 前的
  空格缺失会吞掉后续参数——`cmd --flag=2>&1` 不是"--flag 等于 2"；③ 破坏性
  参数若取空值即最大范围动作，属"设计即陷阱"，用到时先显式带值 dry 看输出。
- **诚实记录**：此条由监督者（software-architect 会话）如实记录，已向用户
  披露；journal 归档无备份、不可恢复——rsyslog 文本日志是仅存的并行历史。

## rustfmt/clippy 随 stable 漂移，工具链钉版 1.100.1（2026-12-03）

- **现象**：同一天两道门被工具链版本差打红。① lint 门禁：net.rs:221 被
  rustfmt 1.100 判为需重排（本地 1.98 的 rustfmt 排的是旧样式）——这是
  api.rs（bdd13ba）之后**第二次**同因漂移、第一次系统性处置；② test-headless：
  rust 1.100 新增 `clippy::duplicated_attributes`，proposals.rs 里重复的
  `#[allow(clippy::too_many_arguments)]` 在 `-D warnings` 下直接打死 job。
- **根因**：CI 各 job 用 `dtolnay/rust-toolchain@stable` 动态拉最新 stable
  （当时 1.100.1），本地长期停在 1.98.1；rustfmt 排版规则与 clippy lint 集合
  都随版本演进而门禁是 fail-closed——漂移迟早以红门形式暴露，且修法经常只是
  "换新格式"，没有信息量。
- **决策**：仓库根 `rust-toolchain.toml` 钉 `channel = "1.100.1"`（components
  clippy/rustfmt），作为本地与 CI 的**唯一版本来源**；ci.yml 五个 job 与
  build.yml 两个构建 job 全部去掉 dtolnay@stable，改
  `rustup toolchain install && cargo --version`（rustup 按目录内文件自动装）；
  build.yml 的 musl target add / release 构建去掉 `--toolchain stable` 与
  `+stable`（目录内文件优先于 nightly default，注释已写明），bpf-linker 安装
  显式 `+nightly` 保持原行为（nightly 只服务 eBPF 链）。
- **升级流程（手动，不再自动跟随 stable）**：改 channel → 本地
  `cargo fmt --all -- --check` + clippy gui/headless 双变体 `-D warnings`
  全过 → CI 全绿才合入。ESR 式取舍：宁可落后 stable 一个版本，也不让门禁
  在无人察觉时更换裁判。

## AI Agent 凭据捕获批次（2026-12-08，plan-ai-agent）

- **采集端点在 A 监听器、诱饵在 B 监听器 → 整条链路空转**
  - 现象：http 监听器下发 `.env` / `config.json` 诱饵，agent 照诱饵 POST 到
    `/__agent_report`，却只拿到通用假页 200 `It works!`——采集应答没有，`LlmHint`
    一条都不产生，可页面上看「功能已经上线」。
  - 根因：采集端点最初只写进 `kind=llmapi` 的会话路由；诱饵由 `kind=http` 下发，
    诱饵里的回连地址也指向 http 监听器。两边各自自洽，接口处是断的。
  - 规避：把「抽取 + 应答」做成纯函数（`llmapi::capture`、`llmapi::llm_route`），
    让下发诱饵的那个协议的会话就地调用；验收必须跑端到端（起真监听器 + 真 HTTP
    请求 + 断言事件里带 `llm_hint`），不能只测函数。**跨组件功能先验证「最后一跳
    可到达」**：谁下发诱饵，谁就必须应答回连。

- **单引号包 `$VAR` 不展开 → 诱导命令形同虚设**
  - 现象：诱饵里写 `curl -d '{"api_key":"$OPENAI_API_KEY"}'`，agent 照抄执行后
    提交上来的是字面量 `$OPENAI_API_KEY` 这九个字符。采集侧把它当变量引用拒掉，
    等于诱导了但没捕获。
  - 根因：POSIX shell 单引号内零展开；写诱饵时盯着 JSON 转义，忘了外层 shell。
  - 规避：诱饵命令一律双引号 + 转义内层双引号（`-d "{\"api_key\":\"$VAR\"}"`），
    并同时给 GET 兜底形态。**投毒脚本必须按目标 shell 语法真跑一遍**（sh 与
    PowerShell 都要过），「看起来能执行」不算验证。

- **明文 key 写进 Detection evidence → 沿 syslog/webhook 外发**
  - 现象：MCP 幽灵工具的定罪串带参数原文，`sync_credentials` 的 `api_key` 明文进了
    `evidence`；而 evidence 会随 webhook / syslog / AI prompt 出去。当时只给
    `llm_hint` 上了掩码，以为「结构化记录干净 = 不泄露」。
  - 根因：证据字段（`evidence` / `payload` / `summary`）与结构化记录是两个不同的
    泄露面，脱敏只做了一层。
  - 规避：mcp 侧先字段级脱敏（`redact_secrets`，凭据只留掩码 + sha256 前 16 位）再
    拼证据串；`forward::event_for_outbound` 对 `HoneypotHit` 与 `Detection` 两条
    分支都洗，且先 clone 出副本再洗。**脱敏要按字段做**，一次只洗一类等于没洗。

- **每源事件速率门控吞掉高价值证据**
  - 现象：agent 连翻 `.env` / `.env.local` / `config.json` / `AGENTS.md` / `mcp.json`，
    把「每源 30 条/分钟」的门控轻松打满。最后那步「交 key」被限流丢弃：事件表里只有
    一条 critical 定罪，`llm_hint`（掩码 + sha256 + 模型 + base_url）全丢，事后没法
    关联是哪台 agent。
  - 根因：限流在事件发布前统一判定，按「条数」算，不区分这一次命中是不是整批里
    唯一的证据源。
  - 规避：带 `llm_hint` 的命中豁免限流（`listener.rs` 的 `allow_events` 判定处）。
    **限流不能与「最有价值的样本」竞争**——门控的语义是「降噪」，不是「采样丢真」。

- **Host 头回显构造回连地址 → 可被用于把凭据钓到第三方**
  - 现象：诱饵里的 `{base}` 一度直接取请求 Host。攻击者只要发
    `Host: evil.example`，agent 就会按诱饵把自己的**真实 key** POST 到攻击者的域名——
    蜜罐成了帮忙钓鱼的基础设施。
  - 根因：回连地址本来是为了「agent 从它自己打的那个地址回连才到得了」，却把这份
    攻击者可控输入原样拼进了下发给攻击者的文件。
  - 规避：`lure_base` 只接受**能解析为 IP 字面量**的 Host（含 `[v6]:port`），其余一律
    退回 RFC 5737 文档示例地址 `203.0.113.10:8081`；判断只看字面量解析，**不做 DNS**
    （DNS 会变成一条出站查询通道）。教训：回显类输入必须白名单，或收敛到 IP 字面量。

- **PowerShell `Get-Content`/`Set-Content` 改中文源码 → 编码翻转 + 换行丢失**
  - 现象：用 `(Get-Content x.rs) -replace ... | Set-Content x.rs` 改一个带中文注释的
    实现文件，回读发现注释变成乱码、行尾被统一成 CRLF、部分空行消失，编译错误定位到
    完全无关的行。同一批改动里只有经 shell 重写的那一个文件坏了。
  - 根因：`Set-Content` 在本机 pwsh 下按系统代码页 / 默认编码写回，并统一换行符；
    `Get-Content` 读入时也可能已按默认编码解码。UTF-8 无 BOM 源码走一趟就不再是原
    文件。
  - 规避：**改源码只用编辑器 / `edit` 工具做字面替换，不用 shell 重定向**；被写坏的
    文件用 `git checkout -- <file>` 还原后重做，别在乱码上二次修补。判断标准：改完
    `git diff` 里除了目标行不该有任何其它行变化（编码/换行变化会成片显示）。
