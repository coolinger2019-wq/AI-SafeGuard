# AI-SafeGuard GPUI Kit 独立原型

Windows 专用 GPUI 界面原型：**全部 10 个页面已从占位迁移为真实可用的界面**，不加入主 workspace，不影响现有 egui 主界面与 Linux headless 发布。

## 范围

- GPUI Kit `=1.0.0` 独立二进制
- 左侧栏：品牌「AI-SafeGuard / 安全中心」（版本号不在安全中心左边）
- 版本号放在「帮助」下面，点击跳到 `设置 → 关于`
- 关于页：只报告 `本机` 与 `最新版` 版本号，按钮文案为 `更新`
- 原型不下载、不安装、不启动自动更新线程；启动时后台读取更新清单里的 `version` 作为 `最新版`，点击 `更新` 会重新查询（Gitee / GitHub / 加速代理）
- 更新按钮下方提供 `下载线路`（自动 / Gitee 镜像 / GitHub / 加速代理）与 `GitHub 加速代理`（gh-proxy.com / gh-proxy.org / ghfast.top）选项，风格参考 Argus；当前选择会影响版本号查询走哪个源，不执行安装
- 关于页加入 GitHub 仓库信息（`coolinger2019-wq/AI-SafeGuard`）及可点击的仓库 / Releases 入口
- **数据通路**：统一读取 `%PROGRAMDATA%\aisafeguard\api-token` 与本机 `127.0.0.1/api/*`（Bearer 鉴权），页面数据由 `src/api.rs` 一次拉取全量快照；所有写操作（封禁、误报、AI 应用/驳回、评审决策、监听器启停、配置保存、组织隔离等）走同一本机 REST API
- **仪表盘**：`/api/status` + `/api/stats.top_ips`，4 个统计卡、服务状态卡与 **攻击源 Top 10（24h）**
- **事件流水**：`/api/events?limit=300`，实时列表 + 本地关键字过滤（IP / 类型 / 蜜罐 / 摘要 / payload）、误报一键标记、结构化详情（HTTP 提示 / JA3 / JA4 / 交互序列 / 载荷）
- **防火墙**：手动封禁表单（IP / 端口 / 方向 / 协议 / 备注 / 标签），已管理规则列表（查看事件、误报、试封转正、删除）
- **蜜罐**：监听器运行状态（启动 / 停止热切换）、添加监听器（SSH / HTTP / Telnet / Generic / MySQL / Redis / LLM 网关）、功能开关状态
- **AI 攻击面**：`/api/ai-agents` 捕获统计（捕获数 / 独立 key / 模型种数 / 框架种数）、捕获列表、详情面板、复制 sha256 与按需读取明文 key
- **组织协同**：`/api/fed/panel` 面板（角色 / 成员 / 统计 / 组织事件流）、入伙向导（生成申请 / 批准 / 导入）、软隔离 / 解除隔离 / 吊销驱离（二次确认）
- **AI 助手**：AI 状态条、立即分析、主机暴露面扫描与扫描并评估、提案列表（状态筛选 / 灰度应用 / 确认战役 / 忽略 / 误报）、24h 与 7d 价值指标、误报抑制列表、运行记录、情报订阅
- **评审**：系统自审建议列表 + 详情编辑（标题 / 优先级 / 证据 / 动作 / 决策备注）、保存修正、采纳 / 拒绝 / 完成、立即自审
- **设置**：外观、AI 分析、检测与感知、蜜罐与执行、通道与告警、关于 —— 全部为可编辑表单；保存通过 `POST /api/config` 写入 `config.toml`
- **帮助**：内嵌渲染 `docs/MANUAL.md`（随版本更新）
- **实时刷新**：停留在仪表盘 / 事件 / AI 攻击面页时每 2 秒自动拉取快照；其他页面切换或点击刷新时拉取
- 侧栏底部 **界面缩放** 控件 `− / 100% / +`（80–150%，步进 10%，参考 Argus）；`src/main.rs` 内所有界面尺寸经 `z()` 按比例实时缩放
- 页面内容统一放在可滚动容器中，缩放或内容过长时可上下滚动

## 构建（Windows）

```powershell
$env:CARGO_TARGET_DIR = "C:\code\AI-safe\target\gpui-proto"
cargo run --manifest-path prototype\gpui-shell\Cargo.toml
```

首次构建需要拉取 `gpui-kit` / GPUI 依赖，耗时较长。`target/gpui-proto/` 是原型独立构建缓存（约 2GB），不影响根 workspace 发布构建。

## 源码结构

- `src/main.rs`：窗口外壳、侧栏、全部页面与设置页（GPUI 视图）
- `src/api.rs`：本机 REST 客户端 `ApiClient` 与全量快照 `fetch_all_data`
- `src/model.rs`：与 `/api/*` JSON 对应的展示模型（`StatusData` / `EventRow` / `ProposalRow` / `FedPanel` 等）

只验证最新版本号查询（不开窗口、不下载）：

```powershell
cargo run --manifest-path prototype\gpui-shell\Cargo.toml -- --check-version
```
