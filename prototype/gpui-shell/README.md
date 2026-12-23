# AI-SafeGuard GPUI Kit 独立原型

Windows 专用窗口外壳原型，不加入主 workspace，不影响现有 egui 主界面与 Linux headless 发布。

## 范围

- GPUI Kit `=1.0.0` 独立二进制
- 左侧栏：品牌「AI-SafeGuard / 安全中心」（版本号不在安全中心左边）
- 版本号放在「帮助」下面，点击跳到 `设置 → 关于`
- 关于页：只报告 `本机` 与 `最新版` 版本号，按钮文案为 `更新`
- 原型不下载、不安装、不启动自动更新线程；启动时后台读取更新清单里的 `version` 作为 `最新版`，点击 `更新` 会重新查询（Gitee / GitHub / 加速代理）
- 更新按钮下方提供 `下载线路`（自动 / Gitee 镜像 / GitHub / 加速代理）与 `GitHub 加速代理`（gh-proxy.com / gh-proxy.org / ghfast.top）选项，风格参考 Argus；当前选择会影响版本号查询走哪个源，不执行安装
- 关于页加入 GitHub 仓库信息（`coolinger2019-wq/AI-SafeGuard`）及可点击的仓库 / Releases 入口
- 仪表盘已迁移为真实数据：读取本机服务 `%PROGRAMDATA%\aisafeguard\api-token`，调用 `127.0.0.1/api/status` 展示 24h 命中/攻击源、待处理提案、规则数、服务版本/运行时长/后端/权限、检测/蜜罐/监听器状态，并展示 **攻击源 Top 10（24h，/api/stats.top_ips）**；可按「刷新状态」重读
- **事件页已迁移为实时事件列表**：读取 `/api/events?limit=20`，显示相对时间、kind、来源 IP、监听器与摘要；停留在仪表盘或事件页时每 2 秒自动刷新，也可点「刷新事件」
- 侧栏底部新增 **界面缩放** 控件 `− / 100% / +`（80–150%，步进 10%），参考 Argus 的界面缩放范围；所有尺寸按缩放比例实时生效
- 其他页面为占位页，后续逐页迁移

## 构建（Windows）

```powershell
$env:CARGO_TARGET_DIR = "C:\code\AI-safe\target\gpui-proto"
cargo run --manifest-path prototype\gpui-shell\Cargo.toml
```

首次构建需要拉取 `gpui-kit` / GPUI 依赖，耗时较长。

只验证最新版本号查询（不开窗口、不下载）：

```powershell
cargo run --manifest-path prototype\gpui-shell\Cargo.toml -- --check-version
```
