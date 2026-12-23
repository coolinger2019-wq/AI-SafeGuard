# AI-SafeGuard GPUI Kit 独立原型

Windows 专用窗口外壳原型，不加入主 workspace，不影响现有 egui 主界面与 Linux headless 发布。

## 范围

- GPUI Kit `=1.0.0` 独立二进制
- 左侧栏：品牌「AI-SafeGuard / 安全中心」（版本号不在安全中心左边）
- 版本号放在「帮助」下面，点击跳到 `设置 → 关于`
- 关于页：只报告 `本机` 与 `最新版` 版本号，按钮文案为 `更新`
- 原型不启动自动更新线程；`最新版` 暂为内置常量 `0.9.8`（后续接签名清单）
- 其他页面为占位页，后续逐页迁移

## 构建（Windows）

```powershell
$env:CARGO_TARGET_DIR = "C:\code\AI-safe\target\gpui-proto"
cargo run --manifest-path prototype\gpui-shell\Cargo.toml
```

首次构建需要拉取 `gpui-kit` / GPUI 依赖，耗时较长。
