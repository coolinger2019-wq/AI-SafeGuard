//! TCP 监听绑定工具：蜜罐 listener / 管理 API / 组织协同 mTLS 三个监听面
//! 统一入口，bind 前的平台化 socket 选项 + AddrInUse 短退避重试。
//!
//! 2026-12-02 VPS 事故：config 批处理重启服务太快，RDP 3389 旧连接尚在
//! TIME_WAIT，`TcpListener::bind` 默认无 SO_REUSEADDR → AddrInUse，服务
//! 进程起来了但 listener 没起来（后经 API 热启动恢复）。修复两点：
//! Unix 下 bind 前设 SO_REUSEADDR（TIME_WAIT 竞态的标准解）；AddrInUse
//! 短退避重试几次，最终失败仍由调用方走既有错误路径。

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpListener;

/// AddrInUse 重试次数（首试之外再试 3 次）。写死不做配置项：绑定竞态是
/// 瞬态问题，无需运营者配置。
const BIND_RETRY: u32 = 3;
/// 重试退避间隔：500ms × 3 次共 ~1.5s，覆盖旧连接清理/旧进程退出的短窗口。
const BIND_RETRY_BACKOFF: Duration = Duration::from_millis(500);

/// 创建 TCP 监听（bind + listen(1024)，backlog 与 tokio::net::TcpListener::bind
/// 默认一致），套接字已设非阻塞，返回后可直接 accept。
///
/// Unix 下 bind 前设 SO_REUSEADDR：Linux 上 TCP 本地地址在关闭后一段时间内
/// 不可再绑定，除非设该选项（man 7 ip 原文："A TCP local socket address that
/// has been bound is unavailable for some time after closing, unless the
/// SO_REUSEADDR flag has been set."）——重启太快旧连接尚在 TIME_WAIT，缺该
/// 选项 bind 报 AddrInUse（2026-12-02 VPS 3389 事故根因）。
///
/// Windows 不设：其 SO_REUSEADDR 语义是「允许强制绑定其他进程正在使用的
/// 端口」（MSDN《Using SO_REUSEADDR and SO_EXCLUSIVEADDRUSE》原文：绑定后
/// 行为不确定、可被恶意程序用于端口劫持），微软对服务端的建议是改用
/// SO_EXCLUSIVEADDRUSE 防劫持；「Windows 默认即允许重绑 TIME_WAIT 端口」
/// 在 MSDN 无明文（待证），故 Windows 保持 tokio 默认行为，靠重试兜底。
///
/// `only_v6`：Some(v) → bind 前显式设 IPV6_V6ONLY=v（双栈监听必须在 bind
/// 前设，Windows 默认 v6only=1）；None → 不动该选项（纯 v4/沿用系统默认）。
/// 对 v4 地址传 Some 属未定义输入（AF_INET 套接字设 IPV6_V6ONLY 会报错），
/// 当前无调用方如此使用。
pub fn bind_tcp_listener(addr: SocketAddr, only_v6: Option<bool>) -> io::Result<TcpListener> {
    let sock = socket2::Socket::new(
        if addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if let Some(v) = only_v6 {
        sock.set_only_v6(v)?;
    }
    #[cfg(unix)]
    sock.set_reuse_address(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    let std_l: std::net::TcpListener = sock.into();
    std_l.set_nonblocking(true)?;
    TcpListener::from_std(std_l)
}

/// [`bind_tcp_listener`] + AddrInUse 短退避重试：仅对 AddrInUse 重试（绑定
/// 竞态是瞬态），其余错误立即上抛，由调用方走既有错误路径；重试耗尽后把
/// 最后一次的 AddrInUse 原样上抛。每次重试 tracing::warn 带上下文与端口。
///
/// `ctx`：日志上下文前缀（如 `蜜罐 [rdp]`、`管理 API`、`组织协同 mTLS 面`）。
pub async fn bind_tcp_listener_retried(
    addr: SocketAddr,
    only_v6: Option<bool>,
    ctx: &str,
) -> io::Result<TcpListener> {
    let mut attempt = 0u32;
    loop {
        match bind_tcp_listener(addr, only_v6) {
            Ok(l) => return Ok(l),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempt < BIND_RETRY => {
                attempt += 1;
                tracing::warn!(
                    "{ctx} 绑定 {addr} AddrInUse，{}ms 后重试（第 {attempt}/{BIND_RETRY} 次）",
                    BIND_RETRY_BACKOFF.as_millis(),
                );
                tokio::time::sleep(BIND_RETRY_BACKOFF).await;
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 空闲端口首试即成功，且监听地址正确。
    #[tokio::test]
    async fn bind_first_try_succeeds() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let l = bind_tcp_listener_retried(addr, None, "test").await.unwrap();
        assert_eq!(l.local_addr().unwrap().ip().to_string(), "127.0.0.1");
    }

    /// 端口先被占（模拟重启竞态），持有方提前释放 → 重试后绑定成功。
    /// 释放时机 250ms：首次 bind（t=0）必然失败，第二次（t=500ms）必然成功。
    #[tokio::test]
    async fn bind_retried_succeeds_after_release() {
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = blocker.local_addr().unwrap().port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            drop(blocker);
        });
        let l = bind_tcp_listener_retried(addr, None, "test")
            .await
            .expect("持有方释放后重试应绑定成功");
        assert_eq!(l.local_addr().unwrap().port(), port);
        releaser.join().unwrap();
    }

    /// 端口被活着的另一监听长期占用 → 重试耗尽，返回 AddrInUse（模拟
    /// 「另一实例在跑」的最终失败，调用方走既有错误路径）。
    #[tokio::test]
    async fn bind_retried_exhausts_and_reports_addr_in_use() {
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = blocker.local_addr().unwrap().port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let err = bind_tcp_listener_retried(addr, None, "test")
            .await
            .expect_err("端口被占应最终失败");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        // 释放占用（测试自身清理，不影响断言）
        drop(blocker);
    }
}
