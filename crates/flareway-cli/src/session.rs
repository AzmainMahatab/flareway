//! CLI interrupt signal handling wrapping `flareway::session`.

use anyhow::Context;
use tokio_util::sync::CancellationToken;
use tracing::info;

pub type SessionError = flareway::session::SessionError<anyhow::Error>;
pub use flareway::session::{run, unless_cancelled};

pub async fn until_interrupt<T, F, Fut>(work: F) -> anyhow::Result<T>
where
    F: FnOnce(CancellationToken) -> Fut,
    Fut: Future<Output = anyhow::Result<T>>,
{
    let shutdown = CancellationToken::new();
    let running = work(shutdown.clone());
    tokio::pin!(running);
    tokio::select! {
        result = &mut running => result,
        signal = wait_for_shutdown_signal() => {
            shutdown.cancel();
            if let Ok(kind) = &signal {
                info!(signal = kind, "received shutdown signal; unregistering the tunnel");
            } else {
                info!("interrupted; unregistering the tunnel");
            }
            let result = running.await;
            let _ = signal?;
            result
        }
    }
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() -> anyhow::Result<&'static str> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).context("listening for SIGTERM")?;
    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            res.context("listening for SIGINT")?;
            Ok("SIGINT")
        }
        _ = term.recv() => Ok("SIGTERM"),
    }
}

#[cfg(windows)]
async fn wait_for_shutdown_signal() -> anyhow::Result<&'static str> {
    use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
    let mut brk = ctrl_break().context("listening for Ctrl-Break")?;
    let mut close = ctrl_close().context("listening for console close")?;
    let mut shutdown = ctrl_shutdown().context("listening for system shutdown")?;
    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            res.context("listening for Ctrl-C")?;
            Ok("CTRL_C")
        }
        _ = brk.recv() => Ok("CTRL_BREAK"),
        _ = close.recv() => Ok("CTRL_CLOSE"),
        _ = shutdown.recv() => Ok("CTRL_SHUTDOWN"),
    }
}

#[cfg(not(any(unix, windows)))]
async fn wait_for_shutdown_signal() -> anyhow::Result<&'static str> {
    tokio::signal::ctrl_c().await.context("listening for Ctrl-C")?;
    Ok("CTRL_C")
}
