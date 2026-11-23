use std::sync::Arc;

use anyhow::Context;
use clap::Args;
use flareway_edge::carrier::{self, CarrierAuth, CarrierClient};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinError, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::auth_options::CarrierAuthArgs;
use crate::cli_login::CarrierAuthProvider;
use crate::origin::OriginAddr;
use crate::session;
use crate::target::ForwardTarget;

#[derive(Args)]
pub struct ForwardArgs {
    /// Target TCP route as `HOST/NAME` or a full `https://...` carrier URL.
    target: ForwardTarget,
    /// Local address to listen on, as a port (bound to 127.0.0.1) or host:port.
    #[arg(short = 'l', long, value_name = "ADDR")]
    listen: OriginAddr,
    #[command(flatten)]
    auth: CarrierAuthArgs,
    /// Print the login URL instead of automatically opening a browser (`--login` only).
    #[arg(long, requires = "login")]
    no_browser: bool,
}

/// Binds a local TCP listener and forwards each accepted connection over a flareway carrier WebSocket.
pub async fn run(args: ForwardArgs) -> anyhow::Result<()> {
    session::until_interrupt(|shutdown| run_command(args, shutdown)).await
}

async fn run_command(args: ForwardArgs, shutdown: CancellationToken) -> anyhow::Result<()> {
    let url = args.target.0;
    let mode = args.auth.resolve()?;
    let provider = CarrierAuthProvider::from_state_dir(&url, mode, !args.no_browser)?;
    // Why: complete any interactive browser Email OTP sign-in before binding/announcing so TCP clients do not time out.
    let _ = provider.initial_auth(shutdown.clone()).await?;
    let client = CarrierClient::new(CarrierAuth::None);

    let listener = TcpListener::bind(args.listen.socket_address())
        .await
        .with_context(|| format!("binding local TCP listener on {}", args.listen.socket_address()))?;
    let local_addr = listener.local_addr().context("reading bound TCP listener address")?;
    info!(listen = %local_addr, target = %url, "forwarding TCP connections");
    // Why: the bound address line is the command's stdout data output, separate from diagnostics.
    println!("Listening on {local_addr} -> {url}");
    serve_listener(listener, shutdown, move |tcp, stop| {
        let client = client.clone();
        let provider = provider.clone();
        let url = url.clone();
        async move {
            tokio::select! {
                biased;
                () = stop.cancelled() => Ok(()),
                result = forward_one(&client, &provider, &url, tcp, stop.clone()) => result,
            }
        }
    })
    .await
}

async fn forward_one(
    client: &CarrierClient,
    provider: &CarrierAuthProvider,
    url: &http::Uri,
    tcp: TcpStream,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    let socket = provider.connect_carrier(client, url, stop).await?;
    let (read, write) = tcp.into_split();
    carrier::pipe(socket, read, write).await.context("carrier session")
}

async fn serve_listener<F, Fut>(listener: TcpListener, shutdown: CancellationToken, handle: F) -> anyhow::Result<()>
where
    F: Fn(TcpStream, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let handle = Arc::new(handle);
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            Some(finished) = connections.join_next(), if !connections.is_empty() => handle_join(finished),
            accepted = listener.accept() => {
                let (tcp, peer) = accepted.context("accepting local TCP connection")?;
                if let Err(err) = tcp.set_nodelay(true) {
                    debug!(%peer, %err, "could not disable Nagle on forwarded socket");
                }
                let handle = Arc::clone(&handle);
                let stop = shutdown.clone();
                connections.spawn(async move {
                    if let Err(err) = handle(tcp, stop).await {
                        warn!(%peer, %err, "forwarded TCP connection failed");
                    }
                });
            }
        }
    }
    while let Some(finished) = connections.join_next().await {
        handle_join(finished);
    }
    Ok(())
}

fn handle_join(finished: Result<(), JoinError>) {
    match finished {
        Ok(()) => {}
        Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
        Err(err) => debug!(%err, "forwarded TCP task cancelled"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Parser, Subcommand};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Parser)]
    struct Options {
        #[command(subcommand)]
        command: Sub,
    }

    #[derive(Subcommand)]
    enum Sub {
        Forward(ForwardArgs),
    }

    #[test]
    fn forward_args_parses_shorthand_login_no_auth_and_rejects_conflicts() {
        let Options { command: Sub::Forward(args) } = Options::try_parse_from([
            "flareway",
            "forward",
            "mybox.example.workers.dev/pg",
            "-l",
            "5432",
            "--tcp-secret-file",
            "secret.txt",
        ])
        .expect("valid forward args");
        assert_eq!(args.target.0.to_string(), "https://mybox.example.workers.dev/.flareway/tcp/pg");
        assert_eq!(args.listen.socket_address(), "127.0.0.1:5432");
        assert_eq!(args.auth.tcp_secret.as_deref(), Some(std::path::Path::new("secret.txt")));

        let Options { command: Sub::Forward(login_args) } = Options::try_parse_from([
            "flareway",
            "forward",
            "mybox.example.workers.dev/pg",
            "-l",
            "5432",
            "--login",
            "--no-browser",
        ])
        .expect("valid login args");
        assert!(login_args.auth.login && login_args.no_browser);

        let Options { command: Sub::Forward(no_auth_args) } =
            Options::try_parse_from(["flareway", "forward", "mybox.example.workers.dev/pg", "-l", "5432", "--no-auth"])
                .expect("valid no-auth args");
        assert!(no_auth_args.auth.no_auth);

        let invalid: &[&[&str]] = &[
            &[
                "flareway",
                "forward",
                "mybox.example.workers.dev/pg",
                "-l",
                "5432",
                "--token-file",
                "a.token",
                "--key-file",
                "b.key",
            ],
            &["flareway", "forward", "mybox.example.workers.dev/pg", "-l", "5432", "--login", "--no-auth"],
            &["flareway", "forward", "mybox.example.workers.dev/pg", "-l", "5432", "--no-browser"],
        ];
        for argv in invalid {
            assert!(Options::try_parse_from(argv.iter().copied()).is_err(), "{argv:?}");
        }
    }

    #[tokio::test]
    async fn forwards_concurrent_tcp_connections_isolates_dial_failures_and_stops_on_cancel() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("echo listener");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let forward_listener = TcpListener::bind("127.0.0.1:0").await.expect("forward listener");
        let forward_addr = forward_listener.local_addr().expect("forward addr");
        let shutdown = CancellationToken::new();
        let attempts = Arc::new(AtomicUsize::new(0));
        let server_attempts = Arc::clone(&attempts);
        let server = tokio::spawn(serve_listener(forward_listener, shutdown.clone(), move |mut tcp, stop| {
            let n = server_attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    anyhow::bail!("simulated upstream dial refusal");
                }
                let mut origin = TcpStream::connect(echo_addr).await?;
                tokio::select! {
                    biased;
                    () = stop.cancelled() => Ok(()),
                    result = tokio::io::copy_bidirectional(&mut tcp, &mut origin) => {
                        result?;
                        Ok(())
                    }
                }
            }
        }));

        // First upstream connection fails; the listener stays healthy and accepts subsequent clients.
        let mut first = TcpStream::connect(forward_addr).await.expect("connect 1");
        let mut first_buf = [0u8; 8];
        let closed = tokio::time::timeout(Duration::from_secs(5), first.read(&mut first_buf))
            .await
            .expect("refused dial closes client socket")
            .expect("EOF without transport crash");
        assert_eq!(closed, 0);

        // Two concurrent local clients carry distinct bidirectional payloads simultaneously.
        let (mut a, mut b) =
            tokio::try_join!(TcpStream::connect(forward_addr), TcpStream::connect(forward_addr)).expect("concurrent");
        a.write_all(b"alpha").await.expect("write a");
        b.write_all(b"bravo").await.expect("write b");
        let (mut reply_a, mut reply_b) = ([0u8; 5], [0u8; 5]);
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(a.read_exact(&mut reply_a), b.read_exact(&mut reply_b))
        })
        .await
        .expect("echo deadline")
        .expect("echo read");
        assert_eq!(&reply_a, b"alpha");
        assert_eq!(&reply_b, b"bravo");
        a.shutdown().await.expect("shutdown a");
        b.shutdown().await.expect("shutdown b");
        let mut tail = Vec::new();
        a.read_to_end(&mut tail).await.expect("eof a");
        b.read_to_end(&mut tail).await.expect("eof b");
        assert_eq!(tail, [] as [u8; 0]);

        // An open idle connection does not block prompt shutdown on cancellation.
        let _idle = TcpStream::connect(forward_addr).await.expect("idle connect");
        tokio::time::sleep(Duration::from_millis(50)).await;
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("shutdown deadline")
            .expect("server join")
            .expect("clean shutdown");
        assert!(attempts.load(Ordering::SeqCst) >= 3);
        echo_task.abort();
    }
}
