use std::time::Duration;

use tokio::net::TcpListener;
use tokio::process::Command;

// Why: local process startup and a single TCP refusal should complete within the edge's 30 s drain limit.
const PROCESS_DEADLINE: Duration = Duration::from_secs(30);

#[tokio::test]
async fn proxy_transport_failure_exits_nonzero_and_logs_to_both_sinks_without_stdout() {
    let directory = tempfile::tempdir().expect("log directory");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let target = format!("https://{}/.flareway/ssh", listener.local_addr().expect("address"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_flareway"));
    command.kill_on_drop(true).arg("--log-dir").arg(directory.path()).args([
        "--log",
        "error",
        "--file-log",
        "error",
        "--log-retain",
        "2",
        "proxy",
        &target,
    ]);
    let rejecting_transport = async {
        let (stream, _) = listener.accept().await.expect("proxy connects");
        drop(stream);
    };
    let (output, ()) =
        tokio::time::timeout(PROCESS_DEADLINE, async { tokio::join!(command.output(), rejecting_transport) })
            .await
            .expect("local process finishes");
    let output = output.expect("process output");
    assert!(!output.status.success());
    assert_eq!(output.stdout, b"");
    assert!(String::from_utf8(output.stderr).expect("stderr").contains("ERROR"));
    let logs = std::fs::read_dir(directory.path())
        .expect("logs")
        .map(|entry| std::fs::read_to_string(entry.expect("entry").path()).expect("log"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(logs.contains("ERROR"));
}
