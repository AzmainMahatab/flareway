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

async fn run_cli(directory: &std::path::Path, args: &[&std::ffi::OsStr]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_flareway"));
    command.kill_on_drop(true).arg("--log-dir").arg(directory.join("logs")).args(args);
    tokio::time::timeout(PROCESS_DEADLINE, command.output()).await.expect("CLI deadline").expect("CLI output")
}

async fn ssh_options(config: &std::path::Path, host: &str) -> String {
    let mut command = Command::new("ssh");
    command.kill_on_drop(true).args(["-G", "-F"]).arg(config).arg(host);
    let output = tokio::time::timeout(PROCESS_DEADLINE, command.output())
        .await
        .expect("SSH deadline")
        .expect("OpenSSH installed");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    format!("{}\n", String::from_utf8(output.stdout).expect("SSH options").lines().collect::<Vec<_>>().join("\n"))
}

fn ssh_option_values<'a>(options: &'a str, key: &str) -> Vec<&'a str> {
    options
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter_map(|(name, value)| (name == key).then_some(value))
        .collect()
}

#[tokio::test]
async fn managed_profiles_work_with_real_openssh_and_restore_personal_config() {
    use std::ffi::OsStr;
    let directory = tempfile::tempdir().expect("directory");
    let config = directory.path().join("config with spaces");
    let original = "# personal\r\nUser global-user\r\nHost personal\r\n  HostName personal.example\r\n";
    std::fs::write(&config, original).expect("config");
    let key = directory.path().join("key with spaces % literal");
    std::fs::write(&key, "fixture identity").expect("key");
    let program =
        directory.path().join(if cfg!(windows) { "flareway with spaces %.exe" } else { "flareway with spaces %" });
    std::fs::copy(env!("CARGO_BIN_EXE_flareway"), &program).expect("copy executable");
    let args = [
        OsStr::new("ssh"),
        OsStr::new("add"),
        OsStr::new("box"),
        OsStr::new("https://box.example.workers.dev/custom%2Fssh?q=%20"),
        OsStr::new("--config"),
        config.as_os_str(),
        OsStr::new("--user"),
        OsStr::new("dev-user"),
        OsStr::new("--identity-file"),
        key.as_os_str(),
        OsStr::new("--program"),
        program.as_os_str(),
    ];
    for _ in 0..2 {
        let output = run_cli(directory.path(), &args).await;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("Error reading the log directory"));
    }
    let options = ssh_options(&config, "box").await;
    assert_eq!(ssh_option_values(&options, "hostname"), vec!["box.example.workers.dev"], "{options}");
    assert_eq!(ssh_option_values(&options, "user"), vec!["dev-user"], "{options}");
    let proxy = ssh_option_values(&options, "proxycommand");
    assert!(proxy.len() == 1 && proxy[0].contains("custom%%2Fssh?q=%%20"), "{options}");
    assert!(
        ssh_option_values(&options, "identityfile").iter().any(|path| path.contains("key with spaces")),
        "{options}"
    );
    let personal = ssh_options(&config, "personal").await;
    assert_eq!(ssh_option_values(&personal, "hostname"), vec!["personal.example"], "{personal}");
    assert_eq!(ssh_option_values(&personal, "user"), vec!["global-user"], "{personal}");
    assert!(ssh_option_values(&personal, "proxycommand").is_empty(), "{personal}");
    for _ in 0..2 {
        let output = run_cli(
            directory.path(),
            &[OsStr::new("ssh"), OsStr::new("remove"), OsStr::new("box"), OsStr::new("--config"), config.as_os_str()],
        )
        .await;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }
    assert_eq!(std::fs::read(&config).expect("config"), original.as_bytes());
}

#[tokio::test]
async fn cleanup_refuses_an_active_connector_before_contacting_cloudflare() {
    use std::ffi::OsStr;
    let directory = tempfile::tempdir().expect("directory");
    let account = "00000000000000000000000000000000";
    let state = directory.path().join("tunnels").join(account);
    std::fs::create_dir_all(&state).expect("state");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .read(true)
        .open(state.join("test.lock"))
        .expect("lock");
    lock.try_lock().expect("lock");
    let mut command = Command::new(env!("CARGO_BIN_EXE_flareway"));
    command.kill_on_drop(true).env("FLAREWAY_STATE_DIR", directory.path()).env_remove("CLOUDFLARE_API_TOKEN").args([
        OsStr::new("--log-dir"),
        directory.path().as_os_str(),
        OsStr::new("cleanup"),
        OsStr::new("--name"),
        OsStr::new("test"),
        OsStr::new("--account-id"),
        OsStr::new(account),
        OsStr::new("--api-token"),
        OsStr::new("test-token"),
    ]);
    let output = tokio::time::timeout(PROCESS_DEADLINE, command.output()).await.expect("deadline").expect("output");
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr).expect("stderr").contains("locking the tunnel state"));
}
