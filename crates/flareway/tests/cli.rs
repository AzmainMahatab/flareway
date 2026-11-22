use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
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

fn resolve_ssh_on_path() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let names: &[&str] = if cfg!(windows) { &["ssh.exe", "ssh"] } else { &["ssh"] };
    for dir in std::env::split_paths(&path) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(windows)]
fn extra_openssh_clients() -> Vec<PathBuf> {
    let mut extras = Vec::new();
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        let builtin = PathBuf::from(system_root).join("System32").join("OpenSSH").join("ssh.exe");
        if builtin.is_file() {
            extras.push(builtin);
        }
    }
    if let Ok(output) = std::process::Command::new("git").arg("--exec-path").output()
        && output.status.success()
        && let Ok(exec_path) = String::from_utf8(output.stdout)
    {
        for ancestor in PathBuf::from(exec_path.trim()).ancestors().take(5) {
            let msys = ancestor.join("usr").join("bin").join("ssh.exe");
            if msys.is_file() {
                extras.push(msys);
                break;
            }
        }
    }
    extras
}

#[cfg(not(windows))]
fn extra_openssh_clients() -> Vec<PathBuf> {
    Vec::new()
}

fn openssh_clients() -> Vec<PathBuf> {
    let mut clients = Vec::new();
    let mut seen = HashSet::new();
    let initial = resolve_ssh_on_path().unwrap_or_else(|| PathBuf::from("ssh"));
    if let Ok(canonical) = std::fs::canonicalize(&initial) {
        seen.insert(canonical);
    }
    clients.push(initial);
    for candidate in extra_openssh_clients() {
        let canonical = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
        if seen.insert(canonical) {
            clients.push(candidate);
        }
    }
    clients
}

async fn ssh_options(ssh: &Path, config: &Path, host: &str) -> String {
    let mut command = Command::new(ssh);
    command.kill_on_drop(true).args(["-G", "-F"]).arg(config).arg(host);
    let output = tokio::time::timeout(PROCESS_DEADLINE, command.output())
        .await
        .expect("SSH deadline")
        .expect("OpenSSH installed");
    assert!(output.status.success(), "{}: {}", ssh.display(), String::from_utf8_lossy(&output.stderr));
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
    for ssh in openssh_clients() {
        let options = ssh_options(&ssh, &config, "box").await;
        assert_eq!(
            ssh_option_values(&options, "hostname"),
            vec!["box.example.workers.dev"],
            "{}: {options}",
            ssh.display()
        );
        assert_eq!(ssh_option_values(&options, "user"), vec!["dev-user"], "{}: {options}", ssh.display());
        let proxy = ssh_option_values(&options, "proxycommand");
        assert!(proxy.len() == 1 && proxy[0].contains("custom%%2Fssh?q=%%20"), "{}: {options}", ssh.display());
        assert!(
            ssh_option_values(&options, "identityfile").iter().any(|path| path.contains("key with spaces")),
            "{}: {options}",
            ssh.display()
        );
        let personal = ssh_options(&ssh, &config, "personal").await;
        assert_eq!(ssh_option_values(&personal, "hostname"), vec!["personal.example"], "{}: {personal}", ssh.display());
        assert_eq!(ssh_option_values(&personal, "user"), vec!["global-user"], "{}: {personal}", ssh.display());
        assert!(ssh_option_values(&personal, "proxycommand").is_empty(), "{}: {personal}", ssh.display());
    }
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
async fn managed_proxy_command_executes_under_real_openssh_with_special_characters() {
    use std::ffi::OsStr;
    let directory = tempfile::tempdir().expect("directory");
    let config = directory.path().join("config with spaces");
    let original = "# personal\n";
    std::fs::write(&config, original).expect("config");
    let program = directory.path().join(if cfg!(windows) { "flareway ' & ; %.exe" } else { "flareway ' & ; %" });
    std::fs::copy(env!("CARGO_BIN_EXE_flareway"), &program).expect("copy executable");
    let secret = directory.path().join("secret ' & ; %.txt");
    std::fs::write(&secret, "s".repeat(40)).expect("secret");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("addr").port();
    let target = format!("https://127.0.0.1:{port}/custom%2Fssh?q=%20");
    let output = run_cli(
        directory.path(),
        &[
            OsStr::new("ssh"),
            OsStr::new("add"),
            OsStr::new("live-box"),
            OsStr::new(&target),
            OsStr::new("--config"),
            config.as_os_str(),
            OsStr::new("--program"),
            program.as_os_str(),
            OsStr::new("--tcp-secret-file"),
            secret.as_os_str(),
        ],
    )
    .await;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    for ssh in openssh_clients() {
        let mut command = Command::new(&ssh);
        command
            .kill_on_drop(true)
            .env("FLAREWAY_LOG_DIR", directory.path().join("logs"))
            .stdin(Stdio::null())
            .args(["-F"])
            .arg(&config)
            .args(["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "live-box"]);
        let accepting = async {
            let (stream, _) = listener.accept().await.expect("proxy connects via OpenSSH");
            drop(stream);
        };
        let (ssh_output, ()) =
            tokio::time::timeout(PROCESS_DEADLINE, async { tokio::join!(command.output(), accepting) })
                .await
                .unwrap_or_else(|_| panic!("OpenSSH client {} timed out", ssh.display()));
        let ssh_output = ssh_output.expect("ssh output");
        assert!(!ssh_output.status.success());
    }

    if cfg!(windows) {
        let dollar_dir = directory.path().join("dir$var");
        std::fs::create_dir_all(&dollar_dir).expect("dollar dir");
        let rejected_secret = dollar_dir.join("secret.txt");
        std::fs::write(&rejected_secret, "s".repeat(40)).expect("rejected secret");
        let rejected_config = directory.path().join("rejected-config");
        std::fs::write(&rejected_config, original).expect("rejected config");
        let rejected = run_cli(
            directory.path(),
            &[
                OsStr::new("ssh"),
                OsStr::new("add"),
                OsStr::new("rejected-box"),
                OsStr::new(&target),
                OsStr::new("--config"),
                rejected_config.as_os_str(),
                OsStr::new("--program"),
                program.as_os_str(),
                OsStr::new("--tcp-secret-file"),
                rejected_secret.as_os_str(),
            ],
        )
        .await;
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("Windows SSH proxy arguments"));
        assert_eq!(std::fs::read(&rejected_config).expect("rejected config untouched"), original.as_bytes());
    }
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

#[tokio::test]
async fn forward_rejects_invalid_secret_file_before_binding() {
    use std::ffi::OsStr;
    let directory = tempfile::tempdir().expect("directory");
    let short_secret = directory.path().join("short.txt");
    std::fs::write(&short_secret, "too-short").expect("secret");
    let mut command = Command::new(env!("CARGO_BIN_EXE_flareway"));
    command.kill_on_drop(true).arg("--log-dir").arg(directory.path()).args([
        OsStr::new("forward"),
        OsStr::new("box.example.workers.dev/pg"),
        OsStr::new("--listen"),
        OsStr::new("0"),
        OsStr::new("--tcp-secret-file"),
        short_secret.as_os_str(),
    ]);
    let output = tokio::time::timeout(PROCESS_DEADLINE, command.output()).await.expect("deadline").expect("output");
    assert!(!output.status.success());
    assert_eq!(output.stdout, b"");
    assert!(String::from_utf8(output.stderr).expect("stderr").contains("ERROR"));
}
