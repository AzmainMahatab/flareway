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

async fn run_cli_ok(directory: &Path, args: &[&std::ffi::OsStr]) -> String {
    let out = run_cli(directory, args).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("utf8")
}

#[tokio::test]
async fn keygen_policy_token_and_ssh_key_profiles_work_end_to_end() {
    use std::ffi::OsStr;
    let directory = tempfile::tempdir().expect("directory");
    let issuer_key = directory.path().join("issuer.key");
    let bob_key = directory.path().join("bob.key");
    let policy_file = directory.path().join("access.json");
    let token_file = directory.path().join("alice.token");

    let issuer_pub = run_cli_ok(directory.path(), &[OsStr::new("keygen"), OsStr::new("--out"), issuer_key.as_os_str()])
        .await
        .trim()
        .to_owned();
    assert!(issuer_pub.starts_with("ed25519:"));
    let bob_pub = run_cli_ok(directory.path(), &[OsStr::new("keygen"), OsStr::new("--out"), bob_key.as_os_str()])
        .await
        .trim()
        .to_owned();

    run_cli_ok(
        directory.path(),
        &[
            OsStr::new("policy"),
            OsStr::new("init"),
            policy_file.as_os_str(),
            OsStr::new("--issuer"),
            OsStr::new(&issuer_pub),
        ],
    )
    .await;
    run_cli_ok(
        directory.path(),
        &[
            OsStr::new("policy"),
            OsStr::new("key"),
            OsStr::new("add"),
            policy_file.as_os_str(),
            OsStr::new("--sub"),
            OsStr::new("bob"),
            OsStr::new("--pubkey"),
            OsStr::new(&bob_pub),
            OsStr::new("--scope"),
            OsStr::new("ssh"),
            OsStr::new("--scope"),
            OsStr::new("tcp:pg"),
        ],
    )
    .await;
    run_cli_ok(
        directory.path(),
        &[
            OsStr::new("token"),
            OsStr::new("mint"),
            OsStr::new("--key-file"),
            issuer_key.as_os_str(),
            OsStr::new("--host"),
            OsStr::new("box.example.workers.dev"),
            OsStr::new("--sub"),
            OsStr::new("alice"),
            OsStr::new("--scope"),
            OsStr::new("tcp:pg"),
            OsStr::new("--ttl"),
            OsStr::new("4h"),
            OsStr::new("--out"),
            token_file.as_os_str(),
        ],
    )
    .await;
    assert!(token_file.is_file());
    run_cli_ok(
        directory.path(),
        &[
            OsStr::new("policy"),
            OsStr::new("revoke"),
            policy_file.as_os_str(),
            OsStr::new("--sub"),
            OsStr::new("alice"),
        ],
    )
    .await;

    let summary =
        run_cli_ok(directory.path(), &[OsStr::new("policy"), OsStr::new("show"), policy_file.as_os_str()]).await;
    assert!(summary.contains("ISSUERS\t1") && summary.contains("KEYS\t1") && summary.contains("REVOKED SUBS\talice"));

    verify_ssh_credential_profiles_and_forward_conflicts(directory.path(), &bob_key, &token_file).await;
}

async fn verify_ssh_credential_profiles_and_forward_conflicts(directory: &Path, bob_key: &Path, token_file: &Path) {
    use std::ffi::OsStr;
    let ssh_config = directory.join("ssh_config");
    std::fs::write(&ssh_config, "# personal\n").expect("config");
    run_cli_ok(
        directory,
        &[
            OsStr::new("ssh"),
            OsStr::new("add"),
            OsStr::new("key-box"),
            OsStr::new("box.example.workers.dev"),
            OsStr::new("--config"),
            ssh_config.as_os_str(),
            OsStr::new("--key-file"),
            bob_key.as_os_str(),
        ],
    )
    .await;
    run_cli_ok(
        directory,
        &[
            OsStr::new("ssh"),
            OsStr::new("add"),
            OsStr::new("tok-box"),
            OsStr::new("box.example.workers.dev"),
            OsStr::new("--config"),
            ssh_config.as_os_str(),
            OsStr::new("--token-file"),
            token_file.as_os_str(),
        ],
    )
    .await;
    for ssh in openssh_clients() {
        let key_opts = ssh_options(&ssh, &ssh_config, "key-box").await;
        assert!(ssh_option_values(&key_opts, "proxycommand")[0].contains("--key-file"));
        let tok_opts = ssh_options(&ssh, &ssh_config, "tok-box").await;
        assert!(ssh_option_values(&tok_opts, "proxycommand")[0].contains("--token-file"));
    }

    let conflict = run_cli(
        directory,
        &[
            OsStr::new("forward"),
            OsStr::new("box.example.workers.dev/pg"),
            OsStr::new("--listen"),
            OsStr::new("0"),
            OsStr::new("--token-file"),
            token_file.as_os_str(),
            OsStr::new("--key-file"),
            bob_key.as_os_str(),
        ],
    )
    .await;
    assert!(!conflict.status.success());
}

#[tokio::test]
async fn login_logout_ssh_profiles_and_forward_login_flags() {
    use std::ffi::OsStr;
    let directory = tempfile::tempdir().expect("directory");
    let ssh_config = directory.path().join("ssh_config");
    std::fs::write(&ssh_config, "# personal\n").expect("config");

    run_cli_ok(
        directory.path(),
        &[
            OsStr::new("ssh"),
            OsStr::new("add"),
            OsStr::new("otp-box"),
            OsStr::new("box.example.workers.dev"),
            OsStr::new("--config"),
            ssh_config.as_os_str(),
            OsStr::new("--login"),
        ],
    )
    .await;
    run_cli_ok(
        directory.path(),
        &[
            OsStr::new("ssh"),
            OsStr::new("add"),
            OsStr::new("anon-box"),
            OsStr::new("box.example.workers.dev"),
            OsStr::new("--config"),
            ssh_config.as_os_str(),
            OsStr::new("--no-auth"),
        ],
    )
    .await;
    for ssh in openssh_clients() {
        let otp_opts = ssh_options(&ssh, &ssh_config, "otp-box").await;
        assert!(ssh_option_values(&otp_opts, "proxycommand")[0].contains(" --login"));
        let anon_opts = ssh_options(&ssh, &ssh_config, "anon-box").await;
        assert!(ssh_option_values(&anon_opts, "proxycommand")[0].contains(" --no-auth"));
    }

    let invalid: &[&[&OsStr]] = &[
        &[
            OsStr::new("forward"),
            OsStr::new("box.example.workers.dev/pg"),
            OsStr::new("--listen"),
            OsStr::new("0"),
            OsStr::new("--login"),
            OsStr::new("--no-auth"),
        ],
        &[
            OsStr::new("forward"),
            OsStr::new("box.example.workers.dev/pg"),
            OsStr::new("--listen"),
            OsStr::new("0"),
            OsStr::new("--no-browser"),
            OsStr::new("--log"),
            OsStr::new("error"),
        ],
    ];
    for argv in invalid {
        let out = run_cli(directory.path(), argv).await;
        assert!(!out.status.success(), "{argv:?}");
    }

    for logout_args in [vec![OsStr::new("logout"), OsStr::new("box.example.workers.dev")], vec![OsStr::new("logout")]] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_flareway"));
        command
            .kill_on_drop(true)
            .env("FLAREWAY_STATE_DIR", directory.path())
            .arg("--log-dir")
            .arg(directory.path().join("logs"))
            .args(&logout_args);
        let output = tokio::time::timeout(PROCESS_DEADLINE, command.output())
            .await
            .expect("logout deadline")
            .expect("logout output");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }
}

#[tokio::test]
async fn x25519_keygen_public_key_and_forward_e2e_pubkey_file_cli() {
    use std::ffi::OsStr;
    let directory = tempfile::tempdir().expect("directory");
    let e2e_key = directory.path().join("e2e.key");
    let out = run_cli_ok(
        directory.path(),
        &[OsStr::new("keygen"), OsStr::new("--type"), OsStr::new("x25519"), OsStr::new("--out"), e2e_key.as_os_str()],
    )
    .await;
    let pubkey = out.trim().to_owned();
    assert!(pubkey.starts_with("x25519:"), "{pubkey}");

    let shown =
        run_cli_ok(directory.path(), &[OsStr::new("keygen"), OsStr::new("--public-key"), e2e_key.as_os_str()]).await;
    assert_eq!(shown.trim(), pubkey);

    let pub_file = directory.path().join("e2e.pub");
    std::fs::write(&pub_file, format!("{pubkey}\n")).expect("write pub");

    let conflict = run_cli(
        directory.path(),
        &[
            OsStr::new("forward"),
            OsStr::new("box.example.workers.dev/pg"),
            OsStr::new("--listen"),
            OsStr::new("0"),
            OsStr::new("--e2e-pubkey"),
            OsStr::new(&pubkey),
            OsStr::new("--e2e-pubkey-file"),
            pub_file.as_os_str(),
        ],
    )
    .await;
    assert!(!conflict.status.success());

    let missing_file = directory.path().join("missing.pub");
    let missing = run_cli(
        directory.path(),
        &[
            OsStr::new("forward"),
            OsStr::new("box.example.workers.dev/pg"),
            OsStr::new("--listen"),
            OsStr::new("0"),
            OsStr::new("--e2e-pubkey-file"),
            missing_file.as_os_str(),
        ],
    )
    .await;
    assert!(!missing.status.success());
}

#[tokio::test]
async fn serve_config_rejects_inline_secrets_and_resolves_relative_log_dir_from_config_parent() {
    let cfg_dir = tempfile::tempdir().expect("cfg dir");
    let cwd_dir = tempfile::tempdir().expect("cwd dir");

    let bad_cfg = cfg_dir.path().join("bad.toml");
    std::fs::write(
        &bad_cfg,
        "name = \"mybox\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\napi_token = \"plaintext\"\n[[http]]\norigin = 8080\n",
    )
    .expect("write bad cfg");
    let mut bad_cmd = Command::new(env!("CARGO_BIN_EXE_flareway"));
    bad_cmd
        .kill_on_drop(true)
        .current_dir(cwd_dir.path())
        .env_remove("FLAREWAY_LOG")
        .env_remove("FLAREWAY_FILE_LOG")
        .env_remove("FLAREWAY_LOG_DIR")
        .env_remove("FLAREWAY_LOG_RETAIN")
        .env_remove("CLOUDFLARE_ACCOUNT_ID")
        .env_remove("CLOUDFLARE_API_TOKEN")
        .arg("serve")
        .arg("--config")
        .arg(&bad_cfg);
    let bad_out = tokio::time::timeout(PROCESS_DEADLINE, bad_cmd.output()).await.expect("deadline").expect("output");
    assert!(!bad_out.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(bad_stderr.contains("api_token"), "{bad_stderr}");

    let good_cfg = cfg_dir.path().join("serve.toml");
    std::fs::write(
        &good_cfg,
        "name = \"mybox\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\napi_token_file = \"./missing-token\"\n[[http]]\norigin = 8080\n[logging]\nlog_dir = \"./custom-logs\"\n",
    )
    .expect("write good cfg");
    let mut good_cmd = Command::new(env!("CARGO_BIN_EXE_flareway"));
    good_cmd
        .kill_on_drop(true)
        .current_dir(cwd_dir.path())
        .env_remove("FLAREWAY_LOG")
        .env_remove("FLAREWAY_FILE_LOG")
        .env_remove("FLAREWAY_LOG_DIR")
        .env_remove("FLAREWAY_LOG_RETAIN")
        .env_remove("CLOUDFLARE_ACCOUNT_ID")
        .env_remove("CLOUDFLARE_API_TOKEN")
        .arg("serve")
        .arg("-c")
        .arg(&good_cfg);
    let good_out = tokio::time::timeout(PROCESS_DEADLINE, good_cmd.output()).await.expect("deadline").expect("output");
    assert!(!good_out.status.success());
    let good_stderr = String::from_utf8_lossy(&good_out.stderr);
    assert!(good_stderr.contains("missing-token"), "{good_stderr}");
    assert!(!cwd_dir.path().join("custom-logs").exists(), "relative log_dir must not resolve against CWD");

    let cfg_logs = cfg_dir.path().join("custom-logs");
    let log_files: Vec<_> = std::fs::read_dir(&cfg_logs)
        .expect("cfg custom-logs")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|path| path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("serve.log.")))
        .collect();
    assert!(!log_files.is_empty(), "expected serve.log.* inside config-relative custom-logs");
    let log_text = log_files.iter().map(|p| std::fs::read_to_string(p).expect("log")).collect::<Vec<_>>().join("\n");
    assert!(log_text.contains("missing-token"), "{log_text}");
}

#[tokio::test]
async fn status_reports_runtime_health_in_tsv_and_json_while_locked() {
    let directory = tempfile::tempdir().expect("state dir");
    let account = "0123456789abcdef0123456789abcdef";
    let tunnel_dir = directory.path().join("tunnels").join(account);
    std::fs::create_dir_all(&tunnel_dir).expect("tunnel dir");

    std::fs::write(
        tunnel_dir.join("box.json"),
        serde_json::json!({
            "quick": {
                "hostname": "box.trycloudflare.com",
                "auth_mode": "public",
                "credentials": {
                    "account_tag": "test-account",
                    "tunnel_id": "00000000-0000-0000-0000-000000000001",
                    "secret": "AQ=="
                }
            },
            "deployed_fingerprint": "test-deployment"
        })
        .to_string(),
    )
    .expect("write state");

    std::fs::write(
        tunnel_dir.join("box.health.json"),
        serde_json::json!({
            "version": 1,
            "pid": 4242,
            "mode": "serve",
            "name": "box",
            "public_url": "https://box.example.workers.dev",
            "ready": true,
            "phase": "ready",
            "configured_protocol": "auto",
            "protocol": "quic",
            "configured_ip_version": "auto",
            "expected_connections": 4,
            "connected_connections": 4,
            "connections": [],
            "started_at_unix": 100,
            "updated_at_unix": 105
        })
        .to_string(),
    )
    .expect("write health");

    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(tunnel_dir.join("box.lock"))
        .expect("lock");
    lock.try_lock().expect("try lock");

    let run_status = |extra_arg: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_flareway"));
        cmd.kill_on_drop(true)
            .env("FLAREWAY_STATE_DIR", directory.path())
            .arg("--log-dir")
            .arg(directory.path().join("logs"))
            .arg("status");
        if let Some(arg) = extra_arg {
            cmd.arg(arg);
        }
        cmd
    };

    let tsv = tokio::time::timeout(PROCESS_DEADLINE, run_status(None).output()).await.expect("tsv").expect("output");
    assert!(tsv.status.success(), "{}", String::from_utf8_lossy(&tsv.stderr));
    let tsv_text = String::from_utf8(tsv.stdout).expect("utf8");
    assert!(tsv_text.contains("ACCOUNT\tNAME\tCONNECTOR\tHEALTH\tAUTH\tBACKEND\tTUNNEL\tRELAY TARGET"), "{tsv_text}");
    assert!(
        tsv_text.contains("running\tready (4/4 quic)\tpublic\trelay\tbox.trycloudflare.com\tdeployed"),
        "{tsv_text}"
    );

    let json_out =
        tokio::time::timeout(PROCESS_DEADLINE, run_status(Some("--json")).output()).await.expect("json").expect("out");
    assert!(json_out.status.success());
    let parsed: Vec<serde_json::Value> = serde_json::from_slice(&json_out.stdout).expect("json array");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0]["running"], true);
    assert_eq!(parsed[0]["health"]["phase"], "ready");
    assert_eq!(parsed[0]["health"]["connected_connections"], 4);
    assert_eq!(parsed[0]["health"]["protocol"], "quic");

    drop(lock);
    let stopped_out = tokio::time::timeout(PROCESS_DEADLINE, run_status(Some("--json")).output())
        .await
        .expect("stopped")
        .expect("out");
    assert!(stopped_out.status.success());
    let stopped: Vec<serde_json::Value> = serde_json::from_slice(&stopped_out.stdout).expect("json array");
    assert_eq!(stopped.len(), 1);
    assert_eq!(stopped[0]["running"], false);
    assert!(stopped[0].get("health").is_none());
}

#[tokio::test]
async fn serve_config_resolves_relative_health_file_and_fails_fast_when_health_addr_is_occupied() {
    let cfg_dir = tempfile::tempdir().expect("cfg dir");
    let cwd_dir = tempfile::tempdir().expect("cwd dir");
    let state_dir = tempfile::tempdir().expect("state dir");
    let tok = cfg_dir.path().join("cf-token");
    std::fs::write(&tok, "test-cf-token\n").expect("token");

    let cfg = cfg_dir.path().join("serve.toml");
    std::fs::write(
        &cfg,
        "name = \"mybox\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\napi_token_file = \"./cf-token\"\n[[http]]\norigin = 8080\n[health]\nfile = \"./run/health.json\"\n",
    )
    .expect("write cfg");

    let occupied = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = occupied.local_addr().expect("addr").port();

    let mut conflict_cmd = Command::new(env!("CARGO_BIN_EXE_flareway"));
    conflict_cmd
        .kill_on_drop(true)
        .current_dir(cwd_dir.path())
        .env("FLAREWAY_STATE_DIR", state_dir.path())
        .arg("--log-dir")
        .arg(state_dir.path().join("logs"))
        .args(["serve", "-c"])
        .arg(&cfg)
        .args(["--health-addr", &port.to_string()]);
    let conflict_out =
        tokio::time::timeout(PROCESS_DEADLINE, conflict_cmd.output()).await.expect("conflict").expect("out");
    assert!(!conflict_out.status.success());
    let conflict_err = String::from_utf8_lossy(&conflict_out.stderr);
    assert!(conflict_err.contains("binding health listener"), "{conflict_err}");
    assert!(!cwd_dir.path().join("run").exists(), "relative health.file must not resolve against CWD");

    let health_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(cfg_dir.path().join("run/health.json")).expect("health file"))
            .expect("json");
    assert_eq!(health_json["phase"], "starting");
    assert_eq!(health_json["ready"], false);

    // Point api_token_file to a missing file so serve starts the HealthReporter, fails setup, and flushes phase=stopped.
    std::fs::remove_file(&tok).expect("remove token");
    let free_listener = TcpListener::bind("127.0.0.1:0").await.expect("free port");
    let free_port = free_listener.local_addr().expect("addr").port();
    drop(free_listener);
    drop(occupied);

    let mut stop_cmd = Command::new(env!("CARGO_BIN_EXE_flareway"));
    stop_cmd
        .kill_on_drop(true)
        .current_dir(cwd_dir.path())
        .env("FLAREWAY_STATE_DIR", state_dir.path())
        .arg("--log-dir")
        .arg(state_dir.path().join("logs"))
        .args(["serve", "-c"])
        .arg(&cfg)
        .args(["--health-addr", &free_port.to_string()]);
    let stop_out = tokio::time::timeout(PROCESS_DEADLINE, stop_cmd.output()).await.expect("stop").expect("out");
    assert!(!stop_out.status.success());
    let final_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(cfg_dir.path().join("run/health.json")).expect("final health"))
            .expect("json");
    assert_eq!(final_json["phase"], "stopped");
    assert_eq!(final_json["ready"], false);
    let internal_health =
        state_dir.path().join("tunnels").join("0123456789abcdef0123456789abcdef").join("mybox.health.json");
    assert!(!internal_health.exists(), "internal state health snapshot must be cleaned up on exit");
}

#[tokio::test]
async fn service_install_validates_config_before_touching_service_manager_and_uninstall_checks_args() {
    use std::ffi::OsStr;
    let dir = tempfile::tempdir().expect("dir");

    // Config without api_token_file must be refused even when CLOUDFLARE_API_TOKEN is set in env.
    let no_token_cfg = dir.path().join("no-token.toml");
    std::fs::write(
        &no_token_cfg,
        "name = \"svcbox\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\n[[http]]\norigin = 8080\n",
    )
    .expect("write cfg");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_flareway"));
    cmd.kill_on_drop(true)
        .env("CLOUDFLARE_API_TOKEN", "ephemeral-shell-token")
        .arg("--log-dir")
        .arg(dir.path().join("logs"))
        .args(["service", "install", "--config"])
        .arg(&no_token_cfg)
        .arg("--no-start");
    let out = tokio::time::timeout(PROCESS_DEADLINE, cmd.output()).await.expect("deadline").expect("output");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("api_token_file"), "{stderr}");

    // Config referencing a missing api_token_file must fail fast before installing.
    let missing_tok_cfg = dir.path().join("missing-tok.toml");
    std::fs::write(
        &missing_tok_cfg,
        "name = \"svcbox\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\napi_token_file = \"./missing\"\n[[http]]\norigin = 8080\n",
    )
    .expect("write cfg");
    let missing = run_cli(
        dir.path(),
        &[
            OsStr::new("service"),
            OsStr::new("install"),
            OsStr::new("--config"),
            missing_tok_cfg.as_os_str(),
            OsStr::new("--no-start"),
        ],
    )
    .await;
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing"));

    // Uninstall requires exactly one of --name or --config.
    let neither = run_cli(dir.path(), &[OsStr::new("service"), OsStr::new("uninstall")]).await;
    assert!(!neither.status.success());
    let both = run_cli(
        dir.path(),
        &[
            OsStr::new("service"),
            OsStr::new("uninstall"),
            OsStr::new("--name"),
            OsStr::new("svcbox"),
            OsStr::new("--config"),
            no_token_cfg.as_os_str(),
        ],
    )
    .await;
    assert!(!both.status.success());
}
