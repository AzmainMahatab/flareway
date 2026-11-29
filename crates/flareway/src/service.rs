//! Pure background-service manifest renderers and naming helpers (Linux systemd, macOS launchd, Windows SCM and Task Scheduler).

#[cfg(any(windows, test))]
use std::ffi::OsString;
use std::fmt::Write;
use std::time::Duration;

use anyhow::ensure;
use flareway_relay::worker::WorkerName;

// Why: aligns with flareway-edge's 30 s graceful connection drain plus 5 s headroom for unregister and health flush.
pub const SERVICE_STOP_TIMEOUT: Duration = Duration::from_secs(35);
// Why: matches cloudflared/systemd conventions for rapid recovery after transient crashes without spin-looping.
pub const SERVICE_RESTART_DELAY: Duration = Duration::from_secs(5);
// Why: Windows Task Scheduler 2.0 XML rejects <RestartOnFailure><Interval> shorter than 1 minute.
#[cfg(any(windows, test))]
pub const WINDOWS_TASK_RESTART_INTERVAL: &str = "PT1M";
#[cfg(any(windows, test))]
pub const WINDOWS_TASK_RESTART_COUNT: u32 = 999;

/// Platform-independent inputs for rendering a background service definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: WorkerName,
    pub program: String,
    pub config: String,
    pub state_dir: Option<String>,
}

impl ServiceSpec {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_text(&self.program, "executable path")?;
        validate_text(&self.config, "configuration file path")?;
        if let Some(dir) = &self.state_dir {
            validate_text(dir, "state directory path")?;
        }
        Ok(())
    }
}

fn validate_text(value: &str, label: &str) -> anyhow::Result<()> {
    ensure!(!value.is_empty(), "{label} must not be empty");
    ensure!(!value.bytes().any(|b| b < 0x20 || b == 0x7f), "{label} must not contain control characters");
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
#[must_use]
pub fn systemd_unit_name(name: &WorkerName) -> String {
    format!("flareway-{name}.service")
}

#[cfg(any(target_os = "macos", test))]
#[must_use]
pub fn launchd_label(name: &WorkerName) -> String {
    format!("io.flareway.{name}")
}

#[cfg(any(target_os = "macos", test))]
#[must_use]
pub fn launchd_plist_name(name: &WorkerName) -> String {
    format!("io.flareway.{name}.plist")
}

#[cfg(any(windows, test))]
#[must_use]
pub fn windows_scm_service_name(name: &WorkerName) -> String {
    format!("flareway-{name}")
}

#[cfg(any(windows, test))]
#[must_use]
pub fn windows_scm_display_name(name: &WorkerName) -> String {
    format!("Flareway Tunnel ({name})")
}

#[cfg(any(windows, test))]
#[must_use]
pub fn windows_task_name(name: &WorkerName) -> String {
    format!("\\flareway\\flareway-{name}")
}

/// Launch arguments passed to `flareway.exe` by the Windows Service Control Manager.
#[cfg(any(windows, test))]
#[must_use]
pub fn windows_scm_launch_args(spec: &ServiceSpec) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("service"),
        OsString::from("run"),
        OsString::from("--service-name"),
        OsString::from(windows_scm_service_name(&spec.name)),
        OsString::from("--config"),
        OsString::from(&spec.config),
    ];
    if let Some(dir) = &spec.state_dir {
        args.push(OsString::from("--state-dir"));
        args.push(OsString::from(dir));
    }
    args
}

/// Renders a Linux `systemd --user` unit with `Restart=on-failure` and `SIGTERM` graceful stop.
#[cfg(any(target_os = "linux", test))]
pub fn render_systemd_unit(spec: &ServiceSpec) -> anyhow::Result<String> {
    spec.validate()?;
    let exec = format!("{} serve --config {}", quote_systemd(&spec.program), quote_systemd(&spec.config));
    let mut out = String::new();
    writeln!(out, "[Unit]").expect("invariant: String write cannot fail");
    writeln!(out, "Description=Flareway tunnel ({})", spec.name).expect("invariant: String write cannot fail");
    writeln!(out, "After=network-online.target").expect("invariant: String write cannot fail");
    writeln!(out, "Wants=network-online.target").expect("invariant: String write cannot fail");
    writeln!(out).expect("invariant: String write cannot fail");
    writeln!(out, "[Service]").expect("invariant: String write cannot fail");
    writeln!(out, "Type=simple").expect("invariant: String write cannot fail");
    writeln!(out, "ExecStart={exec}").expect("invariant: String write cannot fail");
    if let Some(dir) = &spec.state_dir {
        let assignment = format!("FLAREWAY_STATE_DIR={dir}");
        writeln!(out, "Environment={}", quote_systemd(&assignment)).expect("invariant: String write cannot fail");
    }
    writeln!(out, "Restart=on-failure").expect("invariant: String write cannot fail");
    writeln!(out, "RestartSec={}", SERVICE_RESTART_DELAY.as_secs()).expect("invariant: String write cannot fail");
    writeln!(out, "TimeoutStopSec={}", SERVICE_STOP_TIMEOUT.as_secs()).expect("invariant: String write cannot fail");
    writeln!(out, "KillSignal=SIGTERM").expect("invariant: String write cannot fail");
    writeln!(out).expect("invariant: String write cannot fail");
    writeln!(out, "[Install]").expect("invariant: String write cannot fail");
    writeln!(out, "WantedBy=default.target").expect("invariant: String write cannot fail");
    Ok(out)
}

/// Renders a macOS `launchd` user `LaunchAgent` plist restarting only on non-zero exit.
#[cfg(any(target_os = "macos", test))]
pub fn render_launchd_plist(spec: &ServiceSpec) -> anyhow::Result<String> {
    spec.validate()?;
    let label = launchd_label(&spec.name);
    let mut out = String::new();
    writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>").expect("invariant: String write cannot fail");
    writeln!(
        out,
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
    )
    .expect("invariant: String write cannot fail");
    writeln!(out, "<plist version=\"1.0\">").expect("invariant: String write cannot fail");
    writeln!(out, "<dict>").expect("invariant: String write cannot fail");
    writeln!(out, "  <key>Label</key>").expect("invariant: String write cannot fail");
    writeln!(out, "  <string>{}</string>", escape_xml(&label)).expect("invariant: String write cannot fail");
    writeln!(out, "  <key>ProgramArguments</key>").expect("invariant: String write cannot fail");
    writeln!(out, "  <array>").expect("invariant: String write cannot fail");
    for arg in [&spec.program, "serve", "--config", &spec.config] {
        writeln!(out, "    <string>{}</string>", escape_xml(arg)).expect("invariant: String write cannot fail");
    }
    writeln!(out, "  </array>").expect("invariant: String write cannot fail");
    if let Some(dir) = &spec.state_dir {
        writeln!(out, "  <key>EnvironmentVariables</key>").expect("invariant: String write cannot fail");
        writeln!(out, "  <dict>").expect("invariant: String write cannot fail");
        writeln!(out, "    <key>FLAREWAY_STATE_DIR</key>").expect("invariant: String write cannot fail");
        writeln!(out, "    <string>{}</string>", escape_xml(dir)).expect("invariant: String write cannot fail");
        writeln!(out, "  </dict>").expect("invariant: String write cannot fail");
    }
    writeln!(out, "  <key>RunAtLoad</key>").expect("invariant: String write cannot fail");
    writeln!(out, "  <true/>").expect("invariant: String write cannot fail");
    writeln!(out, "  <key>KeepAlive</key>").expect("invariant: String write cannot fail");
    writeln!(out, "  <dict>").expect("invariant: String write cannot fail");
    writeln!(out, "    <key>SuccessfulExit</key>").expect("invariant: String write cannot fail");
    writeln!(out, "    <false/>").expect("invariant: String write cannot fail");
    writeln!(out, "  </dict>").expect("invariant: String write cannot fail");
    writeln!(out, "  <key>ThrottleInterval</key>").expect("invariant: String write cannot fail");
    writeln!(out, "  <integer>{}</integer>", SERVICE_RESTART_DELAY.as_secs())
        .expect("invariant: String write cannot fail");
    writeln!(out, "  <key>ExitTimeOut</key>").expect("invariant: String write cannot fail");
    writeln!(out, "  <integer>{}</integer>", SERVICE_STOP_TIMEOUT.as_secs())
        .expect("invariant: String write cannot fail");
    writeln!(out, "  <key>ProcessType</key>").expect("invariant: String write cannot fail");
    writeln!(out, "  <string>Background</string>").expect("invariant: String write cannot fail");
    writeln!(out, "</dict>").expect("invariant: String write cannot fail");
    writeln!(out, "</plist>").expect("invariant: String write cannot fail");
    Ok(out)
}

/// Renders a Windows Task Scheduler 2.0 XML definition for non-admin `--user` logon persistence.
///
/// `user_id` is the current Windows account (`DOMAIN\User` or SID); specifying `<UserId>` on
/// `<LogonTrigger>` and `<Principal>` scopes the trigger to the current user so non-admin
/// registration succeeds without Administrator privileges.
#[cfg(any(windows, test))]
pub fn render_windows_task_xml(spec: &ServiceSpec, user_id: &str) -> anyhow::Result<String> {
    spec.validate()?;
    validate_text(user_id, "Windows user identity")?;
    let mut arguments = format!("serve --config {}", quote_windows_arg(&spec.config));
    if let Some(dir) = &spec.state_dir {
        write!(arguments, " --state-dir {}", quote_windows_arg(dir)).expect("invariant: String write cannot fail");
    }
    let command =
        if spec.program.contains([' ', '\t']) { quote_windows_arg(&spec.program) } else { spec.program.clone() };
    let escaped_user = escape_xml(user_id);

    let mut out = String::new();
    // Why: Windows `schtasks.exe /Create /XML` parses task XML as UTF-16; declaring UTF-8 fails with "unable to switch the encoding".
    writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-16\"?>").expect("invariant: String write cannot fail");
    writeln!(out, "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">")
        .expect("invariant: String write cannot fail");
    writeln!(out, "  <RegistrationInfo>").expect("invariant: String write cannot fail");
    writeln!(out, "    <Description>Flareway tunnel ({})</Description>", escape_xml(spec.name.as_str()))
        .expect("invariant: String write cannot fail");
    writeln!(out, "  </RegistrationInfo>").expect("invariant: String write cannot fail");
    writeln!(out, "  <Triggers>").expect("invariant: String write cannot fail");
    writeln!(out, "    <LogonTrigger>").expect("invariant: String write cannot fail");
    writeln!(out, "      <Enabled>true</Enabled>").expect("invariant: String write cannot fail");
    writeln!(out, "      <UserId>{escaped_user}</UserId>").expect("invariant: String write cannot fail");
    writeln!(out, "    </LogonTrigger>").expect("invariant: String write cannot fail");
    writeln!(out, "  </Triggers>").expect("invariant: String write cannot fail");
    writeln!(out, "  <Principals>").expect("invariant: String write cannot fail");
    writeln!(out, "    <Principal id=\"Author\">").expect("invariant: String write cannot fail");
    writeln!(out, "      <UserId>{escaped_user}</UserId>").expect("invariant: String write cannot fail");
    writeln!(out, "      <LogonType>InteractiveToken</LogonType>").expect("invariant: String write cannot fail");
    writeln!(out, "      <RunLevel>LeastPrivilege</RunLevel>").expect("invariant: String write cannot fail");
    writeln!(out, "    </Principal>").expect("invariant: String write cannot fail");
    writeln!(out, "  </Principals>").expect("invariant: String write cannot fail");
    writeln!(out, "  <Settings>").expect("invariant: String write cannot fail");
    writeln!(out, "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>")
        .expect("invariant: String write cannot fail");
    writeln!(out, "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>")
        .expect("invariant: String write cannot fail");
    writeln!(out, "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>")
        .expect("invariant: String write cannot fail");
    writeln!(out, "    <AllowHardTerminate>true</AllowHardTerminate>").expect("invariant: String write cannot fail");
    writeln!(out, "    <StartWhenAvailable>true</StartWhenAvailable>").expect("invariant: String write cannot fail");
    writeln!(out, "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>")
        .expect("invariant: String write cannot fail");
    writeln!(out, "    <AllowStartOnDemand>true</AllowStartOnDemand>").expect("invariant: String write cannot fail");
    writeln!(out, "    <Enabled>true</Enabled>").expect("invariant: String write cannot fail");
    writeln!(out, "    <Hidden>false</Hidden>").expect("invariant: String write cannot fail");
    writeln!(out, "    <RunOnlyIfIdle>false</RunOnlyIfIdle>").expect("invariant: String write cannot fail");
    writeln!(out, "    <WakeToRun>false</WakeToRun>").expect("invariant: String write cannot fail");
    writeln!(out, "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>").expect("invariant: String write cannot fail");
    writeln!(out, "    <Priority>7</Priority>").expect("invariant: String write cannot fail");
    writeln!(out, "    <RestartOnFailure>").expect("invariant: String write cannot fail");
    writeln!(out, "      <Interval>{WINDOWS_TASK_RESTART_INTERVAL}</Interval>")
        .expect("invariant: String write cannot fail");
    writeln!(out, "      <Count>{WINDOWS_TASK_RESTART_COUNT}</Count>").expect("invariant: String write cannot fail");
    writeln!(out, "    </RestartOnFailure>").expect("invariant: String write cannot fail");
    writeln!(out, "  </Settings>").expect("invariant: String write cannot fail");
    writeln!(out, "  <Actions Context=\"Author\">").expect("invariant: String write cannot fail");
    writeln!(out, "    <Exec>").expect("invariant: String write cannot fail");
    writeln!(out, "      <Command>{}</Command>", escape_xml(&command)).expect("invariant: String write cannot fail");
    writeln!(out, "      <Arguments>{}</Arguments>", escape_xml(&arguments))
        .expect("invariant: String write cannot fail");
    writeln!(out, "    </Exec>").expect("invariant: String write cannot fail");
    writeln!(out, "  </Actions>").expect("invariant: String write cannot fail");
    writeln!(out, "</Task>").expect("invariant: String write cannot fail");
    Ok(out)
}

/// Encodes Task Scheduler XML as UTF-16LE with a BOM for `schtasks.exe /Create /XML`.
#[cfg(any(windows, test))]
#[must_use]
pub fn encode_utf16le_bom(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + text.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Quotes one argument for systemd `ExecStart=` / `Environment=` directives, escaping `\`, `"` and `%` specifiers.
#[cfg(any(target_os = "linux", test))]
fn quote_systemd(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            // Why: systemd expands `%h`, `%u`, `%i`, etc. inside unit directives unless escaped as `%%`.
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Escapes XML character data for launchd plists and Windows Task Scheduler XML.
#[cfg(any(target_os = "macos", windows, test))]
fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Quotes one Windows `CommandLineToArgvW` argument per Microsoft CRT parsing rules.
#[cfg(any(windows, test))]
fn quote_windows_arg(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in input.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..=(backslashes * 2) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> ServiceSpec {
        ServiceSpec {
            name: "mybox".parse().expect("worker name"),
            program: "/opt/my app/100%/flareway".into(),
            config: "/etc/flareway/a & \"b\"/serve.toml".into(),
            state_dir: Some("/var/lib/flareway 100%".into()),
        }
    }

    #[test]
    fn renders_systemd_unit_with_escaping_restart_and_graceful_stop() {
        let unit = render_systemd_unit(&sample_spec()).expect("systemd unit");
        assert_eq!(systemd_unit_name(&sample_spec().name), "flareway-mybox.service");
        assert!(unit.contains("Description=Flareway tunnel (mybox)\n"), "{unit}");
        assert!(
            unit.contains(
                "ExecStart=\"/opt/my app/100%%/flareway\" serve --config \"/etc/flareway/a & \\\"b\\\"/serve.toml\"\n"
            ),
            "{unit}"
        );
        assert!(unit.contains("Environment=\"FLAREWAY_STATE_DIR=/var/lib/flareway 100%%\"\n"), "{unit}");
        assert!(unit.contains("Restart=on-failure\n"), "{unit}");
        assert!(unit.contains("RestartSec=5\n"), "{unit}");
        assert!(unit.contains("TimeoutStopSec=35\n"), "{unit}");
        assert!(unit.contains("KillSignal=SIGTERM\n"), "{unit}");
        assert!(!unit.contains('\r'));
    }

    #[test]
    fn renders_launchd_plist_with_xml_escaping_and_failure_only_keepalive() {
        let plist = render_launchd_plist(&sample_spec()).expect("launchd plist");
        assert_eq!(launchd_plist_name(&sample_spec().name), "io.flareway.mybox.plist");
        assert!(plist.contains("<string>io.flareway.mybox</string>"), "{plist}");
        assert!(plist.contains("<string>/etc/flareway/a &amp; &quot;b&quot;/serve.toml</string>"), "{plist}");
        assert!(plist.contains("<key>FLAREWAY_STATE_DIR</key>"), "{plist}");
        assert!(plist.contains("<key>SuccessfulExit</key>\n    <false/>"), "{plist}");
        assert!(plist.contains("<key>ThrottleInterval</key>\n  <integer>5</integer>"), "{plist}");
        assert!(plist.contains("<key>ExitTimeOut</key>\n  <integer>35</integer>"), "{plist}");
        assert!(plist.contains("<key>RunAtLoad</key>\n  <true/>"), "{plist}");
    }

    #[test]
    fn renders_windows_task_xml_and_scm_launch_args_with_escaping() {
        let win_spec = ServiceSpec {
            name: "mybox".parse().expect("worker name"),
            program: r"C:\Program Files\Flareway & Co\flareway.exe".into(),
            config: r"C:\Users\Alice\my dir\serve.toml".into(),
            state_dir: Some(r"C:\Users\Alice\AppData\Local\flareway\".into()),
        };
        let xml = render_windows_task_xml(&win_spec, r"HOST\Alice & Bob").expect("task xml");
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"), "{xml}");
        let encoded = encode_utf16le_bom(&xml);
        assert!(encoded.starts_with(&[0xFF, 0xFE]));
        let (chunks, remainder) = encoded[2..].as_chunks::<2>();
        assert_eq!(remainder, b"");
        let decoded_units: Vec<u16> = chunks.iter().copied().map(u16::from_le_bytes).collect();
        assert_eq!(String::from_utf16(&decoded_units).expect("valid utf16"), xml);
        assert_eq!(windows_scm_display_name(&win_spec.name), "Flareway Tunnel (mybox)");
        assert_eq!(windows_task_name(&win_spec.name), r"\flareway\flareway-mybox");
        assert!(xml.contains("<UserId>HOST\\Alice &amp; Bob</UserId>"), "{xml}");
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"), "{xml}");
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"), "{xml}");
        assert!(xml.contains("<Interval>PT1M</Interval>"), "{xml}");
        assert!(xml.contains("<Count>999</Count>"), "{xml}");
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"), "{xml}");
        assert!(
            xml.contains("<Command>&quot;C:\\Program Files\\Flareway &amp; Co\\flareway.exe&quot;</Command>"),
            "{xml}"
        );
        assert!(
            xml.contains(
                "<Arguments>serve --config &quot;C:\\Users\\Alice\\my dir\\serve.toml&quot; --state-dir &quot;C:\\Users\\Alice\\AppData\\Local\\flareway\\\\&quot;</Arguments>"
            ),
            "{xml}"
        );

        let scm_args = windows_scm_launch_args(&win_spec);
        assert_eq!(
            scm_args,
            vec![
                OsString::from("service"),
                OsString::from("run"),
                OsString::from("--service-name"),
                OsString::from("flareway-mybox"),
                OsString::from("--config"),
                OsString::from(r"C:\Users\Alice\my dir\serve.toml"),
                OsString::from("--state-dir"),
                OsString::from(r"C:\Users\Alice\AppData\Local\flareway\"),
            ]
        );
    }

    #[test]
    fn rejects_empty_or_control_characters_in_service_spec() {
        for bad in [
            ServiceSpec {
                name: "ok".parse().expect("name"),
                program: String::new(),
                config: "/a".into(),
                state_dir: None,
            },
            ServiceSpec {
                name: "ok".parse().expect("name"),
                program: "/a\nb".into(),
                config: "/c".into(),
                state_dir: None,
            },
            ServiceSpec {
                name: "ok".parse().expect("name"),
                program: "/a".into(),
                config: "/c\0d".into(),
                state_dir: None,
            },
            ServiceSpec {
                name: "ok".parse().expect("name"),
                program: "/a".into(),
                config: "/c".into(),
                state_dir: Some("/s\r".into()),
            },
        ] {
            assert!(render_systemd_unit(&bad).is_err());
            assert!(render_launchd_plist(&bad).is_err());
            assert!(render_windows_task_xml(&bad, r"HOST\user").is_err());
        }
        assert!(render_windows_task_xml(&sample_spec(), "").is_err());
        assert!(render_windows_task_xml(&sample_spec(), "HOST\\bad\nuser").is_err());
    }
}
