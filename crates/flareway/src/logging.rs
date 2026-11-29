//! Independently filtered console, rotating diagnostic file and structured JSONL audit logs.

use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Args;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

// Why: a week of daily logs covers restart diagnosis; --log-retain can change the retention window.
const DEFAULT_RETENTION: usize = 7;

#[derive(Args, Clone, Default)]
pub struct LoggingArgs {
    /// Console tracing filter (info for connectors, warn for proxy).
    #[arg(long, global = true, env = "FLAREWAY_LOG")]
    pub log: Option<String>,
    /// File tracing filter, independent of the console filter (default: info).
    #[arg(long, global = true, env = "FLAREWAY_FILE_LOG")]
    pub file_log: Option<String>,
    /// Log directory (default: logs under the platform state directory).
    #[arg(long, global = true, env = "FLAREWAY_LOG_DIR")]
    pub log_dir: Option<PathBuf>,
    /// Maximum daily log files retained, per command (default: 7).
    #[arg(long, global = true, env = "FLAREWAY_LOG_RETAIN", value_parser = positive_count)]
    pub log_retain: Option<usize>,
}

impl LoggingArgs {
    #[must_use]
    pub fn with_fallback(&self, fallback: &LoggingArgs) -> Self {
        Self {
            log: self.log.clone().or_else(|| fallback.log.clone()),
            file_log: self.file_log.clone().or_else(|| fallback.file_log.clone()),
            log_dir: self.log_dir.clone().or_else(|| fallback.log_dir.clone()),
            log_retain: self.log_retain.or(fallback.log_retain),
        }
    }
}

fn positive_count(input: &str) -> anyhow::Result<usize> {
    let count: usize = input.parse().context("log retention must be a positive integer")?;
    anyhow::ensure!(count > 0, "log retention must be at least one file");
    Ok(count)
}

pub fn init(args: &LoggingArgs, command: &str, default_console: &str, audit: bool) -> anyhow::Result<()> {
    init_with_state_dir(args, None, command, default_console, audit)
}

pub fn init_with_state_dir(
    args: &LoggingArgs,
    state_dir: Option<&Path>,
    command: &str,
    default_console: &str,
    audit: bool,
) -> anyhow::Result<()> {
    let console = EnvFilter::try_new(args.log.as_deref().unwrap_or(default_console)).context("console log filter")?;
    let file = EnvFilter::try_new(args.file_log.as_deref().unwrap_or("info")).context("file log filter")?;
    let directory = match &args.log_dir {
        Some(path) => {
            anyhow::ensure!(!path.as_os_str().is_empty(), "log directory must not be empty");
            path.clone()
        }
        None => match state_dir {
            Some(root) => root.join("logs"),
            None => crate::platform::state_root()?.join("logs"),
        },
    };
    let retain = args.log_retain.unwrap_or(DEFAULT_RETENTION);
    let writer = appender(&directory, command, retain)?;
    let audit_writer = audit.then(|| appender(&directory, "audit", retain)).transpose()?;
    subscriber(console, file, writer, audit_writer).try_init().context("initializing logging")?;
    Ok(())
}

fn subscriber(
    console: EnvFilter,
    file: EnvFilter,
    writer: RollingFileAppender,
    audit_writer: Option<RollingFileAppender>,
) -> impl tracing::Subscriber + Send + Sync {
    let audit_layer = audit_writer.map(|audit| {
        let targets = Targets::new().with_target(flareway_edge::service::AUDIT_TARGET, tracing::Level::INFO);
        tracing_subscriber::fmt::layer().json().with_current_span(false).with_writer(audit).with_filter(targets)
    });
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr).with_filter(console))
        .with(tracing_subscriber::fmt::layer().with_ansi(false).with_writer(writer).with_filter(file))
        .with(audit_layer)
}

fn appender(directory: &std::path::Path, command: &str, retain: usize) -> anyhow::Result<RollingFileAppender> {
    anyhow::ensure!(retain > 0, "log retention must be at least one file");
    std::fs::create_dir_all(directory).context("creating the log directory")?;
    RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(format!("{command}.log"))
        .max_log_files(retain)
        .build(directory)
        .context("opening the rotating log file")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_rejects_zero_and_invalid_counts() {
        assert_eq!(positive_count("2").expect("count"), 2);
        for count in ["0", "-1", "garbage", ""] {
            assert!(positive_count(count).is_err());
        }
    }

    #[test]
    fn file_logs_have_an_independent_filter_and_prune_old_files() {
        let directory = tempfile::tempdir().expect("directory");
        for day in ["2020-01-01", "2020-01-02", "2020-01-03"] {
            std::fs::write(directory.path().join(format!("serve.log.{day}")), "old").expect("old log");
        }
        let writer = appender(directory.path(), "serve", 2).expect("appender");
        let subscriber = subscriber(EnvFilter::new("error"), EnvFilter::new("info"), writer, None);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("visible file event");
            tracing::debug!("filtered file event");
        });
        let files: Vec<_> =
            std::fs::read_dir(directory.path()).expect("logs").map(|entry| entry.expect("entry").path()).collect();
        assert!(files.len() <= 2);
        let contents =
            files.iter().map(|path| std::fs::read_to_string(path).expect("log")).collect::<Vec<_>>().join("\n");
        assert!(contents.contains("visible file event"));
        assert!(!contents.contains("filtered file event"));
    }

    #[test]
    fn audit_layer_captures_only_structured_carrier_audit_events_as_jsonl() {
        let directory = tempfile::tempdir().expect("directory");
        let writer = appender(directory.path(), "serve", 2).expect("appender");
        let audit = appender(directory.path(), "audit", 2).expect("audit appender");
        let subscriber = subscriber(EnvFilter::new("error"), EnvFilter::new("info"), writer, Some(audit));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("ordinary diagnostic line");
            tracing::info!(
                target: flareway_edge::service::AUDIT_TARGET,
                event = "carrier_connect",
                sub = "alice",
                route = "tcp:pg",
                "carrier session opened"
            );
        });
        let audit_files: Vec<_> = std::fs::read_dir(directory.path())
            .expect("logs")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.file_name().and_then(|n| n.to_str()).is_some_and(|name| name.starts_with("audit.log.")))
            .collect();
        assert_eq!(audit_files.len(), 1);
        let contents = std::fs::read_to_string(&audit_files[0]).expect("audit log");
        let lines: Vec<_> = contents.lines().collect();
        assert_eq!(lines.len(), 1);
        let json: serde_json::Value = serde_json::from_str(lines[0]).expect("valid JSON line");
        assert_eq!(json["fields"]["event"], "carrier_connect");
        assert_eq!(json["fields"]["sub"], "alice");
        assert_eq!(json["fields"]["route"], "tcp:pg");
    }
}
