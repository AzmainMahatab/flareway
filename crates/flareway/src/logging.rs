//! Independently filtered console and rotating file diagnostics.

use std::path::PathBuf;

use anyhow::Context;
use clap::Args;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

// Why: a week of daily logs covers restart diagnosis; --log-retain can change the retention window.
const DEFAULT_RETENTION: usize = 7;

#[derive(Args)]
pub struct LoggingArgs {
    /// Console tracing filter (info for connectors, warn for proxy).
    #[arg(long, global = true, env = "FLAREWAY_LOG")]
    log: Option<String>,
    /// File tracing filter, independent of the console filter.
    #[arg(long, global = true, env = "FLAREWAY_FILE_LOG", default_value = "info")]
    file_log: String,
    /// Log directory (default: logs under the platform state directory).
    #[arg(long, global = true, env = "FLAREWAY_LOG_DIR")]
    log_dir: Option<PathBuf>,
    /// Maximum daily log files retained, per command.
    #[arg(long, global = true, env = "FLAREWAY_LOG_RETAIN", default_value_t = DEFAULT_RETENTION, value_parser = positive_count)]
    log_retain: usize,
}

fn positive_count(input: &str) -> anyhow::Result<usize> {
    let count: usize = input.parse().context("log retention must be a positive integer")?;
    anyhow::ensure!(count > 0, "log retention must be at least one file");
    Ok(count)
}

pub fn init(args: &LoggingArgs, command: &str, default_console: &str) -> anyhow::Result<()> {
    let console = EnvFilter::try_new(args.log.as_deref().unwrap_or(default_console)).context("console log filter")?;
    let file = EnvFilter::try_new(&args.file_log).context("file log filter")?;
    let directory = match &args.log_dir {
        Some(path) => {
            anyhow::ensure!(!path.as_os_str().is_empty(), "log directory must not be empty");
            path.clone()
        }
        None => crate::platform::state_root()?.join("logs"),
    };
    let writer = appender(&directory, command, args.log_retain)?;
    subscriber(console, file, writer).try_init().context("initializing logging")?;
    Ok(())
}

fn subscriber(
    console: EnvFilter,
    file: EnvFilter,
    writer: RollingFileAppender,
) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr).with_filter(console))
        .with(tracing_subscriber::fmt::layer().with_ansi(false).with_writer(writer).with_filter(file))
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
        let subscriber = subscriber(EnvFilter::new("error"), EnvFilter::new("info"), writer);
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
}
