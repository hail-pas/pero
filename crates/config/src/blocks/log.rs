use pero_validate_core::{
    Validatable, ValidationError, ValidationIssue, ValidationReport, ValidationResult,
};
use serde::Deserialize;
use std::path::PathBuf;

use tracing_appender::{
    non_blocking::WorkerGuard,
    rolling::{RollingFileAppender, Rotation},
};
use tracing_subscriber::{
    filter::LevelFilter,
    fmt::writer::{BoxMakeWriter, MakeWriterExt},
};

const DEFAULT_LOG_FILE_NAME: &str = "service.log";

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    pub level: LogLevel,
    pub format: LogFormat,

    /// None = only stdout
    /// Some(path) = stdout + rolling file logs
    pub dir: Option<PathBuf>,

    pub rotation: LogRotation,
    /// Zero disables automatic removal of rotated log files.
    pub max_files: usize,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            format: LogFormat::Pretty,
            dir: Some(PathBuf::from("logs")),
            rotation: LogRotation::Daily,
            max_files: 0,
        }
    }
}

impl Validatable for LogConfig {
    fn validate(&self) -> ValidationResult {
        // The appender reserves one slot on startup, even when reopening
        // today's file. A limit of one would erase the current log on restart.
        if self.dir.is_some() && !matches!(self.rotation, LogRotation::Never) && self.max_files > 0
        {
            return pero_validate_core::min(self.max_files, 2, "log.max_files");
        }
        Ok(())
    }
}

impl LogConfig {
    /// Keep the returned guard until shutdown to flush the non-blocking writers.
    pub fn init(&self) -> Result<LogGuard, ValidationError> {
        self.validate()?;
        let (stdout, guard) = tracing_appender::non_blocking(std::io::stdout());
        let mut guards = vec![guard];
        let writer = if let Some(dir) = &self.dir {
            let rotation = match self.rotation {
                LogRotation::Never => Rotation::NEVER,
                LogRotation::Hourly => Rotation::HOURLY,
                LogRotation::Daily => Rotation::DAILY,
            };
            let mut builder = RollingFileAppender::builder()
                .rotation(rotation)
                .filename_prefix(DEFAULT_LOG_FILE_NAME);
            if !matches!(self.rotation, LogRotation::Never) {
                builder = builder.max_log_files(self.max_files);
            }
            let appender = builder.build(dir).map_err(|source| {
                ValidationError::rule_violation(ValidationReport::config().with_issue(
                    ValidationIssue::new("log.dir", "log_init_failed", source.to_string()),
                ))
            })?;
            let (file, guard) = tracing_appender::non_blocking(appender);
            guards.push(guard);
            BoxMakeWriter::new(stdout.and(file))
        } else {
            BoxMakeWriter::new(stdout)
        };

        let ansi = self.dir.is_none() && !matches!(self.format, LogFormat::Json);
        let builder = tracing_subscriber::fmt()
            .with_writer(writer)
            .with_max_level(self.level.as_level_filter())
            .with_ansi(ansi)
            .with_target(true)
            .with_thread_ids(true)
            .with_thread_names(true);

        match self.format {
            LogFormat::Pretty => builder.pretty().try_init(),
            LogFormat::Compact => builder.compact().try_init(),
            LogFormat::Json => builder.json().try_init(),
        }
        .map_err(|source| {
            ValidationError::rule_violation(ValidationReport::config().with_issue(
                ValidationIssue::new("log.format", "subscriber_init_failed", source.to_string()),
            ))
        })?;
        Ok(LogGuard { _guards: guards })
    }
}

/// Keep this value alive during the whole service lifetime.
///
/// Dropping it at shutdown flushes non-blocking log buffers.
#[derive(Debug)]
pub struct LogGuard {
    _guards: Vec<WorkerGuard>,
}

impl LogGuard {
    /// Explicit shutdown hook.
    ///
    /// Consuming self triggers `WorkerGuard` drop and flushes buffered logs.
    pub fn shutdown(self) {}
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl LogLevel {
    fn as_level_filter(self) -> LevelFilter {
        match self {
            LogLevel::Trace => LevelFilter::TRACE,
            LogLevel::Debug => LevelFilter::DEBUG,
            LogLevel::Info => LevelFilter::INFO,
            LogLevel::Warn => LevelFilter::WARN,
            LogLevel::Error => LevelFilter::ERROR,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Pretty,
    Compact,
    Json,
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogRotation {
    Never,
    Hourly,
    #[default]
    Daily,
}
