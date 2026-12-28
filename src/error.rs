use std::path::PathBuf;
use thiserror::Error;

/// Top-level error type for `InstallDiff` operations.
#[derive(Debug, Error)]
pub enum InstallDiffError {
    /// Failed to read or write a file on disk.
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Failed to serialize or deserialize JSON snapshot/diff data.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid registry hive or path format supplied by user or snapshot.
    #[error("invalid registry path '{path}': {reason}")]
    InvalidRegistryPath { path: String, reason: String },

    /// Invalid scope name supplied via CLI or configuration.
    #[error("unknown snapshot scope '{0}'")]
    UnknownScope(String),

    /// Live collection was requested on a non-Windows platform.
    #[error(
        "live system snapshotting requires Windows (use `diff`, `export-undo`, or `inspect` on any OS to analyze captured snapshots)"
    )]
    UnsupportedPlatform,

    /// Failed to spawn or wait for the installer process.
    #[error("failed to execute installer '{command}': {source}")]
    InstallerExecution {
        command: String,
        #[source]
        source: std::io::Error,
    },

    /// Missing installer command in `watch` invocation.
    #[error("no installer command specified after `--`")]
    MissingInstallerCommand,

    /// Windows API or system collector failure.
    #[error("collector error ({collector}): {message}")]
    Collector { collector: String, message: String },

    /// Snapshot or diff file schema version is unsupported.
    #[error("unsupported {kind} schema_version {found} (expected {expected})")]
    UnsupportedSchemaVersion {
        kind: &'static str,
        found: u32,
        expected: u32,
    },
}

pub type Result<T> = std::result::Result<T, InstallDiffError>;
