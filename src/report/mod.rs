pub mod markdown;
pub mod style;
pub mod text;

use std::fs;
use std::path::Path;

use crate::diff::SnapshotDiff;
use crate::error::{InstallDiffError, Result};

pub use text::render_snapshot_summary;

/// Output format for rendered diff reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReportFormat {
    #[default]
    Text,
    Markdown,
    Json,
}

impl ReportFormat {
    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::Text => "txt",
            Self::Markdown => "md",
            Self::Json => "json",
        }
    }
}

/// Rendering toggles for text and Markdown reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RenderOptions {
    pub color: bool,
    pub show_empty_sections: bool,
}

/// Renders a `SnapshotDiff` into the requested `ReportFormat`.
pub fn render_report(
    diff: &SnapshotDiff,
    format: ReportFormat,
    options: RenderOptions,
) -> Result<String> {
    match format {
        ReportFormat::Text => Ok(text::render_text_report(diff, options)),
        ReportFormat::Markdown => Ok(markdown::render_markdown_report(diff, options)),
        ReportFormat::Json => Ok(serde_json::to_string_pretty(diff)?),
    }
}

/// Writes a rendered report string to disk, creating parent directories if needed.
pub fn write_report_file(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| InstallDiffError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(path, content).map_err(|source| InstallDiffError::Io {
        path: path.to_path_buf(),
        source,
    })
}
