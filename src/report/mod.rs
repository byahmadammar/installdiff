pub mod html;
pub mod markdown;
pub mod style;
pub mod text;

use std::path::Path;

use crate::diff::SnapshotDiff;
use crate::error::Result;

pub use text::render_snapshot_summary;

/// Output format for rendered diff reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReportFormat {
    #[default]
    Text,
    Markdown,
    Html,
    Json,
}

impl ReportFormat {
    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::Text => "txt",
            Self::Markdown => "md",
            Self::Html => "html",
            Self::Json => "json",
        }
    }
}

/// Rendering toggles for text, Markdown, and HTML reports.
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
        ReportFormat::Html => Ok(html::render_html_report(diff, options)),
        ReportFormat::Json => Ok(serde_json::to_string_pretty(diff)?),
    }
}

/// Writes a rendered report string atomically to disk, creating parent directories if needed.
pub fn write_report_file(path: &Path, content: &str) -> Result<()> {
    crate::atomic_io::write_bytes_atomic(path, content.as_bytes())
}

/// Renders a concise, sanitized preview of a `RegValue` for human-facing reports.
///
/// Sanitizes string variants BEFORE 140-char truncation so a leading ANSI/OSC/BiDi padding
/// payload cannot push real value content out of the preview window or swallow the closing quote.
pub(crate) fn sanitized_reg_preview(val: &crate::model::RegValue) -> String {
    use crate::model::RegValue;
    use crate::sanitize::sanitize_untrusted;

    fn truncate_chars(s: &str, max_chars: usize) -> String {
        let mut chars = s.chars();
        let truncated: String = chars.by_ref().take(max_chars).collect();
        if chars.next().is_some() {
            format!("{truncated}...")
        } else {
            truncated
        }
    }

    match val {
        RegValue::Sz(s) | RegValue::ExpandSz(s) => {
            let clean = sanitize_untrusted(s);
            format!("\"{}\"", truncate_chars(&clean, 140))
        }
        RegValue::MultiSz(items) => {
            let cleaned: Vec<String> = items.iter().map(|i| sanitize_untrusted(i)).collect();
            let joined = cleaned.join(" | ");
            format!("[{}]", truncate_chars(&joined, 140))
        }
        other => sanitize_untrusted(&other.display_preview()),
    }
}
