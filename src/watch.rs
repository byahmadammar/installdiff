use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;

use crate::collectors::{SystemCollector, collect_snapshot};
use crate::config::CollectionConfig;
use crate::diff::{DiffOptions, SnapshotDiff, compute_diff};
use crate::error::{InstallDiffError, Result};
use crate::model::Snapshot;
use crate::reg_export::{RegExportOptions, UndoRegExport, generate_undo_reg};
use crate::report::{RenderOptions, ReportFormat, render_report, write_report_file};

/// Configuration for an end-to-end `watch -- <installer>` execution.
#[derive(Debug, Clone)]
pub struct WatchOptions {
    pub command: Vec<String>,
    pub collection: CollectionConfig,
    pub diff_options: DiffOptions,
    pub reg_options: RegExportOptions,
    pub report_format: ReportFormat,
    pub render_options: RenderOptions,
    pub out_dir: Option<PathBuf>,
    pub report_path: Option<PathBuf>,
    pub undo_reg_path: Option<PathBuf>,
    pub save_snapshots: bool,
    pub no_save: bool,
    pub redact: bool,
    pub wait_after_secs: u64,
    pub pause_after_exit: bool,
}

/// Paths of artifacts written to disk during a `watch` run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WrittenArtifacts {
    pub out_dir: Option<PathBuf>,
    pub before_snapshot: Option<PathBuf>,
    pub after_snapshot: Option<PathBuf>,
    pub diff_json: Option<PathBuf>,
    pub report: Option<PathBuf>,
    pub undo_reg: Option<PathBuf>,
}

/// Complete output of a `watch` run.
#[derive(Debug, Clone)]
pub struct WatchOutcome {
    pub before: Snapshot,
    pub after: Snapshot,
    pub diff: SnapshotDiff,
    pub undo_reg: UndoRegExport,
    pub rendered_report: String,
    pub artifacts: WrittenArtifacts,
}

/// Executes the full `watch` workflow:
/// 1. Capture before snapshot
/// 2. Run the installer command and wait for completion
/// 3. Optionally wait / pause for background bootstrapper children
/// 4. Capture after snapshot
/// 5. Compute structured diff, render report, and export undo `.reg`
pub fn run_watch(collector: &dyn SystemCollector, options: &WatchOptions) -> Result<WatchOutcome> {
    let (program, args) = options
        .command
        .split_first()
        .ok_or(InstallDiffError::MissingInstallerCommand)?;

    let command_display = format_command_line(&options.command);

    // 1. Before snapshot
    let raw_before = collect_snapshot(collector, &options.collection, Some("before".to_string()))?;

    // Resolve output directory early and persist before.json BEFORE launching the installer so
    // an installer reboot, crash, cancellation, or after-snapshot error never loses the baseline.
    let resolved_out_dir = if options.no_save {
        None
    } else if let Some(dir) = &options.out_dir {
        Some(dir.clone())
    } else if options.report_path.is_none() && options.undo_reg_path.is_none() {
        Some(default_watch_out_dir(program))
    } else {
        None
    };

    let pre_saved_before = if options.save_snapshots
        && let Some(dir) = &resolved_out_dir
    {
        let before_path = dir.join("before.json");
        // Persist the same privacy posture that later artifacts will use.
        if options.redact {
            crate::redact::redact_snapshot(&raw_before).save_json(&before_path)?;
        } else {
            raw_before.save_json(&before_path)?;
        }
        Some(before_path)
    } else {
        None
    };

    // 2. Execute installer process
    let started = Instant::now();
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|source| InstallDiffError::InstallerExecution {
            command: crate::redact::redact_command_line(&command_display),
            source,
        })?;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    // 3. Optional post-exit settling delay or interactive confirmation
    if options.wait_after_secs > 0 {
        thread::sleep(Duration::from_secs(options.wait_after_secs));
    }
    if options.pause_after_exit {
        wait_for_enter();
    }

    // 4. After snapshot (always captured even on non-zero exit so partial installs are diffed)
    let raw_after = collect_snapshot(collector, &options.collection, Some("after".to_string()))?;

    // 5. Diff + undo .reg + rendered report (compute diff before redacting so change detection is exact)
    let mut raw_diff = compute_diff(&raw_before, &raw_after, options.diff_options);
    raw_diff.installer_command = Some(command_display);
    raw_diff.installer_exit_code = status.code();
    raw_diff.installer_duration_ms = Some(elapsed_ms);

    let undo_reg = generate_undo_reg(&raw_diff, options.reg_options);

    let (before, after, diff) = if options.redact {
        (
            crate::redact::redact_snapshot(&raw_before),
            crate::redact::redact_snapshot(&raw_after),
            crate::redact::redact_diff(&raw_diff),
        )
    } else {
        (raw_before, raw_after, raw_diff)
    };

    let rendered_report = render_report(&diff, options.report_format, options.render_options)?;

    // 6. Persist requested / default artifacts
    let artifacts = persist_watch_artifacts(
        options,
        resolved_out_dir.as_deref(),
        pre_saved_before,
        &before,
        &after,
        &diff,
        &undo_reg,
    )?;

    Ok(WatchOutcome {
        before,
        after,
        diff,
        undo_reg,
        rendered_report,
        artifacts,
    })
}

fn persist_watch_artifacts(
    options: &WatchOptions,
    resolved_out_dir: Option<&Path>,
    pre_saved_before: Option<PathBuf>,
    before: &Snapshot,
    after: &Snapshot,
    diff: &SnapshotDiff,
    undo_reg: &UndoRegExport,
) -> Result<WrittenArtifacts> {
    let mut written = WrittenArtifacts::default();

    if options.no_save {
        return Ok(written);
    }

    if let Some(dir) = resolved_out_dir {
        written.out_dir = Some(dir.to_path_buf());

        if options.save_snapshots {
            let before_path = if let Some(path) = pre_saved_before {
                path
            } else {
                let path = dir.join("before.json");
                before.save_json(&path)?;
                path
            };
            let after_path = dir.join("after.json");
            after.save_json(&after_path)?;
            written.before_snapshot = Some(before_path);
            written.after_snapshot = Some(after_path);
        }

        let diff_json_path = dir.join("diff.json");
        diff.save_json(&diff_json_path)?;
        written.diff_json = Some(diff_json_path);

        if options.report_path.is_none() {
            let file_report = render_report(
                diff,
                options.report_format,
                RenderOptions {
                    color: false,
                    show_empty_sections: options.render_options.show_empty_sections,
                },
            )?;
            let report_file =
                dir.join(format!("report.{}", options.report_format.file_extension()));
            write_report_file(&report_file, &file_report)?;
            written.report = Some(report_file);
        }

        if options.undo_reg_path.is_none() {
            let reg_file = dir.join("undo.reg");
            undo_reg.write_to_file(&reg_file, options.reg_options.encoding)?;
            written.undo_reg = Some(reg_file);
        }
    }

    if let Some(report_path) = &options.report_path {
        let file_report = render_report(
            diff,
            options.report_format,
            RenderOptions {
                color: false,
                show_empty_sections: options.render_options.show_empty_sections,
            },
        )?;
        write_report_file(report_path, &file_report)?;
        written.report = Some(report_path.clone());
    }

    if let Some(undo_path) = &options.undo_reg_path {
        undo_reg.write_to_file(undo_path, options.reg_options.encoding)?;
        written.undo_reg = Some(undo_path.clone());
    }

    Ok(written)
}

/// Generates a tidy unique timestamped artifact directory under `installdiff-runs/`.
pub fn default_watch_out_dir(executable: &str) -> PathBuf {
    let stem = Path::new(executable)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("installer");
    let sanitized: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let clean_stem = if sanitized.is_empty() {
        "installer"
    } else {
        sanitized.as_str()
    };
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let root = PathBuf::from("installdiff-runs");
    let base = root.join(format!("{stamp}_{clean_stem}"));
    if std::fs::symlink_metadata(&base).is_err() {
        return base;
    }
    for n in 1..=9999u32 {
        let candidate = root.join(format!("{stamp}_{clean_stem}-{n}"));
        if std::fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    base
}

/// Formats a command vector for readable display and `.reg` header comments.
pub fn format_command_line(parts: &[String]) -> String {
    parts
        .iter()
        .map(|arg| {
            if arg.is_empty() || arg.chars().any(char::is_whitespace) {
                format!("\"{}\"", arg.replace('"', "\\\""))
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn wait_for_enter() {
    let mut stderr = io::stderr();
    let _ = write!(
        stderr,
        "\n[InstallDiff] Installer process exited. Press Enter to capture the AFTER snapshot..."
    );
    let _ = stderr.flush();
    let stdin = io::stdin();
    let mut line = String::new();
    let _ = stdin.lock().read_line(&mut line);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_command_line_with_quoting() {
        let parts = vec![
            r"C:\Program Files\My Setup.exe".to_string(),
            "/S".to_string(),
            r"/D=C:\My App".to_string(),
        ];
        assert_eq!(
            format_command_line(&parts),
            r#""C:\Program Files\My Setup.exe" /S "/D=C:\My App""#
        );
    }

    #[test]
    fn default_watch_out_dir_sanitizes_stem() {
        let dir = default_watch_out_dir(r"C:\Downloads\My Setup (v2.0).exe");
        let s = dir.to_string_lossy();
        assert!(s.starts_with("installdiff-runs"));
        assert!(s.contains("My_Setup__v2_0_"));
    }
}
