use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::collectors::{collect_snapshot, live_collector};
use crate::config::{
    CollectionConfig, DEFAULT_MAX_REG_KEYS, DEFAULT_MAX_VALUE_BYTES, FolderWatchTarget,
    RegistryWatchTarget, Scope, deduplicate_registry_targets,
};
use crate::diff::{DiffOptions, SnapshotDiff, compute_diff};
use crate::model::{RegistryHive, Snapshot};
use crate::reg_export::{RegEncoding, RegExportOptions, generate_undo_reg};
use crate::report::{
    RenderOptions, ReportFormat, render_report, render_snapshot_summary, write_report_file,
};
use crate::watch::{WatchOptions, run_watch};

/// `InstallDiff` — Windows installer footprint auditor & registry undo exporter.
#[derive(Debug, Parser)]
#[command(
    name = "installdiff",
    version,
    about = "Snapshot Windows system state before and after an installer, render clean diff reports, and export undo .reg files.",
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Snapshot before running an installer, wait for completion, snapshot after, and produce diff + undo .reg.
    Watch(WatchArgs),

    /// Capture a single point-in-time system snapshot to a JSON file.
    Snapshot(SnapshotArgs),

    /// Compare two previously captured snapshot JSON files (works on any OS).
    Diff(DiffArgs),

    /// Export a Windows Registry Editor v5.00 undo `.reg` script from snapshots or a saved diff JSON.
    #[command(alias = "export-reg")]
    ExportUndo(ExportUndoArgs),

    /// Print summary statistics of a saved snapshot JSON file.
    Inspect(InspectArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliReportFormat {
    Text,
    Markdown,
    Html,
    Json,
}

impl From<CliReportFormat> for ReportFormat {
    fn from(value: CliReportFormat) -> Self {
        match value {
            CliReportFormat::Text => Self::Text,
            CliReportFormat::Markdown => Self::Markdown,
            CliReportFormat::Html => Self::Html,
            CliReportFormat::Json => Self::Json,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliRegEncoding {
    /// Standard Windows Registry Editor v5.00 UTF-16LE with BOM (best for regedit.exe & Unicode).
    Utf16le,
    /// Plain UTF-8 without BOM.
    Utf8,
}

impl From<CliRegEncoding> for RegEncoding {
    fn from(value: CliRegEncoding) -> Self {
        match value {
            CliRegEncoding::Utf16le => Self::Utf16Le,
            CliRegEncoding::Utf8 => Self::Utf8,
        }
    }
}

/// Shared collection configuration flags used by `watch` and `snapshot`.
#[derive(Debug, Clone, Args)]
pub struct CollectionArgs {
    /// Comma-separated scopes to include (programs,services,tasks,startup,registry,env,hosts,folders).
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,

    /// Comma-separated scopes to exclude from collection.
    #[arg(long, value_delimiter = ',')]
    pub skip: Vec<String>,

    /// Additional registry path to watch, e.g. `HKCU\SOFTWARE\MyApp` or `HKLM\SOFTWARE\Vendor@6`.
    #[arg(long = "reg-path")]
    pub reg_paths: Vec<String>,

    /// Watch only custom `--reg-path` targets instead of the default curated Windows registry hives.
    #[arg(long)]
    pub only_custom_reg: bool,

    /// Default recursion depth for custom `--reg-path` targets when `@DEPTH` is omitted.
    #[arg(long, default_value_t = 4)]
    pub reg_depth: usize,

    /// Case-insensitive substring pattern of registry paths to skip.
    #[arg(long = "reg-exclude")]
    pub reg_excludes: Vec<String>,

    /// Include `HKLM\SYSTEM\CurrentControlSet\Services@2` in registry snapshot targets.
    #[arg(long)]
    pub include_services_reg: bool,

    /// Include `HKLM\SOFTWARE\Classes@1` in registry snapshot targets.
    #[arg(long)]
    pub include_classes: bool,

    /// Maximum total registry keys captured per snapshot (`0` = unlimited).
    #[arg(long, default_value_t = DEFAULT_MAX_REG_KEYS)]
    pub max_reg_keys: usize,

    /// Maximum byte size per individual registry value (`0` = unlimited up to 16 MiB).
    #[arg(long, default_value_t = DEFAULT_MAX_VALUE_BYTES)]
    pub max_value_bytes: usize,

    /// Additional directory to monitor for top-level file/folder changes.
    #[arg(long = "dir")]
    pub extra_dirs: Vec<PathBuf>,

    /// Override the hosts file path (defaults to `%SystemRoot%\System32\drivers\etc\hosts`).
    #[arg(long)]
    pub hosts_path: Option<PathBuf>,

    /// Include hidden Windows uninstall entries marked `SystemComponent=1`.
    #[arg(long)]
    pub include_system_components: bool,
}

impl CollectionArgs {
    pub fn into_config(&self) -> Result<CollectionConfig> {
        let mut config = CollectionConfig::default();

        if !self.only.is_empty() {
            let mut scopes = BTreeSet::new();
            for item in &self.only {
                scopes.insert(Scope::from_str(item)?);
            }
            config.scopes = scopes;
        }

        for item in &self.skip {
            let scope = Scope::from_str(item)?;
            config.scopes.remove(&scope);
        }

        if config.scopes.is_empty() {
            bail!("no snapshot scopes enabled (check --only and --skip flags)");
        }

        if self.only_custom_reg {
            config.registry_targets.clear();
        }
        if self.include_services_reg {
            config.registry_targets.push(RegistryWatchTarget::new(
                RegistryHive::HkeyLocalMachine,
                r"SYSTEM\CurrentControlSet\Services",
                2,
            ));
        }
        if self.include_classes {
            config.registry_targets.push(RegistryWatchTarget::new(
                RegistryHive::HkeyLocalMachine,
                r"SOFTWARE\Classes",
                1,
            ));
        }
        for raw_path in &self.reg_paths {
            let target = RegistryWatchTarget::parse(raw_path, self.reg_depth)?;
            config.registry_targets.push(target);
        }
        config.registry_targets = deduplicate_registry_targets(config.registry_targets);

        config.registry_excludes.extend(self.reg_excludes.clone());
        config.hosts_path.clone_from(&self.hosts_path);
        config.include_system_components = self.include_system_components;
        config.max_reg_keys = self.max_reg_keys;
        config.max_value_bytes = self.max_value_bytes;

        for dir in &self.extra_dirs {
            let label = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Custom Dir")
                .to_string();
            config
                .extra_folders
                .push(FolderWatchTarget::new(label, dir));
        }

        Ok(config)
    }
}

#[derive(Debug, Args)]
pub struct WatchArgs {
    #[command(flatten)]
    pub collection: CollectionArgs,

    /// Report output format.
    #[arg(long, value_enum, default_value_t = CliReportFormat::Text)]
    pub format: CliReportFormat,

    /// Directory to write `before.json`, `after.json`, `diff.json`, `report.*`, and `undo.reg`.
    #[arg(short = 'o', long, alias = "out")]
    pub out_dir: Option<PathBuf>,

    /// Write the rendered diff report to a specific file path.
    #[arg(long)]
    pub report: Option<PathBuf>,

    /// Write the Windows Registry Editor v5.00 undo `.reg` file to a specific path.
    #[arg(long)]
    pub undo_reg: Option<PathBuf>,

    /// Encoding for the exported `.reg` file.
    #[arg(long, value_enum, default_value_t = CliRegEncoding::Utf16le)]
    pub reg_encoding: CliRegEncoding,

    /// Skip saving `before.json` and `after.json` inside `--out-dir`.
    #[arg(long)]
    pub no_snapshots: bool,

    /// Do not write any files to disk (print report to stdout only).
    #[arg(long, conflicts_with_all = ["out_dir", "report", "undo_reg"])]
    pub no_save: bool,

    /// Wait N seconds after the installer exits before taking the after-snapshot (helpful for bootstrappers).
    #[arg(long, default_value_t = 0)]
    pub wait_after: u64,

    /// Wait for Enter after the installer exits before taking the after-snapshot.
    #[arg(long)]
    pub pause: bool,

    /// Include transient service runtime state transitions (`Running` <-> `Stopped`).
    #[arg(long)]
    pub include_service_state: bool,

    /// Include folder timestamp changes even when entries are unchanged.
    #[arg(long)]
    pub include_folder_mtimes: bool,

    /// Show unchanged sections in the diff report.
    #[arg(long)]
    pub show_empty: bool,

    /// Disable ANSI color output.
    #[arg(long)]
    pub no_color: bool,

    /// Redact hostnames, usernames in paths, task principals, sensitive env/registry values, and CLI secrets.
    #[arg(long)]
    pub redact: bool,

    /// Installer executable and arguments (pass after `--`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub installer: Vec<String>,
}

#[derive(Debug, Args)]
pub struct SnapshotArgs {
    #[command(flatten)]
    pub collection: CollectionArgs,

    /// Destination path for the JSON snapshot file.
    #[arg(short = 'o', long, alias = "out")]
    pub output: PathBuf,

    /// Optional human-readable label embedded in snapshot metadata.
    #[arg(long)]
    pub label: Option<String>,

    /// Redact hostnames, usernames in paths, task principals, and sensitive env/registry values before saving.
    #[arg(long)]
    pub redact: bool,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Path to the `before` snapshot JSON file.
    pub before: PathBuf,

    /// Path to the `after` snapshot JSON file.
    pub after: PathBuf,

    /// Report output format.
    #[arg(long, value_enum, default_value_t = CliReportFormat::Text)]
    pub format: CliReportFormat,

    /// Write rendered report to this path in addition to printing to stdout.
    #[arg(short = 'o', long, alias = "out")]
    pub report: Option<PathBuf>,

    /// Write full structured diff JSON to this path.
    #[arg(long)]
    pub diff_json: Option<PathBuf>,

    /// Export a Windows Registry Editor v5.00 undo `.reg` script to this path.
    #[arg(long)]
    pub undo_reg: Option<PathBuf>,

    /// Encoding for the exported `.reg` file.
    #[arg(long, value_enum, default_value_t = CliRegEncoding::Utf16le)]
    pub reg_encoding: CliRegEncoding,

    /// Include transient service runtime state transitions.
    #[arg(long)]
    pub include_service_state: bool,

    /// Include folder timestamp changes.
    #[arg(long)]
    pub include_folder_mtimes: bool,

    /// Show unchanged sections in the report.
    #[arg(long)]
    pub show_empty: bool,

    /// Disable ANSI color output.
    #[arg(long)]
    pub no_color: bool,

    /// Redact hostnames, usernames in paths, task principals, sensitive env/registry values, and CLI secrets in reports/diff JSON.
    #[arg(long)]
    pub redact: bool,
}

#[derive(Debug, Args)]
pub struct ExportUndoArgs {
    /// Path to a saved `diff.json` file (mutually exclusive with `--before`/`--after`).
    #[arg(long, conflicts_with_all = ["before", "after"])]
    pub diff: Option<PathBuf>,

    /// Path to the `before` snapshot JSON file.
    #[arg(long, requires = "after")]
    pub before: Option<PathBuf>,

    /// Path to the `after` snapshot JSON file.
    #[arg(long, requires = "before")]
    pub after: Option<PathBuf>,

    /// Output path for the undo `.reg` script.
    #[arg(short = 'o', long, alias = "out")]
    pub output: PathBuf,

    /// Encoding for the exported `.reg` file.
    #[arg(long, value_enum, default_value_t = CliRegEncoding::Utf16le)]
    pub reg_encoding: CliRegEncoding,

    /// Omit explanatory `;` comments from the generated `.reg` file.
    #[arg(long)]
    pub no_comments: bool,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Path to a saved snapshot JSON file.
    pub snapshot: PathBuf,

    /// Disable ANSI color output.
    #[arg(long)]
    pub no_color: bool,

    /// Redact hostnames and user profile paths before displaying the summary.
    #[arg(long)]
    pub redact: bool,
}

/// Entry point executing a parsed CLI command.
pub fn execute(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Watch(args) => handle_watch(args),
        Commands::Snapshot(args) => handle_snapshot(args),
        Commands::Diff(args) => handle_diff(&args),
        Commands::ExportUndo(args) => handle_export_undo(&args),
        Commands::Inspect(args) => handle_inspect(&args),
    }
}

/// Evaluates whether ANSI color output is permitted per `--no-color`, `NO_COLOR`, `TERM=dumb`, and TTY status.
pub fn should_use_color_with(
    no_color: bool,
    no_color_env: Option<&std::ffi::OsStr>,
    term_env: Option<&std::ffi::OsStr>,
    is_tty: bool,
) -> bool {
    !no_color
        && no_color_env.is_none_or(std::ffi::OsStr::is_empty)
        && term_env.is_none_or(|v| v != "dumb")
        && is_tty
}

fn should_use_color(no_color: bool) -> bool {
    should_use_color_with(
        no_color,
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var_os("TERM").as_deref(),
        std::io::stdout().is_terminal(),
    )
}

/// Returns `true` when ANSI color is permitted on stderr diagnostics.
pub fn should_use_stderr_color() -> bool {
    should_use_color_with(
        false,
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var_os("TERM").as_deref(),
        std::io::stderr().is_terminal(),
    )
}

/// Formats an `anyhow::Error` chain cleanly for stderr, stripping untrusted ANSI/BiDi/control bytes.
pub fn format_cli_error(err: &anyhow::Error, color: bool) -> String {
    use std::fmt::Write as _;

    let p = crate::report::style::Palette::new(color);
    let mut out = String::new();
    let mut chain = err.chain();
    if let Some(top) = chain.next() {
        let msg = crate::sanitize::sanitize_untrusted(&top.to_string());
        let _ = writeln!(out, "{} {msg}", p.removed("error:"));
    }
    for cause in chain {
        let msg = crate::sanitize::sanitize_untrusted(&cause.to_string());
        let _ = writeln!(out, "  {} {msg}", p.muted("caused by:"));
    }
    out
}

fn safe_path_display(path: &std::path::Path) -> String {
    crate::sanitize::sanitize_untrusted(&path.display().to_string())
}

fn handle_watch(args: WatchArgs) -> Result<()> {
    let collector = live_collector()?;
    let collection = args.collection.into_config()?;
    let reg_encoding: RegEncoding = args.reg_encoding.into();

    let options = WatchOptions {
        command: args.installer,
        collection,
        diff_options: DiffOptions {
            include_service_state: args.include_service_state,
            include_folder_mtimes: args.include_folder_mtimes,
        },
        reg_options: RegExportOptions {
            encoding: reg_encoding,
            include_comments: true,
        },
        report_format: args.format.into(),
        render_options: RenderOptions {
            color: should_use_color(args.no_color),
            show_empty_sections: args.show_empty,
        },
        out_dir: args.out_dir,
        report_path: args.report,
        undo_reg_path: args.undo_reg,
        save_snapshots: !args.no_snapshots,
        no_save: args.no_save,
        redact: args.redact,
        wait_after_secs: args.wait_after,
        pause_after_exit: args.pause,
    };

    eprintln!("[InstallDiff] Capturing BEFORE snapshot and launching installer...");
    let outcome = run_watch(collector.as_ref(), &options)?;

    print!("{}", outcome.rendered_report);

    if let Some(dir) = &outcome.artifacts.out_dir {
        eprintln!(
            "\n[InstallDiff] Artifacts written to: {}",
            safe_path_display(dir)
        );
    }
    if let Some(report) = &outcome.artifacts.report {
        eprintln!("  Report   : {}", safe_path_display(report));
    }
    if let Some(undo) = &outcome.artifacts.undo_reg {
        eprintln!(
            "  Undo .reg: {} ({} key delete, {} key recreate, {} val delete, {} val restore)",
            safe_path_display(undo),
            outcome.undo_reg.keys_to_delete,
            outcome.undo_reg.keys_to_recreate,
            outcome.undo_reg.values_to_delete,
            outcome.undo_reg.values_to_restore
        );
    }

    Ok(())
}

fn handle_snapshot(args: SnapshotArgs) -> Result<()> {
    let collector = live_collector()?;
    let config = args.collection.into_config()?;
    let raw_snapshot = collect_snapshot(collector.as_ref(), &config, args.label)?;
    let snapshot = if args.redact {
        crate::redact::redact_snapshot(&raw_snapshot)
    } else {
        raw_snapshot
    };
    snapshot
        .save_json(&args.output)
        .with_context(|| format!("failed to save snapshot to {}", args.output.display()))?;
    eprintln!(
        "[InstallDiff] Snapshot saved to {} ({} programs, {} services, {} tasks, {} startup, {} registry keys, {} folders)",
        safe_path_display(&args.output),
        snapshot.programs.len(),
        snapshot.services.len(),
        snapshot.scheduled_tasks.len(),
        snapshot.startup_entries.len(),
        snapshot.registry.keys.len(),
        snapshot.folders.len(),
    );
    Ok(())
}

fn handle_diff(args: &DiffArgs) -> Result<()> {
    let before = Snapshot::load_json(&args.before)
        .with_context(|| format!("failed to load before snapshot {}", args.before.display()))?;
    let after = Snapshot::load_json(&args.after)
        .with_context(|| format!("failed to load after snapshot {}", args.after.display()))?;

    let raw_diff = compute_diff(
        &before,
        &after,
        DiffOptions {
            include_service_state: args.include_service_state,
            include_folder_mtimes: args.include_folder_mtimes,
        },
    );
    let diff = if args.redact {
        crate::redact::redact_diff(&raw_diff)
    } else {
        raw_diff.clone()
    };

    let format: ReportFormat = args.format.into();
    let stdout_report = render_report(
        &diff,
        format,
        RenderOptions {
            color: should_use_color(args.no_color),
            show_empty_sections: args.show_empty,
        },
    )?;
    print!("{stdout_report}");

    if let Some(report_path) = &args.report {
        let plain_report = render_report(
            &diff,
            format,
            RenderOptions {
                color: false,
                show_empty_sections: args.show_empty,
            },
        )?;
        write_report_file(report_path, &plain_report)?;
        eprintln!(
            "[InstallDiff] Report saved to {}",
            safe_path_display(report_path)
        );
    }

    if let Some(diff_json_path) = &args.diff_json {
        diff.save_json(diff_json_path)?;
        eprintln!(
            "[InstallDiff] Diff JSON saved to {}",
            safe_path_display(diff_json_path)
        );
    }

    if let Some(undo_path) = &args.undo_reg {
        let encoding: RegEncoding = args.reg_encoding.into();
        let undo = generate_undo_reg(
            &raw_diff,
            RegExportOptions {
                encoding,
                include_comments: true,
            },
        );
        undo.write_to_file(undo_path, encoding)?;
        eprintln!(
            "[InstallDiff] Undo .reg exported to {} ({} key delete, {} key recreate, {} val delete, {} val restore)",
            safe_path_display(undo_path),
            undo.keys_to_delete,
            undo.keys_to_recreate,
            undo.values_to_delete,
            undo.values_to_restore,
        );
    }

    Ok(())
}

fn handle_export_undo(args: &ExportUndoArgs) -> Result<()> {
    let diff = if let Some(diff_path) = &args.diff {
        SnapshotDiff::load_json(diff_path)
            .with_context(|| format!("failed to load diff JSON {}", diff_path.display()))?
    } else if let (Some(before_path), Some(after_path)) = (&args.before, &args.after) {
        let before = Snapshot::load_json(before_path)
            .with_context(|| format!("failed to load before snapshot {}", before_path.display()))?;
        let after = Snapshot::load_json(after_path)
            .with_context(|| format!("failed to load after snapshot {}", after_path.display()))?;
        compute_diff(&before, &after, DiffOptions::default())
    } else {
        bail!(
            "provide either `--diff <DIFF.json>` or both `--before <BEFORE.json>` and `--after <AFTER.json>`"
        );
    };

    let encoding: RegEncoding = args.reg_encoding.into();
    let undo = generate_undo_reg(
        &diff,
        RegExportOptions {
            encoding,
            include_comments: !args.no_comments,
        },
    );
    undo.write_to_file(&args.output, encoding)?;
    eprintln!(
        "[InstallDiff] Undo .reg exported to {} ({} key delete, {} key recreate, {} val delete, {} val restore)",
        safe_path_display(&args.output),
        undo.keys_to_delete,
        undo.keys_to_recreate,
        undo.values_to_delete,
        undo.values_to_restore,
    );
    Ok(())
}

fn handle_inspect(args: &InspectArgs) -> Result<()> {
    let raw_snapshot = Snapshot::load_json(&args.snapshot)
        .with_context(|| format!("failed to load snapshot {}", args.snapshot.display()))?;
    let snapshot = if args.redact {
        crate::redact::redact_snapshot(&raw_snapshot)
    } else {
        raw_snapshot
    };
    print!(
        "{}",
        render_snapshot_summary(&snapshot, should_use_color(args.no_color))
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_watch_passthrough_installer_flags_verbatim() {
        let cli = Cli::try_parse_from([
            "installdiff",
            "watch",
            "--only",
            "programs,registry",
            "--reg-path",
            r"HKCU\SOFTWARE\Acme@6",
            "--only-custom-reg",
            "--wait-after",
            "5",
            "--",
            "setup.exe",
            "/S",
            "--silent",
            "-D=C:\\MyApp",
        ])
        .unwrap();

        let Commands::Watch(args) = cli.command else {
            panic!("expected watch subcommand");
        };
        assert_eq!(args.wait_after, 5);
        assert_eq!(
            args.installer,
            vec!["setup.exe", "/S", "--silent", "-D=C:\\MyApp"]
        );

        let cfg = args.collection.into_config().unwrap();
        assert!(cfg.has_scope(Scope::Programs));
        assert!(cfg.has_scope(Scope::Registry));
        assert!(!cfg.has_scope(Scope::Hosts));
        assert_eq!(cfg.registry_targets.len(), 1);
        assert_eq!(cfg.registry_targets[0].max_depth, 6);
    }

    #[test]
    fn parses_registry_cap_and_preset_flags() {
        let cli = Cli::try_parse_from([
            "installdiff",
            "snapshot",
            "-o",
            "snap.json",
            "--max-reg-keys",
            "1234",
            "--max-value-bytes",
            "65536",
            "--include-services-reg",
            "--include-classes",
            "--only-custom-reg",
        ])
        .unwrap();

        let Commands::Snapshot(args) = cli.command else {
            panic!("expected snapshot subcommand");
        };
        let cfg = args.collection.into_config().unwrap();
        assert_eq!(cfg.max_reg_keys, 1234);
        assert_eq!(cfg.max_value_bytes, 65536);
        let paths: Vec<String> = cfg
            .registry_targets
            .iter()
            .map(RegistryWatchTarget::full_path)
            .collect();
        assert!(
            paths.contains(&r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services".to_string())
        );
        assert!(paths.contains(&r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes".to_string()));
    }

    #[test]
    fn parses_html_format_out_aliases_and_export_reg_alias() {
        let diff_cli = Cli::try_parse_from([
            "installdiff",
            "diff",
            "b.json",
            "a.json",
            "--format",
            "html",
            "--out",
            "report.html",
            "--redact",
        ])
        .unwrap();
        let Commands::Diff(diff_args) = diff_cli.command else {
            panic!("expected diff subcommand");
        };
        assert_eq!(ReportFormat::from(diff_args.format), ReportFormat::Html);
        assert_eq!(diff_args.report, Some(PathBuf::from("report.html")));
        assert!(diff_args.redact);

        let reg_cli = Cli::try_parse_from([
            "installdiff",
            "export-reg",
            "--diff",
            "d.json",
            "--out",
            "undo.reg",
        ])
        .unwrap();
        let Commands::ExportUndo(reg_args) = reg_cli.command else {
            panic!("expected export-undo subcommand");
        };
        assert_eq!(reg_args.output, PathBuf::from("undo.reg"));

        assert!(
            Cli::try_parse_from([
                "installdiff",
                "watch",
                "--no-save",
                "--out",
                "dir",
                "--",
                "setup.exe",
            ])
            .is_err(),
            "--no-save must conflict with --out/--out-dir"
        );
    }
}
