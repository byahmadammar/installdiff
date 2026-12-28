use std::fs;
use std::path::{Path, PathBuf};

use installdiff::collectors::SystemCollector;
use installdiff::config::{CollectionConfig, FolderWatchTarget};
use installdiff::diff::DiffOptions;
use installdiff::error::Result;
use installdiff::model::{
    CollectionWarning, EntryScope, EnvSnapshot, EnvVar, InstalledProgram, ProgramScope, RegValue,
    RegistryKeySnapshot, RegistrySnapshot, ScheduledTask, ServiceKind, ServiceStartType, Snapshot,
    StartupEntry, StartupKind, TaskAction, WindowsService,
};
use installdiff::reg_export::{RegEncoding, RegExportOptions};
use installdiff::report::{RenderOptions, ReportFormat};
use installdiff::watch::{WatchOptions, run_watch};
use tempfile::TempDir;

/// Test double backed by real temp filesystem/hosts plus a marker file mutated by the child process.
struct SimulatedInstallerCollector {
    marker_file: PathBuf,
}

impl SimulatedInstallerCollector {
    fn is_installed(&self) -> bool {
        self.marker_file.exists()
    }
}

impl SystemCollector for SimulatedInstallerCollector {
    fn collect_programs(
        &self,
        _config: &CollectionConfig,
        _warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<InstalledProgram>> {
        if self.is_installed() {
            Ok(vec![InstalledProgram {
                id: r"HKLM64\DemoInstallerApp".to_string(),
                scope: ProgramScope::Machine64,
                registry_key: r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DemoInstallerApp".to_string(),
                display_name: "Demo Installer App".to_string(),
                display_version: Some("1.0.0".to_string()),
                publisher: Some("DemoSoft".to_string()),
                install_location: Some(r"C:\Program Files\DemoApp".to_string()),
                uninstall_string: None,
                quiet_uninstall_string: None,
                install_date: None,
                estimated_size_kb: Some(4096),
                system_component: false,
            }])
        } else {
            Ok(Vec::new())
        }
    }

    fn collect_services(
        &self,
        _config: &CollectionConfig,
        _warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<WindowsService>> {
        if self.is_installed() {
            Ok(vec![WindowsService {
                name: "DemoUpdaterSvc".to_string(),
                display_name: Some("Demo Updater".to_string()),
                binary_path: Some(r"C:\Program Files\DemoApp\svc.exe".to_string()),
                service_dll: None,
                failure_command: None,
                start_type: ServiceStartType::Auto,
                kind: ServiceKind::Win32OwnProcess,
                account: Some("LocalSystem".to_string()),
                description: None,
                state: None,
            }])
        } else {
            Ok(Vec::new())
        }
    }

    fn collect_scheduled_tasks(
        &self,
        _config: &CollectionConfig,
        _warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<ScheduledTask>> {
        if self.is_installed() {
            Ok(vec![ScheduledTask {
                path: r"\DemoSoft\CheckUpdate".to_string(),
                enabled: true,
                author: Some("DemoSoft".to_string()),
                description: None,
                user_id: None,
                run_level: None,
                triggers: vec!["LogonTrigger".to_string()],
                actions: vec![TaskAction::Exec {
                    command: r"C:\Program Files\DemoApp\update.exe".to_string(),
                    arguments: None,
                    working_directory: None,
                }],
            }])
        } else {
            Ok(Vec::new())
        }
    }

    fn collect_startup_entries(
        &self,
        _config: &CollectionConfig,
        _warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<StartupEntry>> {
        if self.is_installed() {
            Ok(vec![StartupEntry {
                id: r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run::DemoApp"
                    .to_string(),
                name: "DemoApp".to_string(),
                command: r"C:\Program Files\DemoApp\tray.exe".to_string(),
                location: r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
                    .to_string(),
                kind: StartupKind::RegistryRun,
                scope: EntryScope::User,
            }])
        } else {
            Ok(Vec::new())
        }
    }

    fn collect_registry(
        &self,
        _config: &CollectionConfig,
        _warnings: &mut Vec<CollectionWarning>,
    ) -> Result<RegistrySnapshot> {
        let mut snap = RegistrySnapshot::default();
        let mut run_key =
            RegistryKeySnapshot::new(r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
                .with_value("Existing", RegValue::Sz("keep.exe".to_string()));

        if self.is_installed() {
            run_key.values.insert(
                "DemoApp".to_string(),
                RegValue::Sz(r"C:\Program Files\DemoApp\tray.exe".to_string()),
            );
            snap.insert_key(
                RegistryKeySnapshot::new(r"HKLM\SOFTWARE\DemoApp")
                    .with_value("Installed", RegValue::Dword(1)),
            );
        }
        snap.insert_key(run_key);
        Ok(snap)
    }

    fn collect_env(
        &self,
        _config: &CollectionConfig,
        _warnings: &mut Vec<CollectionWarning>,
    ) -> Result<EnvSnapshot> {
        let mut env = EnvSnapshot::default();
        let path_val = if self.is_installed() {
            r"C:\Windows\System32;C:\Program Files\DemoApp\bin"
        } else {
            r"C:\Windows\System32"
        };
        env.machine.insert(
            "Path".to_string(),
            EnvVar {
                name: "Path".to_string(),
                value: path_val.to_string(),
                expandable: true,
                scope: EntryScope::Machine,
            },
        );
        Ok(env)
    }
}

fn shell_command(tmp_dir: &Path, script: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        let batch = tmp_dir.join("simulated_installer.cmd");
        fs::write(&batch, format!("@echo off\r\n{script}\r\n")).unwrap();
        vec![
            "cmd.exe".to_string(),
            "/C".to_string(),
            batch.to_string_lossy().into_owned(),
        ]
    }
    #[cfg(not(windows))]
    {
        let _ = tmp_dir;
        vec!["sh".to_string(), "-c".to_string(), script.to_string()]
    }
}

#[test]
fn watch_executes_installer_captures_all_domains_and_writes_bundle() {
    let tmp = TempDir::new().unwrap();
    let prog_files = tmp.path().join("ProgramFiles");
    let hosts_file = tmp.path().join("hosts");
    let marker = tmp.path().join("installed.flag");
    let out_dir = tmp.path().join("output-bundle");

    fs::create_dir_all(&prog_files).unwrap();
    fs::write(&hosts_file, "127.0.0.1 localhost\n").unwrap();

    let new_dir = prog_files.join("DemoApp");
    #[cfg(windows)]
    let script = format!(
        "mkdir \"{}\" || exit /b 1\r\n(echo 127.0.0.1 demo.local)>>\"{}\" || exit /b 1\r\ntype nul > \"{}\" || exit /b 1",
        new_dir.display(),
        hosts_file.display(),
        marker.display()
    );
    #[cfg(not(windows))]
    let script = format!(
        "mkdir -p '{}' && printf '127.0.0.1 demo.local\\n' >> '{}' && touch '{}'",
        new_dir.display(),
        hosts_file.display(),
        marker.display()
    );

    let mut collection = CollectionConfig {
        hosts_path: Some(hosts_file.clone()),
        replace_default_folders: true,
        ..CollectionConfig::default()
    };
    collection
        .extra_folders
        .push(FolderWatchTarget::new("Program Files", &prog_files));

    let collector = SimulatedInstallerCollector {
        marker_file: marker,
    };

    let options = WatchOptions {
        command: shell_command(tmp.path(), &script),
        collection,
        diff_options: DiffOptions::default(),
        reg_options: RegExportOptions {
            encoding: RegEncoding::Utf8,
            include_comments: true,
        },
        report_format: ReportFormat::Markdown,
        render_options: RenderOptions::default(),
        out_dir: Some(out_dir.clone()),
        report_path: None,
        undo_reg_path: None,
        save_snapshots: true,
        no_save: false,
        redact: false,
        wait_after_secs: 0,
        pause_after_exit: false,
    };

    let outcome = run_watch(&collector, &options).unwrap();
    assert_eq!(outcome.diff.installer_exit_code, Some(0));
    assert_eq!(outcome.diff.programs.added.len(), 1);
    assert_eq!(outcome.diff.services.added.len(), 1);
    assert_eq!(outcome.diff.scheduled_tasks.added.len(), 1);
    assert_eq!(outcome.diff.startup_entries.added.len(), 1);
    assert_eq!(outcome.diff.registry.added_keys.len(), 1);
    assert_eq!(outcome.diff.registry.modified_keys.len(), 1);
    assert_eq!(
        outcome.diff.env.machine.path.added,
        vec![r"C:\Program Files\DemoApp\bin"]
    );
    assert_eq!(
        outcome.diff.hosts.as_ref().unwrap().added_mappings[0].hostname,
        "demo.local"
    );
    assert_eq!(outcome.diff.folders[0].added[0].name, "DemoApp");

    // Verify all output artifacts were written and are valid
    assert!(out_dir.join("before.json").is_file());
    assert!(out_dir.join("after.json").is_file());
    assert!(out_dir.join("diff.json").is_file());
    assert!(out_dir.join("report.md").is_file());
    assert!(out_dir.join("undo.reg").is_file());

    let loaded_after = Snapshot::load_json(&out_dir.join("after.json")).unwrap();
    assert_eq!(loaded_after.programs.len(), 1);
    assert_ne!(loaded_after.metadata.registry_targets.len(), 0);
    assert_ne!(loaded_after.metadata.registry_excludes.len(), 0);

    let undo_text = fs::read_to_string(out_dir.join("undo.reg")).unwrap();
    assert!(undo_text.contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\DemoApp]"));
    assert!(undo_text.contains("\"DemoApp\"=-"));
}

#[test]
fn watch_still_captures_partial_changes_when_installer_exits_nonzero() {
    let tmp = TempDir::new().unwrap();
    let prog_files = tmp.path().join("ProgramFiles");
    let hosts_file = tmp.path().join("hosts");
    let marker = tmp.path().join("installed.flag");

    fs::create_dir_all(&prog_files).unwrap();
    fs::write(&hosts_file, "127.0.0.1 localhost\n").unwrap();

    // Installer creates marker (partial side-effects) then exits with non-zero code 7
    #[cfg(windows)]
    let script = format!("type nul > \"{}\"\r\nexit /b 7", marker.display());
    #[cfg(not(windows))]
    let script = format!("touch '{}' && exit 7", marker.display());

    let mut collection = CollectionConfig {
        hosts_path: Some(hosts_file),
        replace_default_folders: true,
        ..CollectionConfig::default()
    };
    collection
        .extra_folders
        .push(FolderWatchTarget::new("Program Files", &prog_files));

    let collector = SimulatedInstallerCollector {
        marker_file: marker,
    };

    let options = WatchOptions {
        command: shell_command(tmp.path(), &script),
        collection,
        diff_options: DiffOptions::default(),
        reg_options: RegExportOptions::default(),
        report_format: ReportFormat::Text,
        render_options: RenderOptions::default(),
        out_dir: None,
        report_path: None,
        undo_reg_path: None,
        save_snapshots: false,
        no_save: true,
        redact: false,
        wait_after_secs: 0,
        pause_after_exit: false,
    };

    let outcome = run_watch(&collector, &options).unwrap();
    assert_eq!(outcome.diff.installer_exit_code, Some(7));
    assert!(outcome.diff.summary.has_changes());
    assert!(outcome.rendered_report.contains("Exit Code: 7"));
    // --no-save must not write any artifacts
    assert!(outcome.artifacts.out_dir.is_none());
    assert!(outcome.artifacts.undo_reg.is_none());
    assert!(outcome.artifacts.report.is_none());
}

#[test]
fn watch_persists_before_snapshot_before_launching_installer_and_survives_after_failure() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailSecondCollector {
        calls: AtomicUsize,
    }

    impl SystemCollector for FailSecondCollector {
        fn collect_programs(
            &self,
            _config: &CollectionConfig,
            _warnings: &mut Vec<CollectionWarning>,
        ) -> installdiff::error::Result<Vec<InstalledProgram>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(Vec::new())
            } else {
                Err(installdiff::error::InstallDiffError::Collector {
                    collector: "test".to_string(),
                    message: "simulated after-snapshot failure".to_string(),
                })
            }
        }

        fn collect_services(
            &self,
            _config: &CollectionConfig,
            _warnings: &mut Vec<CollectionWarning>,
        ) -> installdiff::error::Result<Vec<WindowsService>> {
            Ok(Vec::new())
        }

        fn collect_scheduled_tasks(
            &self,
            _config: &CollectionConfig,
            _warnings: &mut Vec<CollectionWarning>,
        ) -> installdiff::error::Result<Vec<ScheduledTask>> {
            Ok(Vec::new())
        }

        fn collect_startup_entries(
            &self,
            _config: &CollectionConfig,
            _warnings: &mut Vec<CollectionWarning>,
        ) -> installdiff::error::Result<Vec<StartupEntry>> {
            Ok(Vec::new())
        }

        fn collect_registry(
            &self,
            _config: &CollectionConfig,
            _warnings: &mut Vec<CollectionWarning>,
        ) -> installdiff::error::Result<RegistrySnapshot> {
            Ok(RegistrySnapshot::default())
        }

        fn collect_env(
            &self,
            _config: &CollectionConfig,
            _warnings: &mut Vec<CollectionWarning>,
        ) -> installdiff::error::Result<EnvSnapshot> {
            Ok(EnvSnapshot::default())
        }
    }

    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("run_bundle");
    let before_json = out_dir.join("before.json");
    let saw_before_flag = tmp.path().join("installer_saw_before.flag");

    // Installer checks that before.json ALREADY exists on disk while the installer runs!
    #[cfg(unix)]
    let script = format!(
        "test -f '{}' && touch '{}'",
        before_json.display(),
        saw_before_flag.display()
    );
    #[cfg(windows)]
    let script = format!(
        "if exist \"{}\" echo ok > \"{}\"",
        before_json.display(),
        saw_before_flag.display()
    );

    let collector = FailSecondCollector {
        calls: AtomicUsize::new(0),
    };
    let options = WatchOptions {
        command: shell_command(tmp.path(), &script),
        collection: CollectionConfig::default(),
        diff_options: DiffOptions::default(),
        reg_options: RegExportOptions::default(),
        report_format: ReportFormat::Text,
        render_options: RenderOptions::default(),
        out_dir: Some(out_dir.clone()),
        report_path: None,
        undo_reg_path: None,
        save_snapshots: true,
        no_save: false,
        redact: false,
        wait_after_secs: 0,
        pause_after_exit: false,
    };

    let err = run_watch(&collector, &options).expect_err("after-snapshot error should surface");
    assert!(matches!(
        err,
        installdiff::error::InstallDiffError::Collector { .. }
    ));
    assert!(
        saw_before_flag.is_file(),
        "before.json must already be persisted on disk before installer launches"
    );
    assert!(
        before_json.is_file(),
        "before.json must remain safely on disk for manual recovery after failure"
    );
    let loaded = Snapshot::load_json(&before_json).expect("before.json must be valid JSON");
    assert_eq!(loaded.metadata.label.as_deref(), Some("before"));
}

#[test]
fn redact_scrubs_sensitive_env_vars_duplicated_env_registry_keys_paths_and_undo_comments() {
    use installdiff::diff::compute_diff;
    use installdiff::model::{
        EntryScope, EnvVar, RegValue, RegistryKeySnapshot, ScheduledTask, Snapshot, TaskAction,
    };
    use installdiff::redact::{redact_diff, redact_snapshot};
    use installdiff::reg_export::generate_undo_reg;

    let tmp = TempDir::new().unwrap();
    let mut before = Snapshot::default();
    before.metadata.hostname = "SYNTH-DEV-BOX".to_string();

    let mut after = before.clone();
    after.env.user.insert(
        "GITHUB_TOKEN".to_string(),
        EnvVar {
            name: "GITHUB_TOKEN".to_string(),
            value: "ghp_synthetic1234567890abcdef".to_string(),
            expandable: false,
            scope: EntryScope::User,
        },
    );
    after.env.user.insert(
        "PATH".to_string(),
        EnvVar {
            name: "PATH".to_string(),
            value: r"C:\Users\synthetic.dev\bin;C:\Tools".to_string(),
            expandable: true,
            scope: EntryScope::User,
        },
    );
    // Duplicate secret under HKCU\Environment in registry scope
    let mut env_key = RegistryKeySnapshot::new(r"HKEY_CURRENT_USER\Environment");
    env_key.values.insert(
        "GITHUB_TOKEN".to_string(),
        RegValue::Sz("ghp_synthetic1234567890abcdef".to_string()),
    );
    env_key.values.insert(
        "OPENAI_API_KEY".to_string(),
        RegValue::ExpandSz("sk-proj-synthetic9876543210".to_string()),
    );
    after.registry.keys.insert(env_key.path.clone(), env_key);
    after.scheduled_tasks.push(ScheduledTask {
        path: r"\SyntheticTask".to_string(),
        enabled: true,
        author: Some(r"CORP\synthetic.dev".to_string()),
        description: None,
        user_id: Some(r"CORP\synthetic.dev".to_string()),
        run_level: None,
        triggers: vec![],
        actions: vec![TaskAction::Exec {
            command: r"C:\Users\synthetic.dev\updater.exe".to_string(),
            arguments: Some("--token synth_task_tok_99".to_string()),
            working_directory: Some(r"C:\Users\synthetic.dev".to_string()),
        }],
    });

    let mut raw_diff = compute_diff(&before, &after, DiffOptions::default());
    raw_diff.installer_command = Some(
        r"setup.exe /S /PASSWORD=SynthPass99 --api-key=synth_cli_key_88 -D=C:\Users\synthetic.dev\App"
            .to_string(),
    );

    // 1. undo.reg comment automatically sanitizes CLI secrets even when generated from raw_diff.
    let undo = generate_undo_reg(
        &raw_diff,
        RegExportOptions {
            encoding: RegEncoding::Utf8,
            include_comments: true,
        },
    );
    assert!(!undo.content.contains("SynthPass99"));
    assert!(!undo.content.contains("synth_cli_key_88"));
    assert!(undo.content.contains("/PASSWORD=<REDACTED>"));

    // 2. Redacted snapshot and diff contain zero secret values, usernames, or hostname.
    let red_snap = redact_snapshot(&after);
    let snap_path = tmp.path().join("redacted-snap.json");
    red_snap.save_json(&snap_path).unwrap();

    let red_diff = redact_diff(&raw_diff);
    let diff_path = tmp.path().join("redacted-diff.json");
    red_diff.save_json(&diff_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&snap_path, &diff_path] {
            let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "saved JSON must be owner-only (0600)");
        }
    }

    let snap_json = fs::read_to_string(&snap_path).unwrap();
    let diff_json = fs::read_to_string(&diff_path).unwrap();
    for blob in [&snap_json, &diff_json] {
        assert!(!blob.contains("SYNTH-DEV-BOX"));
        assert!(!blob.contains("synthetic.dev"));
        assert!(!blob.contains("ghp_synthetic1234567890abcdef"));
        assert!(!blob.contains("sk-proj-synthetic9876543210"));
        assert!(!blob.contains("synth_task_tok_99"));
    }
    assert!(!diff_json.contains("SynthPass99"));
    assert!(!diff_json.contains("synth_cli_key_88"));
}
