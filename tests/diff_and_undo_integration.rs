use std::collections::BTreeMap;

use chrono::{TimeZone, Utc};
use installdiff::diff::{DiffOptions, RegistryValueChange, SnapshotDiff, compute_diff};
use installdiff::model::{
    EntryScope, EnvSnapshot, EnvVar, FolderEntry, FolderEntryKind, FolderSnapshot, HostsSnapshot,
    InstalledProgram, ProgramScope, RegValue, RegistryKeySnapshot, RegistrySnapshot, ScheduledTask,
    ServiceKind, ServiceStartType, ServiceState, Snapshot, StartupEntry, StartupKind, TaskAction,
    WindowsService,
};
use installdiff::reg_export::{RegEncoding, RegExportOptions, generate_undo_reg};
use installdiff::report::{RenderOptions, ReportFormat, render_report};
use tempfile::TempDir;

fn build_before_and_after_snapshots() -> (Snapshot, Snapshot) {
    let mut before = Snapshot::default();
    let mut after = Snapshot::default();

    // 1. Installed Programs (added, removed, upgraded)
    before.programs.push(InstalledProgram {
        id: r"HKLM64\OldTool".to_string(),
        scope: ProgramScope::Machine64,
        registry_key:
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OldTool"
                .to_string(),
        display_name: "OldTool".to_string(),
        display_version: Some("1.0.0".to_string()),
        publisher: Some("LegacyCo".to_string()),
        install_location: Some(r"C:\Program Files\OldTool".to_string()),
        uninstall_string: Some(r"C:\Program Files\OldTool\uninstall.exe".to_string()),
        quiet_uninstall_string: None,
        install_date: Some("20250101".to_string()),
        estimated_size_kb: Some(12000),
        system_component: false,
    });
    before.programs.push(InstalledProgram {
        id: r"HKLM64\SharedRuntime".to_string(),
        scope: ProgramScope::Machine64,
        registry_key:
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SharedRuntime"
                .to_string(),
        display_name: "SharedRuntime".to_string(),
        display_version: Some("2.0.0".to_string()),
        publisher: Some("Acme".to_string()),
        install_location: Some(r"C:\Program Files\SharedRuntime".to_string()),
        uninstall_string: None,
        quiet_uninstall_string: None,
        install_date: None,
        estimated_size_kb: None,
        system_component: false,
    });
    after.programs.push(InstalledProgram {
        id: r"HKLM64\SharedRuntime".to_string(),
        scope: ProgramScope::Machine64,
        registry_key:
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SharedRuntime"
                .to_string(),
        display_name: "SharedRuntime".to_string(),
        display_version: Some("2.1.0".to_string()),
        publisher: Some("Acme".to_string()),
        install_location: Some(r"C:\Program Files\SharedRuntime".to_string()),
        uninstall_string: None,
        quiet_uninstall_string: None,
        install_date: None,
        estimated_size_kb: None,
        system_component: false,
    });
    after.programs.push(InstalledProgram {
        id: r"HKLM64\AcmeSuite".to_string(),
        scope: ProgramScope::Machine64,
        registry_key:
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeSuite"
                .to_string(),
        display_name: "Acme Suite".to_string(),
        display_version: Some("3.4.5".to_string()),
        publisher: Some("Acme Corp".to_string()),
        install_location: Some(r"C:\Program Files\Acme Suite".to_string()),
        uninstall_string: Some(r#""C:\Program Files\Acme Suite\unins000.exe""#.to_string()),
        quiet_uninstall_string: None,
        install_date: Some("20261225".to_string()),
        estimated_size_kb: Some(45000),
        system_component: false,
    });

    // 2. Services (added, modified start_type, plus noisy runtime-only state change)
    before.services.push(WindowsService {
        name: "BITS".to_string(),
        display_name: Some("Background Intelligent Transfer Service".to_string()),
        binary_path: Some(r"C:\Windows\System32\svchost.exe -k netsvcs".to_string()),
        service_dll: None,
        failure_command: None,
        start_type: ServiceStartType::AutoDelayed,
        kind: ServiceKind::Win32ShareProcess,
        account: Some("LocalSystem".to_string()),
        description: None,
        state: Some(ServiceState::Running),
    });
    after.services.push(WindowsService {
        name: "BITS".to_string(),
        display_name: Some("Background Intelligent Transfer Service".to_string()),
        binary_path: Some(r"C:\Windows\System32\svchost.exe -k netsvcs".to_string()),
        service_dll: None,
        failure_command: None,
        start_type: ServiceStartType::AutoDelayed,
        kind: ServiceKind::Win32ShareProcess,
        account: Some("LocalSystem".to_string()),
        description: None,
        state: Some(ServiceState::Stopped), // Transient runtime change only!
    });
    before.services.push(WindowsService {
        name: "AcmeHelper".to_string(),
        display_name: Some("Acme Helper".to_string()),
        binary_path: Some(r"C:\Program Files\Acme\helper.exe".to_string()),
        service_dll: None,
        failure_command: None,
        start_type: ServiceStartType::Demand,
        kind: ServiceKind::Win32OwnProcess,
        account: Some("LocalSystem".to_string()),
        description: None,
        state: Some(ServiceState::Stopped),
    });
    after.services.push(WindowsService {
        name: "AcmeHelper".to_string(),
        display_name: Some("Acme Helper".to_string()),
        binary_path: Some(r"C:\Program Files\Acme\helper.exe".to_string()),
        service_dll: None,
        failure_command: None,
        start_type: ServiceStartType::Auto,
        kind: ServiceKind::Win32OwnProcess,
        account: Some("LocalSystem".to_string()),
        description: None,
        state: Some(ServiceState::Running),
    });
    after.services.push(WindowsService {
        name: "AcmeTelemetrySvc".to_string(),
        display_name: Some("Acme Telemetry".to_string()),
        binary_path: Some(r"C:\Program Files\Acme Suite\telemetry.exe".to_string()),
        service_dll: None,
        failure_command: None,
        start_type: ServiceStartType::Auto,
        kind: ServiceKind::Win32OwnProcess,
        account: Some("LocalSystem".to_string()),
        description: Some("Collects diagnostics".to_string()),
        state: Some(ServiceState::Running),
    });

    // 3. Scheduled Tasks
    after.scheduled_tasks.push(ScheduledTask {
        path: r"\Acme\DailyUpdate".to_string(),
        enabled: true,
        author: Some("Acme Corp".to_string()),
        description: Some("Auto updater".to_string()),
        user_id: Some("S-1-5-18".to_string()),
        run_level: Some("HighestAvailable".to_string()),
        triggers: vec!["CalendarTrigger".to_string()],
        actions: vec![TaskAction::Exec {
            command: r"C:\Program Files\Acme Suite\updater.exe".to_string(),
            arguments: Some("--silent".to_string()),
            working_directory: None,
        }],
    });

    // 4. Startup Entries
    after.startup_entries.push(StartupEntry {
        id: r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run::AcmeTray"
            .to_string(),
        name: "AcmeTray".to_string(),
        command: r#""C:\Program Files\Acme Suite\tray.exe" --minimized"#.to_string(),
        location: r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
        kind: StartupKind::RegistryRun,
        scope: EntryScope::User,
    });

    // 5. Registry (added parent + child to verify ancestor collapse, removed parent + child to verify parent-first order, modified existing key with all types)
    let mut reg_before = RegistrySnapshot::default();
    let mut reg_after = RegistrySnapshot::default();

    // Existing key modified across value types (plus case-insensitive key match!)
    reg_before.insert_key(
        RegistryKeySnapshot::new(r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
            .with_value("", RegValue::Sz("default-before".to_string()))
            .with_value("KeepMe", RegValue::Sz("unchanged".to_string()))
            .with_value("RemovedVal", RegValue::Dword(42))
            .with_value(
                "ChangedPath",
                RegValue::ExpandSz(r"%USERPROFILE%\old".to_string()),
            )
            .with_value("ChangedQword", RegValue::Qword(0x0102_0304_0506_0708))
            .with_value(
                "ChangedMulti",
                RegValue::MultiSz(vec!["one".into(), "two".into()]),
            )
            .with_value("ChangedBin", RegValue::Binary((0u8..48u8).collect()))
            .with_value("Multiline", RegValue::Sz("line1\r\nline2".to_string()))
            .with_value(
                r#"Quote"And\Slash"#,
                RegValue::Sz(r#"C:\Apps\"Quoted"\run.exe"#.to_string()),
            ),
    );
    reg_after.insert_key(
        // Intentionally different casing `Software` vs `SOFTWARE` to test Windows case-insensitivity
        RegistryKeySnapshot::new(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run")
            .with_value("", RegValue::Sz("default-after".to_string()))
            .with_value("KeepMe", RegValue::Sz("unchanged".to_string()))
            .with_value(
                "AcmeTray",
                RegValue::Sz(r#""C:\Program Files\Acme Suite\tray.exe" --minimized"#.to_string()),
            )
            .with_value(
                "ChangedPath",
                RegValue::ExpandSz(r"%USERPROFILE%\new".to_string()),
            )
            .with_value("ChangedQword", RegValue::Qword(999))
            .with_value("ChangedMulti", RegValue::MultiSz(vec!["three".into()]))
            .with_value("ChangedBin", RegValue::Binary(vec![0xff]))
            .with_value("Multiline", RegValue::Sz("single".to_string()))
            .with_value(r#"Quote"And\Slash"#, RegValue::Sz("plain".to_string())),
    );

    // Added parent + nested child key (undo .reg must emit ONLY [-HKEY_LOCAL_MACHINE\SOFTWARE\AcmeSuite])
    reg_after.insert_key(
        RegistryKeySnapshot::new(r"HKLM\SOFTWARE\AcmeSuite").with_value(
            "InstallDir",
            RegValue::Sz(r"C:\Program Files\Acme Suite".to_string()),
        ),
    );
    reg_after.insert_key(
        RegistryKeySnapshot::new(r"HKLM\SOFTWARE\AcmeSuite\Plugins")
            .with_value("Enabled", RegValue::Dword(1)),
    );

    // Removed nested key + parent key (undo .reg must recreate parent BEFORE child)
    reg_before.insert_key(
        RegistryKeySnapshot::new(r"HKLM\SOFTWARE\LegacyApp\SubConfig")
            .with_value("ArabicLabel", RegValue::Sz("إعداد قديم".to_string())),
    );
    reg_before.insert_key(
        RegistryKeySnapshot::new(r"HKLM\SOFTWARE\LegacyApp")
            .with_value("Version", RegValue::Sz("1.0".to_string())),
    );

    before.registry = reg_before;
    after.registry = reg_after;

    // 6. Environment & PATH
    let mut env_before = EnvSnapshot::default();
    let mut env_after = EnvSnapshot::default();
    env_before.machine.insert(
        "Path".to_string(),
        EnvVar {
            name: "Path".to_string(),
            value: r"C:\Windows\System32;C:\Program Files\OldTool\bin".to_string(),
            expandable: true,
            scope: EntryScope::Machine,
        },
    );
    env_after.machine.insert(
        "PATH".to_string(),
        EnvVar {
            name: "PATH".to_string(),
            value: r"C:\Windows\System32;C:\Program Files\Acme Suite\bin".to_string(),
            expandable: true,
            scope: EntryScope::Machine,
        },
    );
    env_after.user.insert(
        "ACME_HOME".to_string(),
        EnvVar {
            name: "ACME_HOME".to_string(),
            value: r"C:\Program Files\Acme Suite".to_string(),
            expandable: false,
            scope: EntryScope::User,
        },
    );
    before.env = env_before;
    after.env = env_after;

    // 7. Hosts file
    before.hosts = Some(HostsSnapshot::from_content(
        r"C:\Windows\System32\drivers\etc\hosts",
        "127.0.0.1 localhost\r\n10.0.0.1 api.acme.local\r\n",
    ));
    after.hosts = Some(HostsSnapshot::from_content(
        r"C:\Windows\System32\drivers\etc\hosts",
        "127.0.0.1 localhost\r\n127.0.0.1 api.acme.local\r\n0.0.0.0 telemetry.acme.local\r\n",
    ));

    // 8. Top-level folders (including noisy directory mtime change that should be ignored by default)
    let t1 = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let t2 = Utc.with_ymd_and_hms(2026, 12, 25, 12, 0, 0).unwrap();
    before.folders.push(FolderSnapshot {
        label: "Program Files".to_string(),
        root_path: r"C:\Program Files".to_string(),
        exists: true,
        entries: vec![
            FolderEntry {
                name: "Common Files".to_string(),
                kind: FolderEntryKind::Directory,
                size_bytes: None,
                modified_utc: Some(t1),
            },
            FolderEntry {
                name: "OldTool".to_string(),
                kind: FolderEntryKind::Directory,
                size_bytes: None,
                modified_utc: Some(t1),
            },
        ],
    });
    after.folders.push(FolderSnapshot {
        label: "Program Files".to_string(),
        root_path: r"C:\Program Files".to_string(),
        exists: true,
        entries: vec![
            FolderEntry {
                name: "Acme Suite".to_string(),
                kind: FolderEntryKind::Directory,
                size_bytes: None,
                modified_utc: Some(t2),
            },
            FolderEntry {
                name: "Common Files".to_string(),
                kind: FolderEntryKind::Directory,
                size_bytes: None,
                modified_utc: Some(t2), // mtime tick only
            },
        ],
    });

    (before, after)
}

#[test]
fn full_eight_domain_diff_and_noise_filtering() {
    let (before, after) = build_before_and_after_snapshots();
    let diff = compute_diff(&before, &after, DiffOptions::default());

    assert!(diff.summary.has_changes());
    // Programs: 1 added (AcmeSuite), 1 removed (OldTool), 1 modified (SharedRuntime)
    assert_eq!(diff.programs.added.len(), 1);
    assert_eq!(diff.programs.removed.len(), 1);
    assert_eq!(diff.programs.modified.len(), 1);

    // Services: BITS runtime-only change MUST be filtered by default!
    assert_eq!(diff.services.added.len(), 1);
    assert_eq!(diff.services.modified.len(), 1);
    assert_eq!(diff.services.modified[0].after.name, "AcmeHelper");

    // Re-running with include_service_state=true captures BITS transition too
    let diff_with_state = compute_diff(
        &before,
        &after,
        DiffOptions {
            include_service_state: true,
            include_folder_mtimes: true,
        },
    );
    assert_eq!(diff_with_state.services.modified.len(), 2);
    assert_eq!(diff_with_state.folders[0].modified.len(), 1);

    // Scheduled tasks & startup
    assert_eq!(diff.scheduled_tasks.added.len(), 1);
    assert_eq!(diff.startup_entries.added.len(), 1);

    // Registry: 2 added keys, 2 removed keys, 1 modified key (case-insensitively matched!)
    assert_eq!(diff.registry.added_keys.len(), 2);
    assert_eq!(diff.registry.removed_keys.len(), 2);
    assert_eq!(diff.registry.modified_keys.len(), 1);

    // Verify top-level added key collapse omits child `Plugins`
    let top_added = diff.registry.top_level_added_keys();
    assert_eq!(top_added.len(), 1);
    assert_eq!(top_added[0].path, r"HKEY_LOCAL_MACHINE\SOFTWARE\AcmeSuite");

    // Verify removed keys ordered parent before child
    let removed_ordered = diff.registry.removed_keys_parent_first();
    assert_eq!(
        removed_ordered[0].path,
        r"HKEY_LOCAL_MACHINE\SOFTWARE\LegacyApp"
    );
    assert_eq!(
        removed_ordered[1].path,
        r"HKEY_LOCAL_MACHINE\SOFTWARE\LegacyApp\SubConfig"
    );

    // Verify RegistryValueChange variants inside modified key
    let changes = &diff.registry.modified_keys[0].value_changes;
    assert!(
        changes
            .iter()
            .any(|c| matches!(c, RegistryValueChange::Added { name, .. } if name == "AcmeTray"))
    );
    assert!(
        changes.iter().any(
            |c| matches!(c, RegistryValueChange::Removed { name, .. } if name == "RemovedVal")
        )
    );
    assert!(
        changes
            .iter()
            .any(|c| matches!(c, RegistryValueChange::Modified { name, .. } if name.is_empty()))
    );
    // Unchanged `KeepMe` must NOT appear
    assert!(!changes.iter().any(|c| c.name() == "KeepMe"));

    // Environment & semantic PATH diff
    assert_eq!(
        diff.env.machine.path.added,
        vec![r"C:\Program Files\Acme Suite\bin"]
    );
    assert_eq!(
        diff.env.machine.path.removed,
        vec![r"C:\Program Files\OldTool\bin"]
    );
    assert_eq!(diff.env.user.added.len(), 1);
    assert_eq!(diff.env.user.added[0].name, "ACME_HOME");

    // Hosts file semantic diff
    let hosts = diff.hosts.as_ref().unwrap();
    assert_eq!(hosts.added_mappings.len(), 1);
    assert_eq!(hosts.added_mappings[0].hostname, "telemetry.acme.local");
    assert_eq!(hosts.modified_mappings.len(), 1);
    assert_eq!(hosts.modified_mappings[0].before_ip, "10.0.0.1");
    assert_eq!(hosts.modified_mappings[0].after_ip, "127.0.0.1");

    // Folders: Common Files mtime tick suppressed by default
    assert_eq!(diff.folders.len(), 1);
    assert_eq!(diff.folders[0].added.len(), 1);
    assert_eq!(diff.folders[0].added[0].name, "Acme Suite");
    assert_eq!(diff.folders[0].removed.len(), 1);
    assert_eq!(diff.folders[0].removed[0].name, "OldTool");
    assert_eq!(diff.folders[0].modified.len(), 0);
}

#[test]
fn undo_reg_export_format_escaping_wrapping_and_utf16le_encoding() {
    let (before, after) = build_before_and_after_snapshots();
    let diff = compute_diff(&before, &after, DiffOptions::default());

    let undo = generate_undo_reg(&diff, RegExportOptions::default());
    assert!(!undo.is_empty());
    assert_eq!(undo.keys_to_delete, 1); // Collapsed parent only!
    assert_eq!(undo.keys_to_recreate, 2);
    assert_eq!(undo.values_to_delete, 1); // AcmeTray added -> delete
    assert_eq!(undo.values_to_restore, 10); // 2 values in removed keys + 8 removed/modified values in Run

    // Exact Windows Registry Editor v5.00 header & CRLF line endings
    assert!(
        undo.content
            .starts_with("Windows Registry Editor Version 5.00\r\n\r\n")
    );
    assert!(
        !undo.content.replace("\r\n", "").contains('\n'),
        "every line ending in .reg must be CRLF"
    );

    // Ancestor collapse: parent deleted, redundant child omitted
    assert!(
        undo.content
            .contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\AcmeSuite]\r\n")
    );
    assert!(
        !undo
            .content
            .contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\AcmeSuite\\Plugins]")
    );

    // Parent recreated before child
    let parent_pos = undo
        .content
        .find("[HKEY_LOCAL_MACHINE\\SOFTWARE\\LegacyApp]\r\n")
        .unwrap();
    let child_pos = undo
        .content
        .find("[HKEY_LOCAL_MACHINE\\SOFTWARE\\LegacyApp\\SubConfig]\r\n")
        .unwrap();
    assert!(parent_pos < child_pos);

    // Added value is deleted with `=-`
    assert!(undo.content.contains("\"AcmeTray\"=-\r\n"));
    // Default value uses `@=...`
    assert!(undo.content.contains("@=\"default-before\"\r\n"));
    // DWORD uses lowercase 8-digit hex
    assert!(undo.content.contains("\"RemovedVal\"=dword:0000002a\r\n"));
    // EXPAND_SZ uses hex(2):
    assert!(undo.content.contains("\"ChangedPath\"=hex(2):"));
    // QWORD uses hex(b): little-endian bytes
    assert!(
        undo.content
            .contains("\"ChangedQword\"=hex(b):08,07,06,05,04,03,02,01\r\n")
    );
    // MULTI_SZ uses hex(7):
    assert!(undo.content.contains("\"ChangedMulti\"=hex(7):"));
    // Multiline REG_SZ safely falls back to hex(1):
    assert!(undo.content.contains("\"Multiline\"=hex(1):"));
    // Escaped quotes & backslashes in both key name and REG_SZ value
    assert!(
        undo.content
            .contains("\"Quote\\\"And\\\\Slash\"=\"C:\\\\Apps\\\\\\\"Quoted\\\"\\\\run.exe\"\r\n")
    );
    // Long binary value wraps cleanly with `,\r\n  ` and never trails with `\` at end of value
    assert!(undo.content.contains("\"ChangedBin\"=hex:"));
    assert!(undo.content.contains(",\\\r\n  "));

    // Verify UTF-16LE with BOM file write preserves Arabic text cleanly
    let tmp = TempDir::new().unwrap();
    let reg_path = tmp.path().join("undo.reg");
    undo.write_to_file(&reg_path, RegEncoding::Utf16Le).unwrap();
    let raw_bytes = std::fs::read(&reg_path).unwrap();
    assert!(raw_bytes.starts_with(&[0xFF, 0xFE]));
    let units: Vec<u16> = raw_bytes[2..]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let decoded = String::from_utf16(&units).unwrap();
    assert_eq!(decoded, undo.content);
    assert!(decoded.contains("\"ArabicLabel\"=\"إعداد قديم\""));
}

#[test]
fn report_renderers_produce_clean_text_markdown_and_roundtrip_json() {
    let (before, after) = build_before_and_after_snapshots();
    let diff = compute_diff(&before, &after, DiffOptions::default());

    let text = render_report(
        &diff,
        ReportFormat::Text,
        RenderOptions {
            color: false,
            show_empty_sections: false,
        },
    )
    .unwrap();
    assert!(text.contains("InstallDiff Report"));
    assert!(text.contains("Acme Suite (3.4.5)"));
    assert!(text.contains("AcmeTelemetrySvc"));
    assert!(text.contains(r"\Acme\DailyUpdate"));
    assert!(text.contains("AcmeTray"));
    assert!(text.contains(r"C:\Program Files\Acme Suite\bin"));
    assert!(text.contains("telemetry.acme.local"));
    assert!(!text.contains("\x1b["), "no ANSI escapes when color=false");

    let md = render_report(
        &diff,
        ReportFormat::Markdown,
        RenderOptions {
            color: false,
            show_empty_sections: false,
        },
    )
    .unwrap();
    assert!(md.contains("# InstallDiff Report"));
    assert!(md.contains("| Domain | Changes |"));
    assert!(md.contains("## Installed Programs"));
    assert!(md.contains("## Registry Changes"));
    assert!(md.contains("## Environment & PATH"));

    let json = render_report(&diff, ReportFormat::Json, RenderOptions::default()).unwrap();
    let parsed: SnapshotDiff = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.summary, diff.summary);
    assert_eq!(parsed.registry, diff.registry);

    // Verify empty diff produces clean no-changes message and empty undo .reg
    let empty_diff = compute_diff(&before, &before, DiffOptions::default());
    assert!(!empty_diff.summary.has_changes());
    let empty_text =
        render_report(&empty_diff, ReportFormat::Text, RenderOptions::default()).unwrap();
    assert!(empty_text.contains("No system changes detected."));
    let empty_undo = generate_undo_reg(&empty_diff, RegExportOptions::default());
    assert!(empty_undo.is_empty());
    assert!(empty_undo.content.contains("No registry changes detected"));
    let _ = BTreeMap::<String, String>::new();
}

#[test]
fn undo_reg_guards_against_scope_mismatch_unreadable_keys_multiline_cmd_and_embedded_nul() {
    use installdiff::config::Scope;
    use installdiff::model::CollectionWarning;
    use std::collections::BTreeSet;

    // 1. Scope mismatch: before omitted Registry, after captured Registry.
    let before_no_reg = Snapshot::empty(BTreeSet::from([Scope::Programs]), Some("before".into()));
    let mut after_with_reg = Snapshot::empty(
        BTreeSet::from([Scope::Programs, Scope::Registry]),
        Some("after".into()),
    );
    after_with_reg.registry.keys.insert(
        r"HKEY_LOCAL_MACHINE\SOFTWARE".to_string(),
        RegistryKeySnapshot {
            path: r"HKEY_LOCAL_MACHINE\SOFTWARE".to_string(),
            values: BTreeMap::new(),
        },
    );
    let scope_diff = compute_diff(&before_no_reg, &after_with_reg, DiffOptions::default());
    let scope_undo = generate_undo_reg(&scope_diff, RegExportOptions::default());
    assert_eq!(scope_undo.keys_to_delete, 0);
    assert!(
        !scope_undo
            .content
            .contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE]")
    );
    assert!(scope_undo.content.contains("SAFETY GUARD"));

    // 2. Key unreadable in BEFORE snapshot must not be deleted in undo .reg.
    let mut before_warn = Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("before".into()));
    before_warn.warnings.push(CollectionWarning {
        scope: Scope::Registry,
        target: r"HKEY_LOCAL_MACHINE\SOFTWARE\Protected".to_string(),
        message: "access denied".to_string(),
    });
    let mut after_seen = Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("after".into()));
    after_seen.registry.keys.insert(
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Protected".to_string(),
        RegistryKeySnapshot {
            path: r"HKEY_LOCAL_MACHINE\SOFTWARE\Protected".to_string(),
            values: BTreeMap::new(),
        },
    );
    after_seen.registry.keys.insert(
        r"HKEY_LOCAL_MACHINE\SOFTWARE\TrulyNew".to_string(),
        RegistryKeySnapshot {
            path: r"HKEY_LOCAL_MACHINE\SOFTWARE\TrulyNew".to_string(),
            values: BTreeMap::new(),
        },
    );
    let warn_diff = compute_diff(&before_warn, &after_seen, DiffOptions::default());
    let warn_undo = generate_undo_reg(&warn_diff, RegExportOptions::default());
    assert_eq!(warn_undo.keys_to_delete, 1);
    assert!(
        !warn_undo
            .content
            .contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Protected]")
    );
    assert!(
        warn_undo
            .content
            .contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\TrulyNew]")
    );

    // 3. Multiline installer_command must stay inside comment and preserve CRLF-only lines,
    //    and REG_SZ with embedded NUL must encode via hex(1): instead of raw NUL inside quotes.
    let mut before_nul = Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("before".into()));
    let mut before_vals = BTreeMap::new();
    before_vals.insert(
        "SplitVal".to_string(),
        RegValue::from_raw(1, &[b'a', 0, 0, 0, b'b', 0, 0, 0]),
    );
    before_nul.registry.keys.insert(
        r"HKEY_CURRENT_USER\SOFTWARE\Acme".to_string(),
        RegistryKeySnapshot {
            path: r"HKEY_CURRENT_USER\SOFTWARE\Acme".to_string(),
            values: before_vals,
        },
    );
    let mut after_nul = Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("after".into()));
    let mut after_vals = BTreeMap::new();
    after_vals.insert("SplitVal".to_string(), RegValue::Sz("changed".to_string()));
    after_nul.registry.keys.insert(
        r"HKEY_CURRENT_USER\SOFTWARE\Acme".to_string(),
        RegistryKeySnapshot {
            path: r"HKEY_CURRENT_USER\SOFTWARE\Acme".to_string(),
            values: after_vals,
        },
    );
    let mut nul_diff = compute_diff(&before_nul, &after_nul, DiffOptions::default());
    nul_diff.installer_command =
        Some("sh -c \"true\n[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Victim]\"".to_string());
    let nul_undo = generate_undo_reg(&nul_diff, RegExportOptions::default());
    assert!(
        !nul_undo
            .content
            .contains("\n[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Victim]")
    );
    assert!(
        !nul_undo.content.replace("\r\n", "").contains(['\r', '\n']),
        "undo.reg must use CRLF line endings exclusively"
    );
    assert!(
        nul_undo.content.contains("\"SplitVal\"=hex(1):"),
        "REG_SZ with embedded NUL must use hex(1): encoding, got:\n{}",
        nul_undo.content
    );
    assert!(!nul_undo.content.contains('\0'));
}

#[test]
fn load_json_rejects_unsupported_schema_versions_and_atomic_write_cleans_temps() {
    let tmp = TempDir::new().unwrap();
    let snap_path = tmp.path().join("bad_snap.json");
    let snap = Snapshot {
        schema_version: 99,
        ..Snapshot::default()
    };
    snap.save_json(&snap_path).unwrap();
    let err = Snapshot::load_json(&snap_path).expect_err("must reject schema_version 99");
    assert!(matches!(
        err,
        installdiff::error::InstallDiffError::UnsupportedSchemaVersion {
            kind: "snapshot",
            found: 99,
            expected: 1
        }
    ));

    let diff_path = tmp.path().join("bad_diff.json");
    let mut diff = compute_diff(
        &Snapshot::default(),
        &Snapshot::default(),
        DiffOptions::default(),
    );
    diff.schema_version = 42;
    diff.save_json(&diff_path).unwrap();
    let err = SnapshotDiff::load_json(&diff_path).expect_err("must reject diff schema_version 42");
    assert!(matches!(
        err,
        installdiff::error::InstallDiffError::UnsupportedSchemaVersion {
            kind: "diff",
            found: 42,
            expected: 1
        }
    ));

    // Attempting to write over a directory target must fail cleanly and leave no temp files.
    let dir_target = tmp.path().join("existing_dir");
    std::fs::create_dir(&dir_target).unwrap();
    assert!(snap.save_json(&dir_target).is_err());
    let leaked: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.contains("installdiff-tmp")
                || std::path::Path::new(name.as_ref())
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
        })
        .collect();
    assert!(leaked.is_empty(), "temp file leaked: {leaked:?}");
}

#[cfg(unix)]
#[test]
fn unreadable_hosts_and_folders_emit_warnings_without_false_deletion_diffs() {
    use installdiff::collectors::folders::collect_single_folder;
    use installdiff::collectors::hosts::collect_hosts_file;
    use installdiff::config::FolderWatchTarget;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let hosts_path = tmp.path().join("hosts");
    std::fs::write(&hosts_path, "127.0.0.1 app.local\n").unwrap();
    let watched_dir = tmp.path().join("watched");
    std::fs::create_dir(&watched_dir).unwrap();
    std::fs::write(watched_dir.join("keep.txt"), "hello").unwrap();

    let mut before = Snapshot::default();
    before.hosts = Some(collect_hosts_file(&hosts_path, &mut before.warnings));
    before.folders.push(collect_single_folder(
        &FolderWatchTarget::new("Watched", &watched_dir),
        &mut before.warnings,
    ));
    assert_eq!(before.warnings.len(), 0);

    // Make hosts file and watched directory unreadable (non-root)
    std::fs::set_permissions(&hosts_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(&watched_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

    let mut after = Snapshot::default();
    after.hosts = Some(collect_hosts_file(&hosts_path, &mut after.warnings));
    after.folders.push(collect_single_folder(
        &FolderWatchTarget::new("Watched", &watched_dir),
        &mut after.warnings,
    ));

    // Restore permissions immediately so TempDir cleans up cleanly even on assertion failure
    std::fs::set_permissions(&hosts_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&watched_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(
        after.warnings.len() >= 2,
        "expected warnings for unreadable hosts and folder, got: {:?}",
        after.warnings
    );

    let diff = compute_diff(&before, &after, DiffOptions::default());
    assert!(
        diff.hosts.is_none(),
        "unreadable hosts file must not fabricate a deleted-hosts diff"
    );
    assert!(
        diff.folders.is_empty(),
        "unreadable folder must not fabricate false child removals: {:?}",
        diff.folders
    );
}

#[test]
fn top_level_keys_boundary_and_atomic_persistence_regression() {
    use installdiff::diff::registry::diff_registry;
    use installdiff::model::{RegValue, RegistryKeySnapshot, RegistrySnapshot};

    // Sibling keys sharing a string prefix (`App` vs `App2`) must both be kept, while
    // true child subkeys (`App\Sub`, case-insensitive `app\sub\leaf`) must be collapsed.
    let before = RegistrySnapshot::default();
    let mut after = RegistrySnapshot::default();
    for path in [
        r"HKEY_LOCAL_MACHINE\SOFTWARE\App",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\App\Sub",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\app\sub\Leaf",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\App2",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\App2\Settings",
    ] {
        after.keys.insert(
            path.to_string(),
            RegistryKeySnapshot {
                path: path.to_string(),
                values: BTreeMap::from([(String::new(), RegValue::Sz("v".to_string()))]),
            },
        );
    }

    let reg_diff = diff_registry(&before, &after);
    let top_paths: Vec<&str> = reg_diff
        .top_level_added_keys()
        .into_iter()
        .map(|k| k.path.as_str())
        .collect();
    assert_eq!(
        top_paths,
        vec![
            r"HKEY_LOCAL_MACHINE\SOFTWARE\App",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\App2",
        ]
    );

    // Atomic JSON, report, and .reg writes replace existing files cleanly with no leftover .tmp files.
    let dir = tempfile::tempdir().unwrap();
    let snap_path = dir.path().join("snap.json");
    let diff_path = dir.path().join("diff.json");
    let report_path = dir.path().join("report.md");
    let reg_path = dir.path().join("undo.reg");
    std::fs::write(&snap_path, b"corrupt prior").unwrap();

    let snap = Snapshot::default();
    snap.save_json(&snap_path).unwrap();
    assert_eq!(Snapshot::load_json(&snap_path).unwrap(), snap);

    let diff = compute_diff(&snap, &snap, DiffOptions::default());
    diff.save_json(&diff_path).unwrap();
    assert_eq!(
        SnapshotDiff::load_json(&diff_path).unwrap().summary,
        diff.summary
    );

    installdiff::report::write_report_file(&report_path, "# Report\n").unwrap();
    assert_eq!(std::fs::read_to_string(&report_path).unwrap(), "# Report\n");

    let undo = generate_undo_reg(&diff, RegExportOptions::default());
    undo.write_to_file(&reg_path, RegEncoding::Utf8).unwrap();
    assert!(
        std::fs::read_to_string(&reg_path)
            .unwrap()
            .contains("Windows Registry Editor")
    );

    let mut files: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    assert_eq!(
        files,
        vec!["diff.json", "report.md", "snap.json", "undo.reg"]
    );
}

#[test]
#[ignore = "micro-benchmark; run with `cargo test --release --test diff_and_undo_integration perf_benchmark_registry_diff_and_top_level_keys -- --ignored --nocapture`"]
fn perf_benchmark_registry_diff_and_top_level_keys() {
    use installdiff::diff::registry::diff_registry;
    use installdiff::model::{RegValue, RegistryKeySnapshot, RegistrySnapshot};
    use std::time::Instant;

    let before = RegistrySnapshot::default();
    let mut after = RegistrySnapshot::default();
    for i in 0..4_000usize {
        let parent_path = format!(r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\AppExt.{i:05}");
        let mut pvals = BTreeMap::new();
        pvals.insert(String::new(), RegValue::Sz(format!("App File Type {i}")));
        after.keys.insert(
            parent_path.clone(),
            RegistryKeySnapshot {
                path: parent_path.clone(),
                values: pvals,
            },
        );

        let child_path = format!(r"{parent_path}\shell\open\command");
        let mut cvals = BTreeMap::new();
        cvals.insert(
            String::new(),
            RegValue::Sz(format!(r#""C:\Program Files\App\app.exe" "%1" --id={i}"#)),
        );
        after.keys.insert(
            child_path.clone(),
            RegistryKeySnapshot {
                path: child_path,
                values: cvals,
            },
        );
    }

    let t0 = Instant::now();
    let reg_diff = diff_registry(&before, &after);
    let diff_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let top = reg_diff.top_level_added_keys();
    let top_ms = t1.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(reg_diff.added_keys.len(), 8_000);
    assert_eq!(top.len(), 4_000);
    println!(
        "BENCH installdiff diff_registry_8k={diff_ms:.2}ms top_level_added_keys_8k={top_ms:.2}ms"
    );
}
