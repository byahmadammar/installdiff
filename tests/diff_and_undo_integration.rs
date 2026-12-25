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
