use std::fs;
use std::str::FromStr;

use installdiff::collectors::folders::collect_single_folder;
use installdiff::collectors::hosts::collect_hosts_file;
use installdiff::collectors::tasks_xml::{
    decode_task_xml_bytes, parse_schtasks_xml_one, parse_single_task_xml,
};
use installdiff::config::{CollectionConfig, FolderWatchTarget, RegistryWatchTarget, Scope};
use installdiff::model::{
    FolderEntryKind, RegValue, RegistryHive, TaskAction, canonicalize_registry_path,
    decode_utf16le_multi_sz, decode_utf16le_string, encode_multi_sz_utf16le, encode_utf16le_nul,
    normalize_path_entry, parse_hosts_content, parse_path_entries,
};
use tempfile::TempDir;

#[test]
fn registry_hive_and_path_canonicalization() {
    assert_eq!(
        RegistryHive::from_str("hklm").unwrap(),
        RegistryHive::HkeyLocalMachine
    );
    assert_eq!(
        RegistryHive::from_str("HKEY_CURRENT_USER").unwrap(),
        RegistryHive::HkeyCurrentUser
    );
    assert_eq!(
        RegistryHive::from_str("HKCR").unwrap(),
        RegistryHive::HkeyClassesRoot
    );
    assert_eq!(
        RegistryHive::from_str("HKU").unwrap(),
        RegistryHive::HkeyUsers
    );
    assert_eq!(
        RegistryHive::from_str("HKCC").unwrap(),
        RegistryHive::HkeyCurrentConfig
    );
    assert!(RegistryHive::from_str("HK_INVALID").is_err());

    assert_eq!(
        canonicalize_registry_path(r"hklm/SOFTWARE/Acme/App\"),
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Acme\App"
    );
    assert_eq!(canonicalize_registry_path("HKCU"), "HKEY_CURRENT_USER");
}

#[test]
fn registry_watch_target_parsing() {
    let t1 = RegistryWatchTarget::parse(r"HKLM\SOFTWARE\MyVendor", 4).unwrap();
    assert_eq!(t1.hive, RegistryHive::HkeyLocalMachine);
    assert_eq!(t1.subkey, r"SOFTWARE\MyVendor");
    assert_eq!(t1.max_depth, 4);
    assert_eq!(t1.full_path(), r"HKEY_LOCAL_MACHINE\SOFTWARE\MyVendor");

    let t2 = RegistryWatchTarget::parse(r"HKCU/SOFTWARE/MyApp@7", 4).unwrap();
    assert_eq!(t2.hive, RegistryHive::HkeyCurrentUser);
    assert_eq!(t2.subkey, r"SOFTWARE\MyApp");
    assert_eq!(t2.max_depth, 7);

    // '@' inside key name that is NOT followed by digits stays part of path
    let t3 = RegistryWatchTarget::parse(r"HKCU\SOFTWARE\user@example.com", 3).unwrap();
    assert_eq!(t3.subkey, r"SOFTWARE\user@example.com");
    assert_eq!(t3.max_depth, 3);

    assert!(RegistryWatchTarget::parse("", 4).is_err());
    assert!(RegistryWatchTarget::parse(r"NOPE\SOFTWARE", 4).is_err());
}

#[test]
fn scope_aliases_and_registry_exclusions() {
    assert_eq!(Scope::from_str("apps").unwrap(), Scope::Programs);
    assert_eq!(Scope::from_str("svc").unwrap(), Scope::Services);
    assert_eq!(
        Scope::from_str("scheduled-tasks").unwrap(),
        Scope::ScheduledTasks
    );
    assert_eq!(Scope::from_str("autoruns").unwrap(), Scope::Startup);
    assert_eq!(Scope::from_str("reg").unwrap(), Scope::Registry);
    assert_eq!(Scope::from_str("path").unwrap(), Scope::Env);
    assert_eq!(Scope::from_str("hosts").unwrap(), Scope::Hosts);
    assert_eq!(Scope::from_str("dirs").unwrap(), Scope::Folders);
    assert!(Scope::from_str("invalid_scope").is_err());

    let cfg = CollectionConfig::default();
    assert!(cfg.is_registry_excluded(
        r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD}"
    ));
    assert!(
        !cfg.is_registry_excluded(
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        )
    );
}

#[test]
fn reg_value_raw_decoding_and_utf16_roundtrips() {
    // REG_SZ including Arabic + Unicode
    let text = r"C:\Program Files\تطبيق\app.exe";
    let sz_bytes = encode_utf16le_nul(text);
    assert_eq!(decode_utf16le_string(&sz_bytes), text);
    assert_eq!(
        RegValue::from_raw(1, &sz_bytes),
        RegValue::Sz(text.to_string())
    );

    // REG_EXPAND_SZ
    let exp = r"%ProgramFiles%\Vendor\bin";
    assert_eq!(
        RegValue::from_raw(2, &encode_utf16le_nul(exp)),
        RegValue::ExpandSz(exp.to_string())
    );

    // REG_MULTI_SZ
    let multi = vec!["Alpha".to_string(), "Beta".to_string(), "مثال".to_string()];
    let multi_bytes = encode_multi_sz_utf16le(&multi);
    assert_eq!(decode_utf16le_multi_sz(&multi_bytes), multi);
    assert_eq!(
        RegValue::from_raw(7, &multi_bytes),
        RegValue::MultiSz(multi)
    );

    // Empty REG_MULTI_SZ
    let empty_multi = encode_multi_sz_utf16le(&[]);
    assert_eq!(empty_multi, vec![0, 0]);
    assert_eq!(decode_utf16le_multi_sz(&empty_multi), Vec::<String>::new());

    // REG_MULTI_SZ with empty / NUL items must filter them rather than prematurely terminating
    let with_empties = vec![
        "First".to_string(),
        String::new(),
        "\0".to_string(),
        "Second".to_string(),
    ];
    let encoded_filtered = encode_multi_sz_utf16le(&with_empties);
    assert_eq!(
        decode_utf16le_multi_sz(&encoded_filtered),
        vec!["First".to_string(), "Second".to_string()]
    );

    // REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_QWORD
    assert_eq!(
        RegValue::from_raw(4, &0x1234_5678u32.to_le_bytes()),
        RegValue::Dword(0x1234_5678)
    );
    assert_eq!(
        RegValue::from_raw(5, &0x1234_5678u32.to_be_bytes()),
        RegValue::DwordBigEndian(0x1234_5678)
    );
    assert_eq!(
        RegValue::from_raw(11, &0x0102_0304_0506_0708u64.to_le_bytes()),
        RegValue::Qword(0x0102_0304_0506_0708)
    );

    // REG_BINARY, REG_NONE, REG_LINK, resource types, and custom unknown type
    assert_eq!(RegValue::from_raw(0, &[1, 2]), RegValue::None(vec![1, 2]));
    assert_eq!(
        RegValue::from_raw(3, &[0xde, 0xad]),
        RegValue::Binary(vec![0xde, 0xad])
    );
    assert_eq!(RegValue::from_raw(6, &[0xaa]), RegValue::Link(vec![0xaa]));
    assert_eq!(
        RegValue::from_raw(8, &[0x01]),
        RegValue::ResourceList(vec![0x01])
    );
    assert_eq!(
        RegValue::from_raw(9, &[0x02]),
        RegValue::FullResourceDescriptor(vec![0x02])
    );
    assert_eq!(
        RegValue::from_raw(10, &[0x03]),
        RegValue::ResourceRequirementsList(vec![0x03])
    );
    assert_eq!(
        RegValue::from_raw(0x2a, &[9, 8]),
        RegValue::Unknown {
            type_id: 0x2a,
            data: vec![9, 8]
        }
    );

    // Malformed short DWORD must not panic and preserves raw bytes losslessly
    assert_eq!(
        RegValue::from_raw(4, &[1, 2]),
        RegValue::Unknown {
            type_id: 4,
            data: vec![1, 2]
        }
    );
}

#[test]
fn path_parsing_and_normalization() {
    let raw = r" C:\Windows\System32 ; ; C:\Program Files\Git\cmd\ ; %USERPROFILE%\.cargo\bin ; ";
    let entries = parse_path_entries(raw);
    assert_eq!(
        entries,
        vec![
            r"C:\Windows\System32",
            r"C:\Program Files\Git\cmd\",
            r"%USERPROFILE%\.cargo\bin",
        ]
    );

    assert_eq!(
        normalize_path_entry(r"C:\Program Files\Git\cmd\"),
        normalize_path_entry(r"c:/program files/git/cmd")
    );
    assert_eq!(normalize_path_entry(r"C:\"), r"c:\");
}

#[test]
fn hosts_file_parsing_and_collection() {
    let sample = "\u{feff}# Windows hosts file\r\n\
        \r\n\
        127.0.0.1   localhost loopback.local # local loopback\r\n\
        ::1         localhost\r\n\
        10.20.30.40 api.internal   cdn.internal\r\n\
        invalid-line-without-hostname\r\n";

    let entries = parse_hosts_content(sample);
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].ip, "127.0.0.1");
    assert_eq!(entries[0].hostnames, vec!["localhost", "loopback.local"]);
    assert_eq!(entries[0].comment.as_deref(), Some("local loopback"));
    assert_eq!(entries[1].ip, "::1");
    assert_eq!(entries[2].hostnames, vec!["api.internal", "cdn.internal"]);

    // Test reading UTF-16LE hosts file from disk
    let tmp = TempDir::new().unwrap();
    let hosts_path = tmp.path().join("hosts");
    let mut utf16 = vec![0xFFu8, 0xFEu8];
    for u in "127.0.0.1 example.test\r\n".encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&hosts_path, utf16).unwrap();

    let mut warnings = Vec::new();
    let snap = collect_hosts_file(&hosts_path, &mut warnings);
    assert_eq!(warnings.len(), 0);
    assert!(snap.exists);
    assert!(snap.sha256.is_some());
    assert_eq!(snap.entries.len(), 1);
    assert_eq!(snap.entries[0].hostnames, vec!["example.test"]);

    // Missing hosts file produces exists=false with no panic
    let missing = collect_hosts_file(&tmp.path().join("nonexistent_hosts"), &mut warnings);
    assert!(!missing.exists);
    assert_eq!(missing.entries.len(), 0);
}

#[test]
fn scheduled_tasks_xml_decoding_and_parsing() {
    let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
<!-- \Acme\UpdaterTask -->
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Acme Corp</Author>
    <Description>Checks for updates daily</Description>
    <URI>\Acme\UpdaterTask</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>false</Enabled>
    </LogonTrigger>
    <CalendarTrigger>
      <Enabled>true</Enabled>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"C:\Program Files\Acme\updater.exe"</Command>
      <Arguments>--background</Arguments>
      <WorkingDirectory>C:\Program Files\Acme</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
<!-- \Legacy\ComTask -->
<Task version="1.1" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger />
  </Triggers>
  <Actions>
    <ComHandler>
      <ClassId>{12345678-1234-1234-1234-1234567890AB}</ClassId>
      <Data>startup</Data>
    </ComHandler>
  </Actions>
</Task>
</Tasks>"#;

    // Encode as UTF-16LE with BOM to test Windows schtasks byte decoding
    let mut utf16_bytes = vec![0xFF, 0xFE];
    for u in xml.encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    let decoded = decode_task_xml_bytes(&utf16_bytes);
    let tasks = parse_schtasks_xml_one(&decoded);
    assert_eq!(tasks.len(), 2);

    let acme = &tasks[0];
    assert_eq!(acme.path, r"\Acme\UpdaterTask");
    // Trigger <Enabled>false</Enabled> must NOT overwrite <Settings><Enabled>true</Enabled>
    assert!(acme.enabled);
    assert_eq!(acme.author.as_deref(), Some("Acme Corp"));
    assert_eq!(acme.user_id.as_deref(), Some("S-1-5-18"));
    assert_eq!(acme.run_level.as_deref(), Some("HighestAvailable"));
    assert_eq!(acme.triggers, vec!["LogonTrigger", "CalendarTrigger"]);
    assert_eq!(
        acme.actions,
        vec![TaskAction::Exec {
            command: r#""C:\Program Files\Acme\updater.exe""#.to_string(),
            arguments: Some("--background".to_string()),
            working_directory: Some(r"C:\Program Files\Acme".to_string()),
        }]
    );

    let legacy = &tasks[1];
    assert_eq!(legacy.path, r"\Legacy\ComTask");
    // Default Settings/Enabled is true when omitted
    assert!(legacy.enabled);
    assert_eq!(legacy.triggers, vec!["BootTrigger"]);
    assert_eq!(
        legacy.actions,
        vec![TaskAction::ComHandler {
            class_id: "{12345678-1234-1234-1234-1234567890AB}".to_string(),
            data: Some("startup".to_string()),
        }]
    );

    // Test single task XML fallback path when URI is missing
    let single = r"<Task><Actions><Exec><Command>notepad.exe</Command></Exec></Actions></Task>";
    let parsed_single = parse_single_task_xml(single, r"\Vendor\NoUri").unwrap();
    assert_eq!(parsed_single.path, r"\Vendor\NoUri");
    assert!(parsed_single.enabled);
}

#[test]
fn top_level_folder_scanner_captures_dirs_and_files_only_depth_one() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir(tmp.path().join("VendorApp")).unwrap();
    fs::write(tmp.path().join("VendorApp").join("nested.dll"), b"nested").unwrap();
    fs::write(tmp.path().join("readme.txt"), b"hello").unwrap();

    let target = FolderWatchTarget::new("Program Files", tmp.path());
    let mut warnings = Vec::new();
    let snap = collect_single_folder(&target, &mut warnings);

    assert_eq!(warnings.len(), 0);
    assert!(snap.exists);
    assert_eq!(snap.entries.len(), 2);
    assert_eq!(snap.entries[0].name, "readme.txt");
    assert_eq!(snap.entries[0].kind, FolderEntryKind::File);
    assert_eq!(snap.entries[0].size_bytes, Some(5));
    assert_eq!(snap.entries[1].name, "VendorApp");
    assert_eq!(snap.entries[1].kind, FolderEntryKind::Directory);
    assert_eq!(snap.entries[1].size_bytes, None);
}

#[test]
fn legacy_snapshot_json_deserializes_with_default_provenance_and_service_fields() {
    use installdiff::model::{ServiceKind, ServiceStartType, Snapshot};

    let legacy_json = r#"{
  "schema_version": 1,
  "metadata": {
    "captured_at": "2026-01-01T00:00:00Z",
    "hostname": "LEGACY-HOST",
    "os": "windows",
    "arch": "x86_64",
    "installdiff_version": "1.0.0",
    "scopes": ["programs", "services", "registry"],
    "label": "legacy"
  },
  "programs": [],
  "services": [
    {
      "name": "LegacySvc",
      "display_name": "Legacy Service",
      "binary_path": "C:\\Legacy\\svc.exe",
      "start_type": "auto",
      "kind": "win32_own_process",
      "account": "LocalSystem",
      "description": null,
      "state": "running"
    }
  ],
  "scheduled_tasks": [],
  "startup_entries": [],
  "registry": { "keys": {} },
  "env": { "machine": {}, "user": {} },
  "hosts": null,
  "folders": [],
  "warnings": []
}"#;

    let snap: Snapshot = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(snap.metadata.registry_targets.len(), 0);
    assert_eq!(snap.metadata.registry_excludes.len(), 0);
    assert_eq!(snap.services.len(), 1);
    assert_eq!(snap.services[0].name, "LegacySvc");
    assert_eq!(snap.services[0].start_type, ServiceStartType::Auto);
    assert_eq!(snap.services[0].kind, ServiceKind::Win32OwnProcess);
    assert_eq!(snap.services[0].service_dll, None);
    assert_eq!(snap.services[0].failure_command, None);
}
