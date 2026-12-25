use std::fs;
use std::process::Command;

use installdiff::diff::SnapshotDiff;
use installdiff::model::{
    EntryScope, EnvVar, HostsSnapshot, InstalledProgram, ProgramScope, RegValue,
    RegistryKeySnapshot, Snapshot,
};
use tempfile::TempDir;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_installdiff"))
}

fn write_fixture_pair(dir: &TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let mut before = Snapshot::default();
    let mut after = Snapshot::default();

    before.registry.insert_key(
        RegistryKeySnapshot::new(r"HKCU\SOFTWARE\TestApp").with_value("Mode", RegValue::Dword(1)),
    );
    after.registry.insert_key(
        RegistryKeySnapshot::new(r"HKCU\SOFTWARE\TestApp")
            .with_value("Mode", RegValue::Dword(2))
            .with_value("AutoStart", RegValue::Sz("yes".to_string())),
    );
    after.registry.insert_key(
        RegistryKeySnapshot::new(r"HKLM\SOFTWARE\BrandNewApp")
            .with_value("Version", RegValue::Sz("1.2.3".to_string())),
    );

    after.programs.push(InstalledProgram {
        id: r"HKLM64\BrandNewApp".to_string(),
        scope: ProgramScope::Machine64,
        registry_key:
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BrandNewApp"
                .to_string(),
        display_name: "Brand New App".to_string(),
        display_version: Some("1.2.3".to_string()),
        publisher: Some("Example Inc".to_string()),
        install_location: Some(r"C:\Program Files\BrandNewApp".to_string()),
        uninstall_string: None,
        quiet_uninstall_string: None,
        install_date: None,
        estimated_size_kb: None,
        system_component: false,
    });

    before.env.machine.insert(
        "Path".to_string(),
        EnvVar {
            name: "Path".to_string(),
            value: r"C:\Windows\System32".to_string(),
            expandable: true,
            scope: EntryScope::Machine,
        },
    );
    after.env.machine.insert(
        "Path".to_string(),
        EnvVar {
            name: "Path".to_string(),
            value: r"C:\Windows\System32;C:\Program Files\BrandNewApp\bin".to_string(),
            expandable: true,
            scope: EntryScope::Machine,
        },
    );

    before.hosts = Some(HostsSnapshot::from_content(
        r"C:\Windows\System32\drivers\etc\hosts",
        "127.0.0.1 localhost\n",
    ));
    after.hosts = Some(HostsSnapshot::from_content(
        r"C:\Windows\System32\drivers\etc\hosts",
        "127.0.0.1 localhost\n127.0.0.1 app.local\n",
    ));

    let before_path = dir.path().join("before.json");
    let after_path = dir.path().join("after.json");
    before.save_json(&before_path).unwrap();
    after.save_json(&after_path).unwrap();

    (before_path, after_path)
}

#[test]
fn cli_help_and_version_succeed() {
    let help = bin().arg("--help").output().unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("watch"));
    assert!(stdout.contains("snapshot"));
    assert!(stdout.contains("diff"));
    assert!(stdout.contains("export-undo"));
    assert!(stdout.contains("inspect"));

    let watch_help = bin().args(["watch", "--help"]).output().unwrap();
    assert!(watch_help.status.success());
    assert!(String::from_utf8_lossy(&watch_help.stdout).contains("--undo-reg"));
}

#[test]
fn cli_inspect_diff_and_export_undo_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let (before_path, after_path) = write_fixture_pair(&tmp);

    // 1. inspect
    let inspect_out = bin()
        .args(["inspect", after_path.to_str().unwrap(), "--no-color"])
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let inspect_stdout = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(inspect_stdout.contains("InstallDiff Snapshot Summary"));
    assert!(inspect_stdout.contains("Installed Programs : 1"));

    // 2. diff (text + report + diff-json + undo-reg UTF-16LE)
    let report_path = tmp.path().join("diff_report.md");
    let diff_json_path = tmp.path().join("diff.json");
    let undo_utf16_path = tmp.path().join("undo_utf16.reg");

    let diff_out = bin()
        .args([
            "diff",
            before_path.to_str().unwrap(),
            after_path.to_str().unwrap(),
            "--format",
            "markdown",
            "--report",
            report_path.to_str().unwrap(),
            "--diff-json",
            diff_json_path.to_str().unwrap(),
            "--undo-reg",
            undo_utf16_path.to_str().unwrap(),
            "--no-color",
        ])
        .output()
        .unwrap();
    assert!(
        diff_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let md_stdout = String::from_utf8_lossy(&diff_out.stdout);
    assert!(md_stdout.contains("# InstallDiff Report"));
    assert!(md_stdout.contains("Brand New App (1.2.3)"));
    assert!(md_stdout.contains("app.local"));
    assert!(report_path.is_file());
    assert!(diff_json_path.is_file());
    assert!(undo_utf16_path.is_file());

    // Verify UTF-16LE BOM and contents of undo_utf16.reg
    let raw_reg = fs::read(&undo_utf16_path).unwrap();
    assert!(raw_reg.starts_with(&[0xFF, 0xFE]));
    let u16s: Vec<u16> = raw_reg[2..]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let reg_text = String::from_utf16(&u16s).unwrap();
    assert!(reg_text.contains("Windows Registry Editor Version 5.00"));
    assert!(reg_text.contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\BrandNewApp]"));
    assert!(reg_text.contains("\"Mode\"=dword:00000001"));
    assert!(reg_text.contains("\"AutoStart\"=-"));

    // 3. diff --format json parses back into SnapshotDiff
    let json_out = bin()
        .args([
            "diff",
            before_path.to_str().unwrap(),
            after_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let parsed_diff: SnapshotDiff = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed_diff.programs.added.len(), 1);

    // 4. export-undo from saved diff.json in UTF-8 without comments
    let undo_utf8_path = tmp.path().join("undo_utf8.reg");
    let export_out = bin()
        .args([
            "export-undo",
            "--diff",
            diff_json_path.to_str().unwrap(),
            "--output",
            undo_utf8_path.to_str().unwrap(),
            "--reg-encoding",
            "utf8",
            "--no-comments",
        ])
        .output()
        .unwrap();
    assert!(export_out.status.success());
    let utf8_reg = fs::read_to_string(&undo_utf8_path).unwrap();
    assert!(utf8_reg.starts_with("Windows Registry Editor Version 5.00\r\n\r\n"));
    assert!(!utf8_reg.contains(';'));
    assert!(utf8_reg.contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\BrandNewApp]"));
}

#[cfg(not(windows))]
#[test]
fn cli_watch_reports_clear_error_on_non_windows_host() {
    let out = bin()
        .args(["watch", "--no-save", "--", "echo", "hello"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("requires Windows"));
}
