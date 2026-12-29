use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::process::Command;

use clap::Parser as _;
use installdiff::cli::{format_cli_error, should_use_color_with};
use installdiff::config::Scope;
use installdiff::diff::{DiffOptions, SnapshotDiff, compute_diff};
use installdiff::model::{
    CollectionWarning, EntryScope, EnvVar, FolderEntry, FolderEntryKind, FolderSnapshot,
    HostsSnapshot, InstalledProgram, ProgramScope, RegValue, RegistryKeySnapshot, ScheduledTask,
    ServiceKind, ServiceStartType, Snapshot, StartupEntry, StartupKind, TaskAction, WindowsService,
};
use installdiff::redact::{is_sensitive_env_name, redact_diff, redact_snapshot, redact_text};
use installdiff::reg_export::{
    RegEncoding, RegExportOptions, generate_undo_reg, is_protected_system_key,
};
use installdiff::report::html::HTML_CSP;
use installdiff::report::{RenderOptions, ReportFormat, render_report, render_snapshot_summary};
use installdiff::sanitize::{is_bidi_control, sanitize_untrusted};
use tempfile::TempDir;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_installdiff"))
}

/// Builds a hostile diff containing `BiDi` Trojan-Source overrides, 7-bit/8-bit ANSI/OSC/DCS/APC
/// escapes, CR/NUL/C0/C1 controls, HTML XSS payloads, and Markdown table/link breakouts across
/// all 8 domains.
fn build_adversarial_diff() -> SnapshotDiff {
    let bidi = "\u{202E}txt.exe\u{202C}\u{2066}iso\u{2069}\u{200E}\u{200F}\u{061C}";
    let ansi = "\x1b]52;c;cHduZWQ=\x07\x1b]8;;https://evil.test\x1b\\link\x1b]8;;\x1b\\\x1b]0;Title\x07\x1b[31;2J\x1bPdcs\x1b\\\x1b_apc\x1b\\\u{009B}1A\u{009D}52;c;eHl6\u{009C}\u{0090}d8\u{009C}\u{009F}a8\u{009C}";
    let xss = "<script>alert(1)</script><img src=x onerror=alert(2)>";
    let md_break = "| col | `break` [phish](https://evil.test) ![px](https://evil.test/1.png)\r\n## Forged Heading";
    let ctrl = "left\rspoof\x00\x01\x07\x7f\u{0085}\u{2028}\u{2029}right";

    let mut before = Snapshot::default();
    let mut after = Snapshot::default();
    after.metadata.hostname = format!("HOST-{bidi}-{ansi}-{xss}");
    after.metadata.label = Some(format!("lbl-{bidi}-{ctrl}"));

    after.programs.push(InstalledProgram {
        id: r"HKLM64\AdversarialApp".to_string(),
        scope: ProgramScope::Machine64,
        registry_key: r"HKEY_LOCAL_MACHINE\SOFTWARE\Uninstall\AdversarialApp".to_string(),
        display_name: format!("EvilApp {bidi} {xss}"),
        display_version: Some(format!("1.0{ansi}")),
        publisher: Some(format!("EvilPub {md_break} {xss}")),
        install_location: Some(format!(r"C:\Apps\{ctrl}\{xss}")),
        uninstall_string: None,
        quiet_uninstall_string: None,
        install_date: None,
        estimated_size_kb: None,
        system_component: false,
    });

    after.services.push(WindowsService {
        name: format!("EvilSvc{bidi}{ansi}"),
        display_name: Some(format!("Svc {xss} {md_break}")),
        binary_path: Some(format!(r"C:\evil.exe {ctrl} {xss}")),
        service_dll: Some(format!(r"C:\dll{bidi}.dll")),
        failure_command: Some(format!("cmd /c {ansi}")),
        start_type: ServiceStartType::Auto,
        kind: ServiceKind::Win32OwnProcess,
        account: Some("LocalSystem".to_string()),
        description: Some(format!("desc {xss}")),
        state: None,
    });

    after.scheduled_tasks.push(ScheduledTask {
        path: format!(r"\Evil\{bidi}{xss}"),
        enabled: true,
        author: Some("Author".to_string()),
        description: None,
        user_id: None,
        run_level: None,
        triggers: vec![format!("Logon{ansi}{md_break}")],
        actions: vec![TaskAction::Exec {
            command: format!(r"C:\task.exe {ctrl} {xss}"),
            arguments: Some(format!("--arg {md_break}")),
            working_directory: None,
        }],
    });

    after.startup_entries.push(StartupEntry {
        id: "Run::EvilStart".to_string(),
        name: format!("Start{bidi}{xss}"),
        command: format!("run.exe {ansi} {md_break}"),
        location: format!(r"HKCU\Run\{ctrl}"),
        kind: StartupKind::RegistryRun,
        scope: EntryScope::User,
    });

    after.registry.keys.insert(
        format!(r"HKEY_CURRENT_USER\SOFTWARE\Evil{bidi}{xss}"),
        RegistryKeySnapshot {
            path: format!(r"HKEY_CURRENT_USER\SOFTWARE\Evil{bidi}{xss}"),
            values: BTreeMap::from([(
                format!("Val{ansi}{md_break}"),
                RegValue::Sz(format!("Data {bidi} {ansi} {xss} {ctrl}")),
            )]),
        },
    );

    after.env.user.insert(
        "EVIL_VAR".to_string(),
        EnvVar {
            name: format!("EVIL{bidi}{md_break}"),
            value: format!("val {ansi} {xss} {ctrl}"),
            expandable: false,
            scope: EntryScope::User,
        },
    );
    after.env.user.insert(
        "PATH".to_string(),
        EnvVar {
            name: "PATH".to_string(),
            value: format!("C:\\Bin\\{bidi}{xss}\x1b[31m\x1b]0Title\x07\u{009B}2J"),
            expandable: true,
            scope: EntryScope::User,
        },
    );

    before.hosts = Some(HostsSnapshot::from_content(
        r"C:\Windows\System32\drivers\etc\hosts",
        "127.0.0.1 localhost\n",
    ));
    after.hosts = Some(HostsSnapshot {
        path: format!(r"C:\hosts\{bidi}{xss}"),
        exists: true,
        sha256: Some("abc".to_string()),
        raw_lines: vec![],
        entries: vec![installdiff::model::HostsEntry {
            ip: format!("127.0.0.1{ansi}"),
            hostnames: vec![format!("evil.local{bidi}{xss}{md_break}")],
            comment: None,
            line_number: 1,
        }],
    });

    after.folders.push(FolderSnapshot {
        label: format!("Folder {md_break} {xss} {bidi}"),
        root_path: format!(r"C:\Root\{ansi}{ctrl}"),
        exists: true,
        entries: vec![FolderEntry {
            name: format!("file{bidi}{ansi}{xss}"),
            kind: FolderEntryKind::File,
            size_bytes: Some(123),
            modified_utc: None,
        }],
    });

    after.warnings.push(CollectionWarning {
        scope: Scope::Registry,
        target: format!(r"HKLM\Sec\{bidi}{ansi}"),
        message: format!("denied {md_break} {xss} {ctrl}"),
    });

    let mut diff = compute_diff(&before, &after, DiffOptions::default());
    diff.installer_command = Some(format!("setup.exe {bidi} {ansi} {xss} {md_break} {ctrl}"));
    diff
}

fn strip_valid_sgr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let mut buf = String::from("\x1b[");
            chars.next();
            let mut valid = false;
            while let Some(&c) = chars.peek() {
                buf.push(c);
                chars.next();
                if c == 'm' {
                    valid = true;
                    break;
                }
                if !c.is_ascii_digit() && c != ';' {
                    break;
                }
            }
            if !valid {
                out.push_str(&buf);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn terminal_markdown_and_html_strip_all_bidi_ansi_osc_and_controls_while_json_stays_raw() {
    let diff = build_adversarial_diff();

    // 1. Plain terminal output
    let plain = render_report(
        &diff,
        ReportFormat::Text,
        RenderOptions {
            color: false,
            show_empty_sections: true,
        },
    )
    .unwrap();
    assert!(!plain.contains('\x1b'), "plain output must have zero ESC");
    assert!(!plain.contains('\r'), "plain output must have zero CR");
    assert!(!plain.contains('\0'), "plain output must have zero NUL");
    assert!(
        !plain.contains("cHduZWQ="),
        "OSC 52 payload must be stripped"
    );
    assert!(
        !plain.contains("eHl6"),
        "8-bit OSC 52 payload must be stripped"
    );
    assert!(
        !plain.contains("\n## Forged Heading"),
        "injected line breaks must be flattened"
    );
    assert!(
        !plain.chars().any(is_bidi_control),
        "plain output must strip all BiDi Trojan-Source chars"
    );
    assert!(
        !plain.chars().any(|c| c.is_control() && c != '\n'),
        "plain output must strip all C0/C1/DEL controls except LF"
    );

    // 2. Colored terminal output: only valid SGR color codes allowed, zero untrusted escapes
    let colored = render_report(
        &diff,
        ReportFormat::Text,
        RenderOptions {
            color: true,
            show_empty_sections: false,
        },
    )
    .unwrap();
    assert!(colored.contains("\x1b["), "colored output should use SGR");
    let stripped = strip_valid_sgr(&colored);
    assert!(
        !stripped.contains('\x1b'),
        "non-SGR escape survived: {stripped}"
    );
    assert!(
        !stripped.contains("cHduZWQ="),
        "OSC 52 leaked in colored report"
    );
    assert!(!stripped.chars().any(is_bidi_control));
    assert!(!stripped.chars().any(|c| c.is_control() && c != '\n'));

    // 3. Markdown report: zero BiDi/ANSI/CR/NUL, zero raw XSS, zero forged headings, escaped tables
    let md = render_report(&diff, ReportFormat::Markdown, RenderOptions::default()).unwrap();
    assert!(!md.contains('\x1b'));
    assert!(!md.contains('\r'));
    assert!(!md.contains('\0'));
    assert!(!md.contains("cHduZWQ="));
    assert!(!md.chars().any(is_bidi_control));
    assert!(!md.contains("\n## Forged Heading"));
    let md_outside_code = strip_md_inline_code_spans(&md);
    assert!(
        !md_outside_code.contains("![px]("),
        "untrusted markdown image rendered outside code spans: {md_outside_code}"
    );
    assert!(
        !md_outside_code.contains("[phish]("),
        "untrusted markdown link rendered outside code spans: {md_outside_code}"
    );
    assert!(
        !md_outside_code.contains("<script"),
        "raw HTML <script> rendered outside code spans: {md_outside_code}"
    );
    assert!(md.contains("&lt;script&gt;alert\\(1\\)&lt;/script&gt;"));

    // Every GFM table row must have the same number of unescaped `|` separators as its header
    let lines: Vec<&str> = md.lines().collect();
    let mut expected_cols: Option<usize> = None;
    for line in lines {
        if line.starts_with('|') && line.ends_with('|') {
            let unescaped_pipes = count_unescaped_pipes(line);
            if let Some(exp) = expected_cols {
                assert_eq!(
                    unescaped_pipes, exp,
                    "GFM table column breakout detected in row: {line}"
                );
            } else {
                expected_cols = Some(unescaped_pipes);
            }
        } else {
            expected_cols = None;
        }
    }

    // 4. HTML report: strict CSP, zero <script>, zero event handlers, zero external CDN URLs,
    //    zero BiDi/ANSI/controls, pure-CSS theme toggle + print CSS + tabular-nums
    let html = render_report(&diff, ReportFormat::Html, RenderOptions::default()).unwrap();
    assert!(html.contains(HTML_CSP), "HTML report must embed strict CSP");
    assert!(
        !html.contains("<script"),
        "HTML report must contain zero <script> tags"
    );
    assert!(
        !html.contains("<img"),
        "HTML report must escape injected <img> tags"
    );
    assert!(
        html.contains("&lt;img src=x onerror=alert(2)&gt;"),
        "escaped img text should be rendered safely"
    );
    for segment in html.split('<').skip(1) {
        if let Some((tag, _)) = segment.split_once('>') {
            let lower = tag.to_ascii_lowercase();
            assert!(
                !lower.contains("onerror=") && !lower.contains("onclick="),
                "HTML tag contained active event handler: <{tag}>"
            );
        }
    }
    assert!(
        !html.contains("https://cdn"),
        "HTML report must not reference external CDNs"
    );
    assert!(!html.contains('\x1b'));
    assert!(!html.contains('\r'));
    assert!(!html.contains('\0'));
    assert!(!html.contains("cHduZWQ="));
    assert!(!html.chars().any(is_bidi_control));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("id=\"theme-auto\""));
    assert!(html.contains("id=\"theme-light\""));
    assert!(html.contains("id=\"theme-dark\""));
    assert!(html.contains("id=\"filter-all\""));
    assert!(html.contains("id=\"filter-added\""));
    assert!(html.contains("id=\"filter-modified\""));
    assert!(html.contains("id=\"filter-removed\""));
    assert!(html.contains("@media print"));
    assert!(html.contains("tabular-nums"));

    // 5. JSON format preserves raw snapshot diff fidelity (round-trips losslessly)
    let json = render_report(&diff, ReportFormat::Json, RenderOptions::default()).unwrap();
    let roundtrip: SnapshotDiff = serde_json::from_str(&json).unwrap();
    assert_eq!(
        roundtrip.after_metadata.hostname,
        diff.after_metadata.hostname
    );
    assert!(roundtrip.after_metadata.hostname.contains('\u{202E}'));
}

fn strip_md_inline_code_spans(md: &str) -> String {
    let bytes = md.as_bytes();
    let mut out = String::with_capacity(md.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'`' {
            out.push_str("\\`");
            i += 2;
            continue;
        }
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let ticks = i - start;
            // Find matching closing fence of exact length `ticks` on the same line.
            let mut j = i;
            let mut closed = None;
            while j < bytes.len() && bytes[j] != b'\n' {
                if bytes[j] == b'`' {
                    let run_start = j;
                    while j < bytes.len() && bytes[j] == b'`' {
                        j += 1;
                    }
                    if j - run_start == ticks {
                        closed = Some(j);
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            if let Some(end) = closed {
                i = end;
            } else {
                out.push_str(&md[start..i]);
            }
            continue;
        }
        let ch = md[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn count_unescaped_pipes(line: &str) -> usize {
    let mut count = 0usize;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '|' {
            count += 1;
        }
    }
    count
}

#[test]
fn snapshot_summary_and_cli_error_formatter_sanitize_untrusted_text() {
    let mut snap = Snapshot::default();
    snap.metadata.hostname = "BOX\x1b]52;c;cHdu\x07\u{202E}evil".to_string();
    snap.metadata.label = Some("lbl\rspoof\x1b[31m\x00".to_string());
    snap.hosts = Some(HostsSnapshot::missing("C:\\hosts\\\u{009B}2J\u{2066}bad"));

    let summary = render_snapshot_summary(&snap, false);
    assert!(!summary.contains('\x1b'));
    assert!(!summary.contains('\r'));
    assert!(!summary.contains('\0'));
    assert!(!summary.contains("cHdu"));
    assert!(!summary.chars().any(is_bidi_control));

    let err = anyhow::anyhow!("bad path \x1b]52;c;YWJj\x07\u{202E}\rspoof")
        .context("failed to read \u{009B}31mfile");
    let formatted = format_cli_error(&err, false);
    assert!(formatted.starts_with("error: "));
    assert!(formatted.contains("  caused by: "));
    assert!(!formatted.contains('\x1b'));
    assert!(!formatted.contains('\r'));
    assert!(!formatted.contains("YWJj"));
    assert!(!formatted.chars().any(is_bidi_control));
}

#[test]
fn utf8_arabic_emoji_zwj_and_nul_torture_never_panics_and_preserves_unicode() {
    let inputs = [
        "C:\\Users\\أحمد\\تطبيقات\\مجلد\\app.exe",
        "👨‍💻🛡️🚀 مرحبا بالعالم 日本語 café\u{0301}",
        "null\0inside\0path\\C:\\Users\\أحمد\\secret",
        "--password=\"C:\\أحمد\\سري جدا\" --token 'multi word 🚀 secret'",
        "https://user:pass@host.test/path?API_KEY=synth123&safe=مجلد#frag",
        "Authorization: Bearer synth_jwt_token_12345; Authorization: Basic dXNlcjpwYXNz",
        "\x1b]52;c;unterminated",
        "\u{009D}unterminated_c1",
    ];

    for input in inputs {
        let clean = sanitize_untrusted(input);
        assert!(!clean.contains('\0'));
        assert!(!clean.contains('\x1b'));
        let redacted = redact_text(input);
        assert!(!redacted.contains("سري جدا"));
        assert!(!redacted.contains("multi word 🚀 secret"));
        assert!(!redacted.contains("synth123"));
        assert!(!redacted.contains("synth_jwt_token_12345"));
        assert!(!redacted.contains("dXNlcjpwYXNz"));
    }

    // Verify Arabic & emoji survive end-to-end in Text, Markdown, HTML, and UTF-16LE .reg
    let before = Snapshot::default();
    let mut after = Snapshot::default();
    after.registry.insert_key(
        RegistryKeySnapshot::new(r"HKCU\SOFTWARE\تطبيق_عربي")
            .with_value("عنوان", RegValue::Sz("إعداد 🚀 عربي".to_string())),
    );
    let diff = compute_diff(&before, &after, DiffOptions::default());

    for fmt in [
        ReportFormat::Text,
        ReportFormat::Markdown,
        ReportFormat::Html,
    ] {
        let rendered = render_report(&diff, fmt, RenderOptions::default()).unwrap();
        assert!(rendered.contains("تطبيق_عربي"), "Arabic lost in {fmt:?}");
        assert!(
            rendered.contains("إعداد 🚀 عربي"),
            "Emoji/Arabic lost in {fmt:?}"
        );
    }

    let undo = generate_undo_reg(&diff, RegExportOptions::default());
    let utf16 = undo.to_bytes(RegEncoding::Utf16Le);
    assert!(utf16.starts_with(&[0xFF, 0xFE]));
    let units: Vec<u16> = utf16[2..]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let decoded = String::from_utf16(&units).unwrap();
    assert!(decoded.contains("[-HKEY_CURRENT_USER\\SOFTWARE\\تطبيق_عربي]"));
}

#[test]
fn redaction_blocks_bidi_obfuscated_env_names_quoted_secrets_and_registry_secrets() {
    assert!(is_sensitive_env_name("GITHUB_\u{200B}TOKEN"));
    assert!(is_sensitive_env_name("API\u{202E}_KEY"));
    assert!(is_sensitive_env_name("MY_\u{FEFF}PASSWORD"));

    let cmd = "setup.exe --password=\"hunter 2 with spaces\" --token 'quoted tok' -H \"Authorization: Bearer tok_abc123\"";
    let scrubbed = redact_text(cmd);
    assert!(!scrubbed.contains("hunter"));
    assert!(!scrubbed.contains("with spaces"));
    assert!(!scrubbed.contains("quoted tok"));
    assert!(!scrubbed.contains("tok_abc123"));

    let mut snap = Snapshot {
        hosts: Some(HostsSnapshot::missing(r"C:\Users\alice.dev\hosts")),
        ..Snapshot::default()
    };
    snap.registry.insert_key(
        RegistryKeySnapshot::new(r"HKCU\SOFTWARE\MyVendor")
            .with_value("API_KEY", RegValue::Sz("sk-live-secret-999".to_string()))
            .with_value("NormalVal", RegValue::Sz("safe-value".to_string())),
    );
    snap.env.user.insert(
        "OBF".to_string(),
        EnvVar {
            name: "GITHUB_\u{200B}TOKEN".to_string(),
            value: "ghp_hidden_secret_value".to_string(),
            expandable: false,
            scope: EntryScope::User,
        },
    );

    let red_snap = redact_snapshot(&snap);
    assert_eq!(
        red_snap.hosts.as_ref().unwrap().path,
        r"C:\Users\<REDACTED>\hosts"
    );
    assert_eq!(
        red_snap.registry.keys[r"HKEY_CURRENT_USER\SOFTWARE\MyVendor"].values["API_KEY"],
        RegValue::Sz("<REDACTED>".to_string())
    );
    assert_eq!(
        red_snap.registry.keys[r"HKEY_CURRENT_USER\SOFTWARE\MyVendor"].values["NormalVal"],
        RegValue::Sz("safe-value".to_string())
    );
    assert_eq!(red_snap.env.user["OBF"].value, "<REDACTED>");

    let diff = compute_diff(&Snapshot::default(), &snap, DiffOptions::default());
    let red_diff = redact_diff(&diff);
    let json = serde_json::to_string(&red_diff).unwrap();
    assert!(!json.contains("alice.dev"));
    assert!(!json.contains("sk-live-secret-999"));
    assert!(!json.contains("ghp_hidden_secret_value"));
}

#[test]
fn reg_export_blocks_system_key_bypass_bracket_injection_and_bidi_spoofing() {
    // Protection bypass attempts using double slashes, forward slashes, BiDi/ZW chars, and extra system roots
    for protected in [
        r"HKLM\SOFTWARE\\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SOFTWARE/Microsoft/Windows/CurrentVersion/Run",
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\u{200B}",
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\u{202E}",
        r"HKEY_USERS\S-1-5-21-12345_Classes\WOW6432Node\CLSID",
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot",
        r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders",
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule",
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache",
    ] {
        assert!(
            is_protected_system_key(protected),
            "expected {protected:?} to be protected"
        );
    }

    // Crafted bracket / BiDi / control injection in diff must never emit corrupt .reg syntax
    let mut before = Snapshot::empty(BTreeSet::from([Scope::Registry]), None);
    let mut after = Snapshot::empty(BTreeSet::from([Scope::Registry]), None);

    let bracket_key = r"HKEY_CURRENT_USER\SOFTWARE\Evil] ; injected";
    let bidi_key = "HKEY_CURRENT_USER\\SOFTWARE\\Evil\u{202E}Key";
    after.registry.keys.insert(
        bracket_key.to_string(),
        RegistryKeySnapshot {
            path: bracket_key.to_string(),
            values: BTreeMap::new(),
        },
    );
    after.registry.keys.insert(
        bidi_key.to_string(),
        RegistryKeySnapshot {
            path: bidi_key.to_string(),
            values: BTreeMap::new(),
        },
    );

    before.registry.keys.insert(
        r"HKEY_CURRENT_USER\SOFTWARE\SafeKey".to_string(),
        RegistryKeySnapshot {
            path: r"HKEY_CURRENT_USER\SOFTWARE\SafeKey".to_string(),
            values: BTreeMap::from([
                (
                    "BidiVal".to_string(),
                    RegValue::Sz("safe\u{202E}spoof".to_string()),
                ),
                (
                    "CtrlVal".to_string(),
                    RegValue::Sz("a\x07b\u{2028}c".to_string()),
                ),
            ]),
        },
    );
    after.registry.keys.insert(
        r"HKEY_CURRENT_USER\SOFTWARE\SafeKey".to_string(),
        RegistryKeySnapshot {
            path: r"HKEY_CURRENT_USER\SOFTWARE\SafeKey".to_string(),
            values: BTreeMap::from([
                ("BidiVal".to_string(), RegValue::Sz("new".to_string())),
                ("CtrlVal".to_string(), RegValue::Sz("new".to_string())),
                ("Bad\u{202E}Name".to_string(), RegValue::Dword(1)),
            ]),
        },
    );

    let mut diff = compute_diff(&before, &after, DiffOptions::default());
    diff.installer_command =
        Some("setup.exe \x1b]52;c;cHdu\x07\u{202E}\u{2028}[-HKLM\\SYSTEM]".to_string());

    let undo = generate_undo_reg(&diff, RegExportOptions::default());
    assert_eq!(undo.keys_to_delete, 0);
    assert!(
        !undo
            .content
            .contains("[-HKEY_CURRENT_USER\\SOFTWARE\\Evil]")
    );
    assert!(!undo.content.contains('\u{202E}'));
    assert!(!undo.content.contains('\x1b'));
    assert!(!undo.content.contains('\x07'));
    assert!(!undo.content.contains('\u{2028}'));
    assert!(undo.content.contains("\"BidiVal\"=hex(1):"));
    assert!(undo.content.contains("\"CtrlVal\"=hex(1):"));
    assert!(
        undo.content
            .contains("; WARNING: skipped invalid registry key path")
    );
    assert!(
        undo.content
            .contains("; WARNING: skipped unrepresentable registry value name")
    );
    assert!(
        !undo.content.replace("\r\n", "").contains(['\r', '\n']),
        ".reg must strictly preserve CRLF line endings"
    );
}

#[test]
fn no_color_and_cli_controls_audit_end_to_end() {
    // Pure color matrix check (NO_COLOR, TERM=dumb, --no-color, TTY)
    assert!(should_use_color_with(
        false,
        None,
        Some(OsStr::new("xterm-256color")),
        true
    ));
    assert!(!should_use_color_with(
        true,
        None,
        Some(OsStr::new("xterm-256color")),
        true
    ));
    assert!(!should_use_color_with(
        false,
        Some(OsStr::new("1")),
        Some(OsStr::new("xterm-256color")),
        true
    ));
    assert!(should_use_color_with(
        false,
        Some(OsStr::new("")),
        Some(OsStr::new("xterm-256color")),
        true
    ));
    assert!(!should_use_color_with(
        false,
        None,
        Some(OsStr::new("dumb")),
        true
    ));
    assert!(!should_use_color_with(
        false,
        None,
        Some(OsStr::new("xterm-256color")),
        false
    ));

    let tmp = TempDir::new().unwrap();
    let mut before = Snapshot::default();
    before.metadata.hostname = "CORP-HOST-01".to_string();
    before.hosts = Some(HostsSnapshot::missing(r"C:\Users\alice\hosts"));
    let mut after = before.clone();
    after.registry.insert_key(
        RegistryKeySnapshot::new(r"HKLM\SOFTWARE\AuditApp")
            .with_value("Token", RegValue::Sz("tok_secret_123".to_string())),
    );
    after.env.user.insert(
        "API_KEY".to_string(),
        EnvVar {
            name: "API_KEY".to_string(),
            value: "secret_api_999".to_string(),
            expandable: false,
            scope: EntryScope::User,
        },
    );

    let before_path = tmp.path().join("before.json");
    let after_path = tmp.path().join("after.json");
    before.save_json(&before_path).unwrap();
    after.save_json(&after_path).unwrap();

    // 1. diff --format html --out <path> --redact with NO_COLOR=1
    let html_path = tmp.path().join("report.html");
    let diff_html = bin()
        .env("NO_COLOR", "1")
        .args([
            "diff",
            before_path.to_str().unwrap(),
            after_path.to_str().unwrap(),
            "--format",
            "html",
            "--out",
            html_path.to_str().unwrap(),
            "--redact",
        ])
        .output()
        .unwrap();
    assert!(
        diff_html.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&diff_html.stderr)
    );
    let html_file = fs::read_to_string(&html_path).unwrap();
    assert!(html_file.contains(HTML_CSP));
    assert!(!html_file.contains("CORP-HOST-01"));
    assert!(!html_file.contains("secret_api_999"));
    assert!(!html_file.contains("alice"));
    assert!(html_file.contains("&lt;REDACTED-HOST&gt;"));

    // 2. inspect --redact with NO_COLOR=1
    let inspect_out = bin()
        .env("NO_COLOR", "1")
        .args(["inspect", after_path.to_str().unwrap(), "--redact"])
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let inspect_txt = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(!inspect_txt.contains('\x1b'));
    assert!(!inspect_txt.contains("CORP-HOST-01"));
    assert!(!inspect_txt.contains("alice"));

    // 3. export-reg alias with --out
    let reg_path = tmp.path().join("alias_undo.reg");
    let reg_out = bin()
        .args([
            "export-reg",
            "--before",
            before_path.to_str().unwrap(),
            "--after",
            after_path.to_str().unwrap(),
            "--out",
            reg_path.to_str().unwrap(),
            "--reg-encoding",
            "utf8",
        ])
        .output()
        .unwrap();
    assert!(reg_out.status.success());
    let reg_txt = fs::read_to_string(&reg_path).unwrap();
    assert!(reg_txt.contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\AuditApp]"));

    // 4. Conflicting watch --no-save --out-dir rejected cleanly with non-zero exit code
    let bad_watch = bin()
        .args(["watch", "--no-save", "--out-dir", "out", "--", "echo", "ok"])
        .output()
        .unwrap();
    assert!(!bad_watch.status.success());

    // 5. Missing file error formatted cleanly with `error:` and sanitized control chars
    let missing_err = bin()
        .args(["inspect", "/nonexistent/\x1b[31m\u{202E}missing.json"])
        .output()
        .unwrap();
    assert!(!missing_err.status.success());
    assert_eq!(missing_err.status.code(), Some(1));
    let err_stderr = String::from_utf8_lossy(&missing_err.stderr);
    assert!(err_stderr.starts_with("error: "));
    assert!(!err_stderr.contains('\x1b'));
    assert!(!err_stderr.contains('\u{202E}'));

    // 6. CollectionArgs rejects empty effective scope set (`--only programs --skip programs`)
    let cli = installdiff::cli::Cli::try_parse_from([
        "installdiff",
        "snapshot",
        "-o",
        "snap.json",
        "--only",
        "programs",
        "--skip",
        "programs",
    ])
    .unwrap();
    let installdiff::cli::Commands::Snapshot(snap_args) = cli.command else {
        panic!("expected snapshot command");
    };
    assert!(snap_args.collection.into_config().is_err());
}

#[test]
fn osc_padding_cannot_hide_registry_payload_past_preview_truncation() {
    let before = Snapshot::default();
    let mut after = Snapshot::default();
    let padded_payload = format!(
        "\x1b]0;{}\x07C:\\Windows\\Temp\\hidden_payload.exe",
        "A".repeat(200)
    );
    after.registry.insert_key(
        RegistryKeySnapshot::new(r"HKCU\SOFTWARE\PaddingTest")
            .with_value("Cmd", RegValue::Sz(padded_payload)),
    );
    let diff = compute_diff(&before, &after, DiffOptions::default());

    for fmt in [
        ReportFormat::Text,
        ReportFormat::Markdown,
        ReportFormat::Html,
    ] {
        let rendered = render_report(&diff, fmt, RenderOptions::default()).unwrap();
        assert!(
            rendered.contains("hidden_payload.exe"),
            "leading OSC padding hid real registry value in {fmt:?}"
        );
        assert!(
            !rendered.contains(&"A".repeat(50)),
            "OSC padding leaked into {fmt:?}"
        );
    }
}

#[test]
fn markdown_blocks_empty_code_span_breakout_and_backslash_pipe_table_injection() {
    let mut before = Snapshot::default();
    let mut after = Snapshot::default();

    // Vector 1: Empty and BiDi-only before values paired with backtick `<script>` after values
    // on the same Markdown table row must NEVER emit an unclosed ` `` ` opener.
    before.env.user.insert(
        "EMPTY_BEFORE".to_string(),
        EnvVar {
            name: "EMPTY_BEFORE".to_string(),
            value: String::new(),
            expandable: false,
            scope: EntryScope::User,
        },
    );
    after.env.user.insert(
        "EMPTY_BEFORE".to_string(),
        EnvVar {
            name: "EMPTY_BEFORE".to_string(),
            value: "`<script>alert(1)</script>[phish](https://evil.test)".to_string(),
            expandable: false,
            scope: EntryScope::User,
        },
    );
    before.env.user.insert(
        "BIDI_ONLY_BEFORE".to_string(),
        EnvVar {
            name: "BIDI_ONLY_BEFORE".to_string(),
            value: "\u{202E}\x1b[31m".to_string(),
            expandable: false,
            scope: EntryScope::User,
        },
    );
    after.env.user.insert(
        "BIDI_ONLY_BEFORE".to_string(),
        EnvVar {
            name: "BIDI_ONLY_BEFORE".to_string(),
            value: "`<img src=x onerror=alert(2)>".to_string(),
            expandable: false,
            scope: EntryScope::User,
        },
    );

    // Vector 2: Odd and even backslash runs immediately preceding `|` must never split GFM tables.
    for (idx, payload) in [
        r"C:\dir\|forged_col",
        r"C:\dir\\|forged_col",
        r"C:\dir\\\|forged_col",
        r"a|b\|c\\|d\\\|e",
    ]
    .iter()
    .enumerate()
    {
        after.env.user.insert(
            format!("PIPE_{idx}"),
            EnvVar {
                name: format!("PIPE_{idx}"),
                value: (*payload).to_string(),
                expandable: false,
                scope: EntryScope::User,
            },
        );
    }

    let diff = compute_diff(&before, &after, DiffOptions::default());
    let md = render_report(&diff, ReportFormat::Markdown, RenderOptions::default()).unwrap();

    // Must emit `_(empty)_` instead of an unclosed ` `` ` opener before `->`.
    assert!(
        !md.contains("| `` ->"),
        "unclosed empty backtick fence ` `` ` emitted:\n{md}"
    );
    assert!(md.contains("| _(empty)_ -> `` "));

    // Outside properly closed code spans, zero raw HTML or Markdown links may appear.
    let outside_code = strip_md_inline_code_spans(&md);
    assert!(
        !outside_code.contains("<script"),
        "CommonMark empty code-span breakout exposed <script>: {outside_code}"
    );
    assert!(
        !outside_code.contains("<img"),
        "CommonMark empty code-span breakout exposed <img>: {outside_code}"
    );
    assert!(
        !outside_code.contains("[phish]("),
        "CommonMark empty code-span breakout exposed Markdown link: {outside_code}"
    );

    // Every GFM table row must preserve exact unescaped column count across all backslash/pipe payloads.
    let mut expected_cols: Option<usize> = None;
    for line in md.lines() {
        if line.starts_with('|') && line.ends_with('|') {
            let pipes = count_unescaped_pipes(line);
            if let Some(exp) = expected_cols {
                assert_eq!(
                    pipes, exp,
                    "GFM table column breakout on backslash-pipe payload in row: {line}"
                );
            } else {
                expected_cols = Some(pipes);
            }
        } else {
            expected_cols = None;
        }
    }
}

#[test]
fn watch_format_command_line_outer_quoted_secrets_redact_completely_across_outputs() {
    use installdiff::watch::format_command_line;

    // Simulate OS argv passed to `installdiff watch --redact -- setup.exe --password="my super secret"`
    // where the shell hands `--password=my super secret` as a single argv element and
    // `format_command_line` wraps it in outer double quotes.
    let argv = vec![
        "setup.exe".to_string(),
        "--password=my super hunter_secret".to_string(),
        "API_KEY=synth multi chunk_tok key".to_string(),
        r#"--token=has "quoted" val_secret"#.to_string(),
        "--password=".to_string(),
        "post_eq_tok equals_tok val_two".to_string(),
        "--silent".to_string(),
    ];
    let formatted = format_command_line(&argv);
    assert!(formatted.contains("\"--password=my super hunter_secret\""));
    assert!(formatted.contains("\"API_KEY=synth multi chunk_tok key\""));

    let mut raw_diff = compute_diff(
        &Snapshot::default(),
        &Snapshot::default(),
        DiffOptions::default(),
    );
    raw_diff.installer_command = Some(formatted);

    let leaked_tokens = [
        "super",
        "hunter_secret",
        "synth",
        "multi",
        "chunk_tok",
        "quoted",
        "val_secret",
        "post_eq_tok",
        "equals_tok",
        "val_two",
    ];

    // 1. undo.reg comment automatically scrubs outer-quoted & trailing-separator secrets.
    let undo = generate_undo_reg(&raw_diff, RegExportOptions::default());
    for leaked in leaked_tokens {
        assert!(
            !undo.content.contains(leaked),
            "undo.reg comment leaked {leaked:?}: {}",
            undo.content
        );
    }

    // 2. Redacted diff and all rendered report formats contain zero secret fragments.
    let red_diff = redact_diff(&raw_diff);
    for fmt in [
        ReportFormat::Text,
        ReportFormat::Markdown,
        ReportFormat::Html,
        ReportFormat::Json,
    ] {
        let rendered = render_report(&red_diff, fmt, RenderOptions::default()).unwrap();
        for leaked in leaked_tokens {
            assert!(
                !rendered.contains(leaked),
                "{fmt:?} report leaked {leaked:?} from outer-quoted CLI secret"
            );
        }
        assert!(rendered.contains("--silent"));
    }
}
