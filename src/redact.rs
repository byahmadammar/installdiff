//! Privacy redaction helpers for `InstallDiff`.
//!
//! Redacts sensitive environment variable values (in both `env` and duplicated
//! Windows `Environment` registry keys), hostnames, OS usernames in paths, task
//! principals, and inline secrets in installer command lines.

use crate::diff::{
    CollectionDiff, EnvDiff, EnvScopeDiff, FolderDiff, PathDiff, RegistryDiff,
    RegistryKeyModification, RegistryValueChange, SnapshotDiff,
};
use crate::model::{
    CollectionWarning, EnvSnapshot, EnvVar, InstalledProgram, RegValue, RegistryKeySnapshot,
    RegistrySnapshot, ScheduledTask, Snapshot, StartupEntry, TaskAction, WindowsService,
};

const REDACTED: &str = "<REDACTED>";

const SENSITIVE_ENV_EXACT: &[&str] = &[
    "API_KEY",
    "APIKEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "AUTH_TOKEN",
    "ACCESS_TOKEN",
    "REFRESH_TOKEN",
    "CLIENT_SECRET",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "DATABASE_URL",
    "REDIS_URL",
    "MONGODB_URI",
    "CONNECTION_STRING",
];

const SENSITIVE_ENV_SUFFIXES: &[&str] = &[
    "_KEY",
    "_API_KEY",
    "_APIKEY",
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
    "_PASSWD",
    "_PASS",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_PRIVATE_KEY",
    "_CONN_STR",
    "_CONNECTION_STRING",
    "_DSN",
];

/// Returns `true` if an environment variable / Environment registry value name
/// commonly holds secrets, tokens, passwords, or connection credentials.
/// Strips invisible zero-width and `BiDi` format characters prior to matching so
/// obfuscated variable names cannot evade redaction.
pub fn is_sensitive_env_name(name: &str) -> bool {
    let cleaned: String = name
        .chars()
        .filter(|&c| !crate::sanitize::is_invisible_format_char(c))
        .collect();
    let upper = cleaned.trim().to_ascii_uppercase();
    if upper.is_empty() || upper == "PATH" || upper == "PATHEXT" || upper == "PUBLIC" {
        return false;
    }
    if SENSITIVE_ENV_EXACT.contains(&upper.as_str()) {
        return true;
    }
    SENSITIVE_ENV_SUFFIXES
        .iter()
        .any(|suffix| upper.ends_with(suffix))
        || upper.starts_with("AWS_SECRET")
        || upper.starts_with("AWS_SESSION")
}

/// Returns `true` if a canonical Windows Registry key path stores persistent
/// Machine or User environment variables.
pub fn is_environment_registry_key(path: &str) -> bool {
    let norm = path.trim().replace('/', "\\").to_ascii_uppercase();
    norm == r"HKEY_CURRENT_USER\ENVIRONMENT"
        || norm == r"HKCU\ENVIRONMENT"
        || norm
            == r"HKEY_LOCAL_MACHINE\SYSTEM\CURRENTCONTROLSET\CONTROL\SESSION MANAGER\ENVIRONMENT"
        || norm == r"HKLM\SYSTEM\CURRENTCONTROLSET\CONTROL\SESSION MANAGER\ENVIRONMENT"
}

/// Sanitizes installer command lines by masking URL credentials, query secrets,
/// Bearer/Basic authorization headers, and common CLI password/token/license-key arguments.
pub fn redact_command_line(input: &str) -> String {
    let step1 = redact_url_credentials(input);
    let step2 = redact_query_secrets(&step1);
    let step3 = redact_bearer_tokens(&step2);
    redact_cli_secrets(&step3)
}

/// Redacts OS user profile paths (`C:\Users\<user>`, `/Users/<user>`, `/home/<user>`)
/// and inline credentials in free-form text.
pub fn redact_text(input: &str) -> String {
    let step1 = redact_user_profile_paths(input);
    redact_command_line(&step1)
}

/// Returns a privacy-redacted clone of `snapshot`.
pub fn redact_snapshot(snapshot: &Snapshot) -> Snapshot {
    let mut out = snapshot.clone();
    out.metadata.hostname = "<REDACTED-HOST>".to_string();
    for p in &mut out.programs {
        redact_program(p);
    }
    for s in &mut out.services {
        redact_service(s);
    }
    for t in &mut out.scheduled_tasks {
        redact_task(t);
    }
    for e in &mut out.startup_entries {
        redact_startup(e);
    }
    redact_registry_snapshot(&mut out.registry);
    redact_env_snapshot(&mut out.env);
    if let Some(ref mut hosts) = out.hosts {
        hosts.path = redact_text(&hosts.path);
    }
    for f in &mut out.folders {
        f.root_path = redact_text(&f.root_path);
    }
    for w in &mut out.warnings {
        redact_warning(w);
    }
    out
}

/// Returns a privacy-redacted clone of `diff` suitable for external sharing.
pub fn redact_diff(diff: &SnapshotDiff) -> SnapshotDiff {
    let mut out = diff.clone();
    out.before_metadata.hostname = "<REDACTED-HOST>".to_string();
    out.after_metadata.hostname = "<REDACTED-HOST>".to_string();
    if let Some(ref mut cmd) = out.installer_command {
        *cmd = redact_text(cmd);
    }
    redact_collection_diff(&mut out.programs, redact_program);
    redact_collection_diff(&mut out.services, redact_service);
    redact_collection_diff(&mut out.scheduled_tasks, redact_task);
    redact_collection_diff(&mut out.startup_entries, redact_startup);
    redact_registry_diff(&mut out.registry);
    redact_env_diff(&mut out.env);
    if let Some(ref mut hosts) = out.hosts {
        hosts.path = redact_text(&hosts.path);
    }
    for folder in &mut out.folders {
        redact_folder_diff(folder);
    }
    for w in &mut out.before_warnings {
        redact_warning(w);
    }
    for w in &mut out.after_warnings {
        redact_warning(w);
    }
    out
}

fn redact_collection_diff<T>(diff: &mut CollectionDiff<T>, f: fn(&mut T)) {
    for item in &mut diff.added {
        f(item);
    }
    for item in &mut diff.removed {
        f(item);
    }
    for m in &mut diff.modified {
        f(&mut m.before);
        f(&mut m.after);
    }
}

fn redact_program(p: &mut InstalledProgram) {
    if let Some(ref mut loc) = p.install_location {
        *loc = redact_text(loc);
    }
    if let Some(ref mut u) = p.uninstall_string {
        *u = redact_text(u);
    }
    if let Some(ref mut q) = p.quiet_uninstall_string {
        *q = redact_text(q);
    }
}

fn redact_service(s: &mut WindowsService) {
    if let Some(ref mut bin) = s.binary_path {
        *bin = redact_text(bin);
    }
    if let Some(ref mut dll) = s.service_dll {
        *dll = redact_text(dll);
    }
    if let Some(ref mut fail_cmd) = s.failure_command {
        *fail_cmd = redact_text(fail_cmd);
    }
    if let Some(ref mut acct) = s.account {
        *acct = redact_principal(acct);
    }
    if let Some(ref mut desc) = s.description {
        *desc = redact_text(desc);
    }
}

fn redact_task(t: &mut ScheduledTask) {
    if let Some(ref mut author) = t.author {
        *author = redact_principal(author);
    }
    if let Some(ref mut desc) = t.description {
        *desc = redact_text(desc);
    }
    if let Some(ref mut user_id) = t.user_id {
        *user_id = redact_principal(user_id);
    }
    for action in &mut t.actions {
        match action {
            TaskAction::Exec {
                command,
                arguments,
                working_directory,
            } => {
                *command = redact_text(command);
                if let Some(args) = arguments {
                    *args = redact_text(args);
                }
                if let Some(wd) = working_directory {
                    *wd = redact_text(wd);
                }
            }
            TaskAction::ComHandler { data, .. } => {
                if let Some(d) = data {
                    *d = redact_text(d);
                }
            }
            TaskAction::Other { detail, .. } => {
                if let Some(d) = detail {
                    *d = redact_text(d);
                }
            }
        }
    }
}

fn redact_startup(e: &mut StartupEntry) {
    e.command = redact_text(&e.command);
    e.location = redact_text(&e.location);
}

fn redact_folder_diff(f: &mut FolderDiff) {
    f.root_path = redact_text(&f.root_path);
}

fn redact_warning(w: &mut CollectionWarning) {
    w.target = redact_text(&w.target);
    w.message = redact_text(&w.message);
}

fn redact_env_var(v: &mut EnvVar) {
    if is_sensitive_env_name(&v.name) {
        v.value = REDACTED.to_string();
    } else {
        v.value = redact_text(&v.value);
    }
}

fn redact_env_snapshot(env: &mut EnvSnapshot) {
    for var in env.machine.values_mut() {
        redact_env_var(var);
    }
    for var in env.user.values_mut() {
        redact_env_var(var);
    }
}

fn redact_path_diff(p: &mut PathDiff) {
    for item in &mut p.added {
        *item = redact_text(item);
    }
    for item in &mut p.removed {
        *item = redact_text(item);
    }
    if let Some(ref mut raw) = p.before_raw {
        *raw = redact_text(raw);
    }
    if let Some(ref mut raw) = p.after_raw {
        *raw = redact_text(raw);
    }
}

fn redact_env_scope_diff(scope: &mut EnvScopeDiff) {
    redact_path_diff(&mut scope.path);
    for v in &mut scope.added {
        redact_env_var(v);
    }
    for v in &mut scope.removed {
        redact_env_var(v);
    }
    for m in &mut scope.modified {
        redact_env_var(&mut m.before);
        redact_env_var(&mut m.after);
    }
}

fn redact_env_diff(env: &mut EnvDiff) {
    redact_env_scope_diff(&mut env.machine);
    redact_env_scope_diff(&mut env.user);
}

fn redact_reg_value(_key_path: &str, value_name: &str, value: &mut RegValue) {
    let force_secret = is_sensitive_env_name(value_name);
    match value {
        RegValue::Sz(s) | RegValue::ExpandSz(s) => {
            if force_secret {
                *s = REDACTED.to_string();
            } else {
                *s = redact_text(s);
            }
        }
        RegValue::MultiSz(items) => {
            if force_secret {
                *items = vec![REDACTED.to_string()];
            } else {
                for item in items {
                    *item = redact_text(item);
                }
            }
        }
        _ => {}
    }
}

fn redact_registry_key(key: &mut RegistryKeySnapshot) {
    let key_path = key.path.clone();
    for (name, val) in &mut key.values {
        redact_reg_value(&key_path, name, val);
    }
}

fn redact_registry_snapshot(reg: &mut RegistrySnapshot) {
    for key in reg.keys.values_mut() {
        redact_registry_key(key);
    }
}

fn redact_registry_diff(reg: &mut RegistryDiff) {
    for key in &mut reg.added_keys {
        redact_registry_key(key);
    }
    for key in &mut reg.removed_keys {
        redact_registry_key(key);
    }
    for key_mod in &mut reg.modified_keys {
        redact_registry_key_mod(key_mod);
    }
}

fn redact_registry_key_mod(key_mod: &mut RegistryKeyModification) {
    let key_path = key_mod.path.clone();
    for change in &mut key_mod.value_changes {
        match change {
            RegistryValueChange::Added { name, value }
            | RegistryValueChange::Removed { name, value } => {
                redact_reg_value(&key_path, name, value);
            }
            RegistryValueChange::Modified {
                name,
                before,
                after,
            } => {
                redact_reg_value(&key_path, name, before);
                redact_reg_value(&key_path, name, after);
            }
        }
    }
}

fn redact_principal(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let upper = trimmed.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "LOCALSYSTEM"
            | "SYSTEM"
            | "NT AUTHORITY\\SYSTEM"
            | "NT AUTHORITY\\LOCALSERVICE"
            | "NT AUTHORITY\\NETWORKSERVICE"
            | "LOCALSERVICE"
            | "NETWORKSERVICE"
    ) {
        return trimmed.to_string();
    }
    if let Some((domain, _)) = trimmed.split_once('\\') {
        return format!("{domain}\\{REDACTED}");
    }
    if upper.starts_with("S-1-5-21-") {
        return "S-1-5-21-<REDACTED>".to_string();
    }
    REDACTED.to_string()
}

fn is_system_profile_name(seg: &str) -> bool {
    matches!(
        seg.to_ascii_lowercase().as_str(),
        "public" | "default" | "default user" | "all users" | "shared"
    )
}

fn redact_user_profile_paths(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if i + 9 <= bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
            && bytes[i + 3..i + 8].eq_ignore_ascii_case(b"users")
            && (bytes[i + 8] == b'\\' || bytes[i + 8] == b'/')
        {
            let prefix_end = i + 9;
            let seg_end = scan_path_segment(input, prefix_end);
            let seg = &input[prefix_end..seg_end];
            if !seg.is_empty() && seg != REDACTED && !is_system_profile_name(seg) {
                out.push_str(&input[i..prefix_end]);
                out.push_str(REDACTED);
                i = seg_end;
                continue;
            }
        }

        let prev_is_boundary = i == 0
            || !bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'_'
                && bytes[i - 1] != b'-';
        if prev_is_boundary && bytes[i] == b'/' {
            let mut matched = false;
            for marker in ["/Users/", "/home/"] {
                if input[i..].starts_with(marker) {
                    let prefix_end = i + marker.len();
                    let seg_end = scan_path_segment(input, prefix_end);
                    let seg = &input[prefix_end..seg_end];
                    if !seg.is_empty() && seg != REDACTED && !is_system_profile_name(seg) {
                        out.push_str(marker);
                        out.push_str(REDACTED);
                        i = seg_end;
                        matched = true;
                        break;
                    }
                }
            }
            if matched {
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn scan_path_segment(input: &str, start: usize) -> usize {
    let bytes = input.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b'\\' | b'/' | b'"' | b'\'' | b',' | b';' | b')' | b']' | b'>' | b'|'
            )
        {
            break;
        }
        end += 1;
    }
    end
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while let Some(rel) = input[cursor..].find("://") {
        let scheme_end = cursor + rel + 3;
        out.push_str(&input[cursor..scheme_end]);

        let rest = &input[scheme_end..];
        let auth_end = rest
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];

        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            let host = &authority[at_pos..];
            if let Some(colon_pos) = userinfo.find(':') {
                out.push_str(&userinfo[..=colon_pos]);
                out.push_str(REDACTED);
                out.push_str(host);
            } else {
                out.push_str(REDACTED);
                out.push_str(host);
            }
            cursor = scheme_end + auth_end;
        } else {
            cursor = scheme_end;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_query_secrets(input: &str) -> String {
    const SENSITIVE_PARAMS: &[&str] = &[
        "api_key=",
        "apikey=",
        "access_token=",
        "auth_token=",
        "token=",
        "secret=",
        "password=",
        "passwd=",
        "sig=",
        "signature=",
        "key=",
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let at_param_start = i > 0 && matches!(bytes[i - 1], b'?' | b'&');
        if at_param_start {
            let remaining = &bytes[i..];
            let mut matched_len = None;
            for param in SENSITIVE_PARAMS {
                let pbytes = param.as_bytes();
                if remaining.len() >= pbytes.len()
                    && remaining[..pbytes.len()].eq_ignore_ascii_case(pbytes)
                {
                    matched_len = Some(pbytes.len());
                    break;
                }
            }
            if let Some(plen) = matched_len {
                out.push_str(&input[i..i + plen]);
                out.push_str(REDACTED);
                i += plen;
                while i < bytes.len()
                    && !matches!(bytes[i], b'&' | b'#' | b'"' | b'\'')
                    && !bytes[i].is_ascii_whitespace()
                {
                    i += 1;
                }
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary {
            let remaining = &bytes[i..];
            let matched_prefix = if remaining.len() > 7
                && remaining[..6].eq_ignore_ascii_case(b"bearer")
                && matches!(remaining[6], b' ' | b'\t')
            {
                Some(6)
            } else if remaining.len() > 14
                && remaining[..14].eq_ignore_ascii_case(b"authorization:")
            {
                let mut ws = 14;
                while ws < remaining.len() && matches!(remaining[ws], b' ' | b'\t') {
                    ws += 1;
                }
                if remaining[ws..].len() > 6
                    && remaining[ws..ws + 5].eq_ignore_ascii_case(b"basic")
                    && matches!(remaining[ws + 5], b' ' | b'\t')
                {
                    Some(ws + 5)
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(prefix_len) = matched_prefix {
                let mut ws_end = i + prefix_len;
                while ws_end < bytes.len() && matches!(bytes[ws_end], b' ' | b'\t') {
                    ws_end += 1;
                }
                if ws_end < bytes.len()
                    && !bytes[ws_end].is_ascii_whitespace()
                    && !matches!(bytes[ws_end], b'"' | b'\'')
                {
                    out.push_str(&input[i..ws_end]);
                    out.push_str(REDACTED);
                    i = ws_end;
                    while i < bytes.len()
                        && !bytes[i].is_ascii_whitespace()
                        && !matches!(bytes[i], b'"' | b'\'' | b',' | b';')
                    {
                        i += 1;
                    }
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn scan_quoted_value(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 1 < bytes.len()
            && (bytes[i + 1] == quote || bytes[i + 1] == b'\\')
        {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            return i;
        }
        i += 1;
    }
    i
}

fn redact_cli_secrets(input: &str) -> String {
    const SECRET_FLAGS: &[&str] = &[
        "--password",
        "--passwd",
        "--pass",
        "--token",
        "--api-key",
        "--apikey",
        "--secret",
        "--auth-token",
        "--license-key",
        "--key",
        "-password",
        "/password",
        "/pass",
        "/token",
        "/key",
        "/licensekey",
        "/license",
    ];

    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            out.push(bytes[i] as char);
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let tok_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let tok = &input[tok_start..i];
        let tok_lower = tok.to_ascii_lowercase();

        if let Some(sep_idx) = tok.find(['=', ':']) {
            let lhs = tok[..sep_idx]
                .to_ascii_lowercase()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_string();
            let is_secret_lhs = SECRET_FLAGS.contains(&lhs.as_str()) || is_sensitive_env_name(&lhs);
            if is_secret_lhs {
                let outer_quote = if matches!(bytes[tok_start], b'"' | b'\'') {
                    Some(bytes[tok_start])
                } else {
                    None
                };

                if let Some(q) = outer_quote {
                    let quote_end = scan_quoted_value(bytes, tok_start);
                    // Only treat as outer-quoted flag=value when the opening quote spans past `=`/`:`
                    // (e.g. `"--password=my super secret"` from `watch::format_command_line`).
                    if quote_end > tok_start + sep_idx + 1 {
                        i = quote_end;
                        out.push_str(&tok[..=sep_idx]);
                        out.push_str(REDACTED);
                        if i > tok_start + sep_idx + 1 && bytes[i - 1] == q {
                            out.push(q as char);
                        }
                        continue;
                    }
                }

                if sep_idx + 1 < tok.len() {
                    let val_start = tok_start + sep_idx + 1;
                    if matches!(bytes[val_start], b'"' | b'\'') {
                        i = scan_quoted_value(bytes, val_start);
                    }
                    out.push_str(&tok[..=sep_idx]);
                    out.push_str(REDACTED);
                    continue;
                }

                // Trailing `=` or `:` followed by a space-separated value (e.g. `--password= "my secret"`).
                out.push_str(tok);
                let ws_start = i;
                while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                    i += 1;
                }
                if i > ws_start && i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    out.push_str(&input[ws_start..i]);
                    if matches!(bytes[i], b'"' | b'\'') {
                        i = scan_quoted_value(bytes, i);
                    } else {
                        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                            i += 1;
                        }
                    }
                    out.push_str(REDACTED);
                } else {
                    i = ws_start;
                }
                continue;
            }
        }

        let trimmed = tok_lower.trim_matches(|c| c == '"' || c == '\'');
        if SECRET_FLAGS.contains(&trimmed) {
            out.push_str(tok);
            let ws_start = i;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i > ws_start && i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                out.push_str(&input[ws_start..i]);
                if matches!(bytes[i], b'"' | b'\'') {
                    i = scan_quoted_value(bytes, i);
                } else {
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                }
                out.push_str(REDACTED);
            } else {
                i = ws_start;
            }
            continue;
        }

        out.push_str(tok);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_sensitive_env_names_and_environment_keys() {
        assert!(is_sensitive_env_name("GITHUB_TOKEN"));
        assert!(is_sensitive_env_name("OPENAI_API_KEY"));
        assert!(is_sensitive_env_name("AWS_SECRET_ACCESS_KEY"));
        assert!(is_sensitive_env_name("DATABASE_URL"));
        assert!(is_sensitive_env_name("MY_SERVICE_PASSWORD"));
        assert!(!is_sensitive_env_name("PATH"));
        assert!(!is_sensitive_env_name("JAVA_HOME"));
        assert!(is_environment_registry_key(
            r"HKEY_CURRENT_USER\Environment"
        ));
        assert!(is_environment_registry_key(
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
        ));
    }

    #[test]
    fn redacts_installer_cli_secrets_and_user_paths() {
        let cmd = r"setup.exe /S /PASSWORD=SynthPass99 --token synth_tok_123 /KEY=LIC-SYNTH-9999 -D=C:\Users\alice.dev\App";
        let scrubbed = redact_text(cmd);
        assert!(!scrubbed.contains("SynthPass99"));
        assert!(!scrubbed.contains("synth_tok_123"));
        assert!(!scrubbed.contains("LIC-SYNTH-9999"));
        assert!(!scrubbed.contains("alice.dev"));
        assert!(scrubbed.contains("/PASSWORD=<REDACTED>"));
        assert!(scrubbed.contains("--token <REDACTED>"));
        assert!(scrubbed.contains("/KEY=<REDACTED>"));
        assert!(scrubbed.contains(r"C:\Users\<REDACTED>\App"));
    }

    #[test]
    fn redacts_user_paths_and_survives_multibyte_utf8_windows_paths() {
        for input in [
            r"C:\مجلد\app.exe",
            r"C:\日本語\app.exe",
            r"D:/éééé/tool.exe",
            r"C:\Users\أحمد\AppData\Local\Demo\demo.exe",
            r"C:\Users\Public\app.exe",
        ] {
            let out = redact_text(input);
            if input.contains(r"Users\أحمد") {
                assert_eq!(out, r"C:\Users\<REDACTED>\AppData\Local\Demo\demo.exe");
            } else {
                assert_eq!(out, input);
            }
        }
    }

    #[test]
    fn redacts_outer_quoted_and_trailing_separator_cli_secrets() {
        let cmd = concat!(
            r#"setup.exe "--password=my super hunter_pw" "#,
            r#"'API_KEY=another multi chunk_alpha tok_val' "#,
            r#""--token=has \"escaped\" chunk_beta" "#,
            r#"--password= "spaced confidential_val" "#,
            r#"--api-key= unquoted_next "#,
            r#"--secret="" "#,
            r#""--key"=direct_after_quoted_lhs --silent"#
        );
        let scrubbed = redact_command_line(cmd);
        for leaked in [
            "my",
            "super",
            "hunter_pw",
            "another",
            "multi",
            "chunk_alpha",
            "tok_val",
            "escaped",
            "chunk_beta",
            "spaced",
            "confidential_val",
            "unquoted_next",
            "direct_after_quoted_lhs",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "leaked token {leaked:?} in: {scrubbed}"
            );
        }
        assert!(scrubbed.contains("\"--password=<REDACTED>\""));
        assert!(scrubbed.contains("'API_KEY=<REDACTED>'"));
        assert!(scrubbed.contains("\"--token=<REDACTED>\""));
        assert!(scrubbed.contains("--password= <REDACTED>"));
        assert!(scrubbed.contains("--api-key= <REDACTED>"));
        assert!(scrubbed.contains("--secret=<REDACTED>"));
        assert!(scrubbed.contains("\"--key\"=<REDACTED>"));
        assert!(scrubbed.contains("--silent"));
    }
}
