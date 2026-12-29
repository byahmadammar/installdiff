use std::fmt::Write as _;
use std::path::Path;

use crate::config::{
    Scope, is_registry_path_at_max_depth, is_registry_path_covered, registry_provenance_matches,
};
use crate::diff::{RegistryValueChange, SnapshotDiff};
use crate::error::Result;
use crate::model::{CollectionWarning, RegValue, encode_multi_sz_utf16le, encode_utf16le_nul};

/// Output text encoding for exported Windows `.reg` files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegEncoding {
    /// Standard Windows Registry Editor Version 5.00 encoding (UTF-16LE with BOM `FF FE`).
    /// Preserves all Unicode paths and characters (including Arabic, CJK, etc.) in `regedit.exe`.
    #[default]
    Utf16Le,
    /// UTF-8 encoding without BOM (convenient for inspecting in CLI tools / CI pipelines).
    Utf8,
}

/// Formatting options for undo `.reg` generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegExportOptions {
    pub encoding: RegEncoding,
    pub include_comments: bool,
}

impl Default for RegExportOptions {
    fn default() -> Self {
        Self {
            encoding: RegEncoding::Utf16Le,
            include_comments: true,
        }
    }
}

/// Generated Windows Registry Editor Version 5.00 undo script and summary counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoRegExport {
    /// Complete `.reg` script content using `\r\n` (CRLF) line endings.
    pub content: String,
    pub keys_to_delete: usize,
    pub keys_to_recreate: usize,
    pub values_to_delete: usize,
    pub values_to_restore: usize,
}

impl UndoRegExport {
    /// Returns `true` when there are no registry operations to undo.
    pub const fn is_empty(&self) -> bool {
        self.keys_to_delete == 0
            && self.keys_to_recreate == 0
            && self.values_to_delete == 0
            && self.values_to_restore == 0
    }

    /// Encodes the `.reg` script into raw bytes according to the requested `RegEncoding`.
    pub fn to_bytes(&self, encoding: RegEncoding) -> Vec<u8> {
        match encoding {
            RegEncoding::Utf8 => self.content.as_bytes().to_vec(),
            RegEncoding::Utf16Le => {
                let mut out = Vec::with_capacity(2 + self.content.len() * 2);
                // UTF-16LE Byte Order Mark required by regedit.exe for Unicode v5.00 files.
                out.extend_from_slice(&[0xFF, 0xFE]);
                for unit in self.content.encode_utf16() {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                out
            }
        }
    }

    /// Writes the encoded `.reg` file atomically to disk, creating parent directories if necessary.
    pub fn write_to_file(&self, path: &Path, encoding: RegEncoding) -> Result<()> {
        let bytes = self.to_bytes(encoding);
        crate::atomic_io::write_bytes_atomic(path, &bytes)
    }
}

const CANONICAL_HIVES: &[&str] = &[
    "HKEY_LOCAL_MACHINE",
    "HKEY_CURRENT_USER",
    "HKEY_CLASSES_ROOT",
    "HKEY_USERS",
    "HKEY_CURRENT_CONFIG",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValidatedKeyPath<'a> {
    HiveRoot(&'a str),
    Subkey(&'a str),
}

fn has_unsafe_reg_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{2028}' | '\u{2029}')
            || crate::sanitize::is_bidi_control(c)
    })
}

/// Strictly validates a registry key path before emitting `[path]` or `[-path]` in `.reg` output.
/// Rejects control/NUL/BiDi characters, `[`/`]` header brackets, leading/trailing whitespace,
/// trailing `\`, empty path components, or non-canonical hive prefixes.
fn validate_reg_key_path(path: &str) -> std::result::Result<ValidatedKeyPath<'_>, &'static str> {
    if has_unsafe_reg_control_or_bidi(path) {
        return Err("contains control, NUL, line-separator, or BiDi override character");
    }
    if path.contains(['[', ']']) {
        return Err("contains bracket character invalid in .reg section header");
    }
    if path.is_empty() || path != path.trim() || path.ends_with('\\') {
        return Err("empty, has surrounding whitespace, or ends with backslash");
    }

    if CANONICAL_HIVES.contains(&path) {
        return Ok(ValidatedKeyPath::HiveRoot(path));
    }

    let Some((hive, rest)) = path.split_once('\\') else {
        return Err("missing canonical Windows hive prefix");
    };
    if !CANONICAL_HIVES.contains(&hive) {
        return Err(
            "hive must be one of HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, HKEY_CLASSES_ROOT, HKEY_USERS, HKEY_CURRENT_CONFIG",
        );
    }
    if rest.is_empty() || rest.starts_with('\\') || rest.contains("\\\\") {
        return Err("empty registry subkey component");
    }
    Ok(ValidatedKeyPath::Subkey(path))
}

fn normalize_hive_alias(hive_upper: &str) -> &str {
    match hive_upper {
        "HKLM" => "HKEY_LOCAL_MACHINE",
        "HKCU" => "HKEY_CURRENT_USER",
        "HKCR" => "HKEY_CLASSES_ROOT",
        "HKU" => "HKEY_USERS",
        "HKCC" => "HKEY_CURRENT_CONFIG",
        other => other,
    }
}

/// Normalizes a registry path for fail-closed protection checks: strips invisible/BiDi format
/// chars, converts `/` to `\`, collapses repeated backslashes, trims outer whitespace/slashes,
/// and uppercases ASCII.
fn normalize_for_protection_check(path: &str) -> String {
    let stripped: String = path
        .chars()
        .filter(|&c| !crate::sanitize::is_invisible_format_char(c))
        .map(|c| if c == '/' { '\\' } else { c })
        .collect();
    let trimmed = stripped.trim().trim_matches('\\');
    let mut collapsed = String::with_capacity(trimmed.len());
    let mut prev_slash = false;
    for ch in trimmed.chars() {
        if ch == '\\' {
            if !prev_slash {
                collapsed.push('\\');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch.to_ascii_uppercase());
            prev_slash = false;
        }
    }
    collapsed
}

/// Returns `true` if `path` names a Windows hive root, depth-1 OS root, or core system container
/// that must NEVER be recursively deleted via `[-key]` in an undo `.reg` file.
pub fn is_protected_system_key(path: &str) -> bool {
    let upper = normalize_for_protection_check(path);
    if upper.is_empty() {
        return true;
    }

    if CANONICAL_HIVES.contains(&normalize_hive_alias(&upper)) {
        return true;
    }

    let Some((raw_hive, rest)) = upper.split_once('\\') else {
        return true;
    };
    let hive = normalize_hive_alias(raw_hive);

    if rest.is_empty() {
        return true;
    }

    // Depth-1 roots under HKLM/HKCU/HKU/HKCC are OS/hive roots; HKCR depth-1 protects built-in OS containers.
    if !rest.contains('\\') {
        return if hive == "HKEY_CLASSES_ROOT" {
            matches!(
                rest,
                "*" | "ALLFILESYSTEMOBJECTS"
                    | "APPLICATIONS"
                    | "APPID"
                    | "CLSID"
                    | "DIRECTORY"
                    | "DRIVE"
                    | "FOLDER"
                    | "INSTALLER"
                    | "INTERFACE"
                    | "MIME"
                    | "PROTOCOLS"
                    | "SYSTEMFILEASSOCIATIONS"
                    | "TYPELIB"
                    | "UNKNOWN"
                    | "EXEFILE"
                    | "BATFILE"
                    | "CMDFILE"
                    | "COMFILE"
                    | "DLLFILE"
                    | "LNKFILE"
                    | "REGFILE"
                    | "TXTFILE"
                    | "VBSFILE"
                    | "PS1FILE"
                    | ".EXE"
                    | ".DLL"
                    | ".COM"
                    | ".BAT"
                    | ".CMD"
                    | ".PS1"
                    | ".LNK"
                    | ".REG"
                    | ".MSI"
                    | ".VBS"
            )
        } else {
            true
        };
    }

    // Map HKEY_USERS\<SID>\<subpath> (including `<SID>_Classes`) onto user-hive protection rules.
    if hive == "HKEY_USERS" {
        if let Some((sid, user_rest)) = rest.split_once('\\') {
            if !user_rest.contains('\\') {
                return true;
            }
            if sid.ends_with("_CLASSES") {
                return is_protected_classes_subpath(user_rest);
            }
            return is_protected_user_subpath(user_rest);
        }
        return true;
    }

    if hive == "HKEY_CURRENT_USER" {
        return is_protected_user_subpath(rest);
    }

    if hive == "HKEY_LOCAL_MACHINE" {
        if let Some(sys_rest) = strip_system_controlset_prefix(rest) {
            return matches!(
                sys_rest,
                "" | "CONTROL"
                    | "CONTROL\\LSA"
                    | "CONTROL\\SAFEBOOT"
                    | "CONTROL\\SECURITYPROVIDERS"
                    | "CONTROL\\SESSION MANAGER"
                    | "CONTROL\\SESSION MANAGER\\ENVIRONMENT"
                    | "SERVICES"
                    | "HARDWARE PROFILES"
                    | "HARDWARE PROFILES\\CURRENT"
            );
        }
        return is_protected_software_subpath(rest);
    }

    if hive == "HKEY_CLASSES_ROOT" {
        return is_protected_classes_subpath(rest);
    }

    false
}

fn is_protected_classes_subpath(rest_upper: &str) -> bool {
    matches!(
        rest_upper,
        "CLSID" | "APPID" | "INTERFACE" | "TYPELIB" | "WOW6432NODE" | "WOW6432NODE\\CLSID"
    )
}

fn strip_system_controlset_prefix(rest_upper: &str) -> Option<&str> {
    if rest_upper == "SYSTEM\\CURRENTCONTROLSET" {
        return Some("");
    }
    if let Some(after) = rest_upper.strip_prefix("SYSTEM\\CURRENTCONTROLSET\\") {
        return Some(after);
    }
    if let Some(after_sys) = rest_upper.strip_prefix("SYSTEM\\CONTROLSET") {
        let digits_end = after_sys.bytes().take_while(u8::is_ascii_digit).count();
        if digits_end > 0 {
            let tail = &after_sys[digits_end..];
            if tail.is_empty() {
                return Some("");
            }
            if let Some(after) = tail.strip_prefix('\\') {
                return Some(after);
            }
        }
    }
    None
}

fn is_protected_user_subpath(rest_upper: &str) -> bool {
    if matches!(rest_upper, "ENVIRONMENT" | "VOLATILE ENVIRONMENT") {
        return true;
    }
    is_protected_software_subpath(rest_upper)
}

fn is_protected_software_subpath(rest_upper: &str) -> bool {
    if matches!(
        rest_upper,
        "SOFTWARE"
            | "SOFTWARE\\MICROSOFT"
            | "SOFTWARE\\WOW6432NODE"
            | "SOFTWARE\\WOW6432NODE\\MICROSOFT"
            | "SOFTWARE\\CLASSES"
            | "SOFTWARE\\WOW6432NODE\\CLASSES"
            | "SOFTWARE\\POLICIES"
            | "SOFTWARE\\POLICIES\\MICROSOFT"
            | "SOFTWARE\\WOW6432NODE\\POLICIES"
            | "SOFTWARE\\WOW6432NODE\\POLICIES\\MICROSOFT"
    ) {
        return true;
    }

    let sub = rest_upper
        .strip_prefix("SOFTWARE\\WOW6432NODE\\")
        .or_else(|| rest_upper.strip_prefix("SOFTWARE\\"));
    let Some(sub) = sub else {
        return false;
    };

    matches!(
        sub,
        "MICROSOFT"
            | "CLASSES"
            | "CLASSES\\*"
            | "CLASSES\\CLSID"
            | "CLASSES\\APPID"
            | "CLASSES\\INTERFACE"
            | "CLASSES\\TYPELIB"
            | "POLICIES"
            | "POLICIES\\MICROSOFT"
            | "MICROSOFT\\WINDOWS"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUNONCE"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUNONCEEX"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\UNINSTALL"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\APP PATHS"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES\\EXPLORER"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES\\EXPLORER\\RUN"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\EXPLORER"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\EXPLORER\\SHELLICONOVERLAYIDENTIFIERS"
            | "MICROSOFT\\WINDOWS\\CURRENTVERSION\\EXPLORER\\BROWSER HELPER OBJECTS"
            | "MICROSOFT\\WINDOWS NT"
            | "MICROSOFT\\WINDOWS NT\\CURRENTVERSION"
            | "MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS"
            | "MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\SILENTPROCESSEXIT"
            | "MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON"
            | "MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\SCHEDULE"
            | "MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\SCHEDULE\\TASKCACHE"
    )
}

/// Returns `true` if `key_path` matches or lies beneath an unreadable registry warning target
/// (case-insensitive, Windows backslash path boundaries).
fn matches_unreadable_registry_target(key_path: &str, warning_target: &str) -> bool {
    let key_upper = key_path.trim_end_matches('\\').to_ascii_uppercase();
    let warn_upper = warning_target.trim_end_matches('\\').to_ascii_uppercase();
    if warn_upper.is_empty() {
        return false;
    }
    key_upper == warn_upper
        || key_upper
            .strip_prefix(&warn_upper)
            .is_some_and(|rest| rest.starts_with('\\'))
}

fn is_subtree_unreadable_warning(warning: &CollectionWarning) -> bool {
    warning.scope == Scope::Registry && !warning.message.starts_with("skipped registry value ")
}

/// Sanitizes arbitrary text for inclusion in a single `;` `.reg` comment line so
/// newlines, NULs, ANSI/OSC escapes, and `BiDi` overrides can never break out into active `.reg`
/// directives, violate CRLF endings, or spoof human review.
fn sanitize_reg_comment_line(input: &str) -> String {
    crate::sanitize::sanitize_untrusted(input)
}

/// Generates a Windows Registry Editor Version 5.00 undo `.reg` script that reverts
/// every captured registry change in `diff` back to the "before" state.
pub fn generate_undo_reg(diff: &SnapshotDiff, options: RegExportOptions) -> UndoRegExport {
    let has_scope_metadata =
        !diff.before_metadata.scopes.is_empty() || !diff.after_metadata.scopes.is_empty();
    let before_missing_registry_scope = has_scope_metadata
        && !diff.before_metadata.scopes.contains(&Scope::Registry)
        && diff.after_metadata.scopes.contains(&Scope::Registry);
    let after_missing_registry_scope = has_scope_metadata
        && diff.before_metadata.scopes.contains(&Scope::Registry)
        && !diff.after_metadata.scopes.contains(&Scope::Registry);

    let before_targets_missing_for_after = diff.before_metadata.registry_targets.is_empty()
        && !diff.after_metadata.registry_targets.is_empty();
    let after_targets_missing_for_before = diff.after_metadata.registry_targets.is_empty()
        && !diff.before_metadata.registry_targets.is_empty();
    let targets_differ = !diff.before_metadata.registry_targets.is_empty()
        && !diff.after_metadata.registry_targets.is_empty()
        && !registry_provenance_matches(
            &diff.before_metadata.registry_targets,
            &diff.before_metadata.registry_excludes,
            &diff.after_metadata.registry_targets,
            &diff.after_metadata.registry_excludes,
        );

    let before_truncated_globally = diff
        .before_warnings
        .iter()
        .any(|w| w.scope == Scope::Registry && w.message.contains("max_reg_keys"));
    let after_truncated_globally = diff
        .after_warnings
        .iter()
        .any(|w| w.scope == Scope::Registry && w.message.contains("max_reg_keys"));

    let unreadable_before_targets: Vec<&str> = diff
        .before_warnings
        .iter()
        .filter(|w| is_subtree_unreadable_warning(w))
        .map(|w| w.target.as_str())
        .collect();
    let unreadable_after_targets: Vec<&str> = diff
        .after_warnings
        .iter()
        .filter(|w| is_subtree_unreadable_warning(w))
        .map(|w| w.target.as_str())
        .collect();

    let mut safety_notices: Vec<String> = Vec::new();
    let mut keys_to_delete = 0usize;
    let mut keys_to_recreate = 0usize;
    let mut values_to_delete = 0usize;
    let mut values_to_restore = 0usize;
    let mut body = String::new();

    // 1. Key deletions (added keys)
    if before_missing_registry_scope {
        safety_notices.push(
            "; SAFETY GUARD: Key deletions omitted because the BEFORE snapshot did not capture the registry scope."
                .to_string(),
        );
    } else if before_targets_missing_for_after {
        safety_notices.push(
            "; SAFETY GUARD: Key deletions omitted because the BEFORE snapshot lacks registry watch target provenance while AFTER defines watch targets."
                .to_string(),
        );
    } else if before_truncated_globally {
        safety_notices.push(
            "; SAFETY GUARD: Key deletions omitted because the BEFORE snapshot hit max_reg_keys truncation."
                .to_string(),
        );
    } else {
        let raw_top_added_keys = diff.registry.top_level_added_keys();
        let mut deletion_directives: Vec<String> = Vec::new();

        for key in raw_top_added_keys {
            if unreadable_before_targets
                .iter()
                .any(|target| matches_unreadable_registry_target(&key.path, target))
            {
                safety_notices.push(format!(
                    "; SAFETY GUARD: Skipped deleting {} because it was unreadable in the BEFORE snapshot.",
                    sanitize_reg_comment_line(&key.path)
                ));
                continue;
            }
            if targets_differ
                && !is_registry_path_covered(
                    &key.path,
                    &diff.before_metadata.registry_targets,
                    &diff.before_metadata.registry_excludes,
                )
            {
                safety_notices.push(format!(
                    "; SAFETY GUARD: Skipped deleting {} because it was not covered by BEFORE registry watch targets/excludes.",
                    sanitize_reg_comment_line(&key.path)
                ));
                continue;
            }

            let validated = match validate_reg_key_path(&key.path) {
                Ok(v) => v,
                Err(reason) => {
                    let _ = write!(
                        body,
                        "; WARNING: skipped invalid registry key path ({reason}): {}\r\n\r\n",
                        sanitize_reg_comment_line(&key.path)
                    );
                    continue;
                }
            };

            if is_protected_system_key(&key.path) {
                let safe_path = sanitize_reg_comment_line(&key.path);
                let _ = write!(
                    body,
                    "; WARNING: refused protected system key deletion: {safe_path}\r\n"
                );
                if matches!(validated, ValidatedKeyPath::Subkey(_)) && !key.values.is_empty() {
                    let mut val_ops = String::new();
                    let mut val_warnings = String::new();
                    for name in key.values.keys() {
                        if let Some(lhs) = try_format_value_name(name) {
                            let _ = write!(val_ops, "{lhs}=-\r\n");
                            values_to_delete += 1;
                        } else {
                            let _ = write!(
                                val_warnings,
                                "; WARNING: skipped unrepresentable registry value name containing CR/LF/NUL: {}\r\n",
                                sanitize_reg_comment_line(name)
                            );
                        }
                    }
                    if !val_warnings.is_empty() {
                        body.push_str(&val_warnings);
                    }
                    if val_ops.is_empty() {
                        body.push_str("\r\n");
                    } else {
                        let _ = write!(body, "[{}]\r\n{val_ops}\r\n", key.path);
                    }
                } else {
                    body.push_str("\r\n");
                }
                continue;
            }

            if let ValidatedKeyPath::Subkey(valid_path) = validated {
                deletion_directives.push(format!("[-{valid_path}]\r\n\r\n"));
                keys_to_delete += 1;
            }
        }

        if !deletion_directives.is_empty() {
            if options.include_comments {
                body.push_str("; === Remove registry keys added during installation ===\r\n");
            }
            for directive in deletion_directives {
                body.push_str(&directive);
            }
        }
    }

    // 2. Key recreations (removed keys)
    if after_missing_registry_scope {
        safety_notices.push(
            "; SAFETY GUARD: Key recreations omitted because the AFTER snapshot did not capture the registry scope."
                .to_string(),
        );
    } else if after_targets_missing_for_before {
        safety_notices.push(
            "; SAFETY GUARD: Key recreations omitted because the AFTER snapshot lacks registry watch target provenance while BEFORE defines watch targets."
                .to_string(),
        );
    } else if after_truncated_globally {
        safety_notices.push(
            "; SAFETY GUARD: Key recreations omitted because the AFTER snapshot hit max_reg_keys truncation."
                .to_string(),
        );
    } else {
        let raw_removed_keys = diff.registry.removed_keys_parent_first();
        let mut recreate_section = String::new();

        for key in raw_removed_keys {
            if unreadable_after_targets
                .iter()
                .any(|target| matches_unreadable_registry_target(&key.path, target))
            {
                safety_notices.push(format!(
                    "; SAFETY GUARD: Skipped recreating {} because it was unreadable in the AFTER snapshot.",
                    sanitize_reg_comment_line(&key.path)
                ));
                continue;
            }
            if targets_differ
                && !is_registry_path_covered(
                    &key.path,
                    &diff.after_metadata.registry_targets,
                    &diff.after_metadata.registry_excludes,
                )
            {
                safety_notices.push(format!(
                    "; SAFETY GUARD: Skipped recreating {} because it was not covered by AFTER registry watch targets/excludes.",
                    sanitize_reg_comment_line(&key.path)
                ));
                continue;
            }

            match validate_reg_key_path(&key.path) {
                Ok(ValidatedKeyPath::Subkey(valid_path)) => {
                    if !diff.before_metadata.registry_targets.is_empty()
                        && is_registry_path_at_max_depth(
                            valid_path,
                            &diff.before_metadata.registry_targets,
                        )
                    {
                        let _ = write!(
                            recreate_section,
                            "; WARNING: {} sits at watch target max_depth; deeper child subkeys were not captured and will not be restored.\r\n",
                            sanitize_reg_comment_line(valid_path)
                        );
                    }
                    let _ = write!(recreate_section, "[{valid_path}]\r\n");
                    keys_to_recreate += 1;
                    for (name, value) in &key.values {
                        if write_value_assignment(&mut recreate_section, name, value) {
                            values_to_restore += 1;
                        }
                    }
                    recreate_section.push_str("\r\n");
                }
                Ok(ValidatedKeyPath::HiveRoot(_)) => {
                    let _ = write!(
                        recreate_section,
                        "; WARNING: skipped invalid registry hive root recreation: {}\r\n\r\n",
                        sanitize_reg_comment_line(&key.path)
                    );
                }
                Err(reason) => {
                    let _ = write!(
                        recreate_section,
                        "; WARNING: skipped invalid registry key path ({reason}): {}\r\n\r\n",
                        sanitize_reg_comment_line(&key.path)
                    );
                }
            }
        }

        if !recreate_section.is_empty() {
            if options.include_comments && keys_to_recreate > 0 {
                body.push_str("; === Recreate registry keys removed during installation ===\r\n");
            }
            body.push_str(&recreate_section);
        }
    }

    // 3. Value-level reversions on modified keys
    if !diff.registry.modified_keys.is_empty() {
        let mut mod_section = String::new();
        let mut mod_value_ops = 0usize;
        for modified_key in &diff.registry.modified_keys {
            let valid_path = match validate_reg_key_path(&modified_key.path) {
                Ok(ValidatedKeyPath::Subkey(valid)) => valid,
                Ok(ValidatedKeyPath::HiveRoot(_)) => {
                    let _ = write!(
                        mod_section,
                        "; WARNING: skipped invalid registry hive root modification: {}\r\n\r\n",
                        sanitize_reg_comment_line(&modified_key.path)
                    );
                    continue;
                }
                Err(reason) => {
                    let _ = write!(
                        mod_section,
                        "; WARNING: skipped invalid registry key path ({reason}): {}\r\n\r\n",
                        sanitize_reg_comment_line(&modified_key.path)
                    );
                    continue;
                }
            };

            let mut key_ops = String::new();
            let mut key_warnings = String::new();
            for change in &modified_key.value_changes {
                match change {
                    RegistryValueChange::Added { name, .. } => {
                        if let Some(lhs) = try_format_value_name(name) {
                            let _ = write!(key_ops, "{lhs}=-\r\n");
                            values_to_delete += 1;
                            mod_value_ops += 1;
                        } else {
                            let _ = write!(
                                key_warnings,
                                "; WARNING: skipped unrepresentable registry value name containing CR/LF/NUL: {}\r\n",
                                sanitize_reg_comment_line(name)
                            );
                        }
                    }
                    RegistryValueChange::Removed { name, value } => {
                        if write_value_assignment(&mut key_ops, name, value) {
                            values_to_restore += 1;
                            mod_value_ops += 1;
                        }
                    }
                    RegistryValueChange::Modified { name, before, .. } => {
                        if write_value_assignment(&mut key_ops, name, before) {
                            values_to_restore += 1;
                            mod_value_ops += 1;
                        }
                    }
                }
            }
            if !key_warnings.is_empty() {
                mod_section.push_str(&key_warnings);
            }
            if !key_ops.is_empty() {
                let _ = write!(mod_section, "[{valid_path}]\r\n{key_ops}\r\n");
            } else if !key_warnings.is_empty() {
                mod_section.push_str("\r\n");
            }
        }

        if !mod_section.is_empty() {
            if options.include_comments && mod_value_ops > 0 {
                body.push_str("; === Revert value changes in existing registry keys ===\r\n");
            }
            body.push_str(&mod_section);
        }
    }

    let mut out = String::new();
    out.push_str("Windows Registry Editor Version 5.00\r\n\r\n");

    if options.include_comments {
        let _ = write!(
            out,
            "; Generated by InstallDiff v{}\r\n",
            env!("CARGO_PKG_VERSION")
        );
        let _ = write!(
            out,
            "; Generated at: {}\r\n",
            diff.generated_at.to_rfc3339()
        );
        if let Some(cmd) = &diff.installer_command {
            let safe_cmd = sanitize_reg_comment_line(&crate::redact::redact_command_line(cmd));
            let _ = write!(out, "; Installer command: {safe_cmd}\r\n");
        }
        out.push_str("; WARNING: Review this file carefully before importing with regedit.exe or `reg import`.\r\n");
        let _ = write!(
            out,
            "; Undo summary: {keys_to_delete} key(s) to delete, {keys_to_recreate} key(s) to recreate, {values_to_delete} value(s) to delete, {values_to_restore} value(s) to restore\r\n\r\n"
        );
    }

    if !safety_notices.is_empty() {
        for notice in &safety_notices {
            out.push_str(notice);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
    }

    out.push_str(&body);

    if keys_to_delete == 0
        && keys_to_recreate == 0
        && values_to_delete == 0
        && values_to_restore == 0
        && options.include_comments
    {
        out.push_str("; No registry changes detected between before and after snapshots.\r\n");
    }

    UndoRegExport {
        content: out,
        keys_to_delete,
        keys_to_recreate,
        values_to_delete,
        values_to_restore,
    }
}

fn write_value_assignment(out: &mut String, name: &str, value: &RegValue) -> bool {
    let Some(lhs) = try_format_value_name(name) else {
        let _ = write!(
            out,
            "; WARNING: skipped unrepresentable registry value name containing CR/LF/NUL: {}\r\n",
            sanitize_reg_comment_line(name)
        );
        return false;
    };
    let prefix = format!("{lhs}=");
    let rhs = format_reg_value(value, prefix.len());
    let _ = write!(out, "{prefix}{rhs}\r\n");
    true
}

/// Formats a registry value name per `.reg` v5.00 rules when representable (`None` if the name
/// contains control/NUL/line-separator/BiDi characters, since `.reg` syntax has no escape for
/// control characters in value names and mutating them would target the wrong registry value).
pub fn try_format_value_name(name: &str) -> Option<String> {
    if name.is_empty() {
        Some("@".to_string())
    } else if has_unsafe_reg_control_or_bidi(name) {
        None
    } else {
        Some(format!("\"{}\"", escape_reg_string(name)))
    }
}

/// Formats a registry value name per `.reg` v5.00 rules:
/// empty string becomes `@`, all named values are quoted with `\` and `"` escaped.
pub fn format_value_name(name: &str) -> String {
    if name.is_empty() {
        "@".to_string()
    } else {
        format!("\"{}\"", escape_reg_string(name))
    }
}

/// Escapes backslashes and double quotes for `.reg` v5.00 string literals and neutralizes raw
/// line breaks / NULs that would corrupt `.reg` syntax.
pub fn escape_reg_string(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\r' | '\n' | '\0' => escaped.push(' '),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Formats a typed `RegValue` into exact Windows Registry Editor v5.00 right-hand-side syntax.
pub fn format_reg_value(value: &RegValue, prefix_len: usize) -> String {
    match value {
        RegValue::Sz(s) => {
            // Literal control, line-separator, NUL, or BiDi override chars inside `"..."` can
            // corrupt `.reg` syntax or spoof human review; encode losslessly as hex(1): UTF-16LE.
            if has_unsafe_reg_control_or_bidi(s) {
                let bytes = encode_utf16le_nul(s);
                format_hex_value("hex(1):", &bytes, prefix_len)
            } else {
                format!("\"{}\"", escape_reg_string(s))
            }
        }
        RegValue::Dword(v) => format!("dword:{v:08x}"),
        RegValue::Binary(bytes) => format_hex_value("hex:", bytes, prefix_len),
        RegValue::ExpandSz(s) => {
            let bytes = encode_utf16le_nul(s);
            format_hex_value("hex(2):", &bytes, prefix_len)
        }
        RegValue::MultiSz(items) => {
            let bytes = encode_multi_sz_utf16le(items);
            format_hex_value("hex(7):", &bytes, prefix_len)
        }
        RegValue::Qword(v) => format_hex_value("hex(b):", &v.to_le_bytes(), prefix_len),
        RegValue::DwordBigEndian(v) => format_hex_value("hex(5):", &v.to_be_bytes(), prefix_len),
        RegValue::None(bytes) => format_hex_value("hex(0):", bytes, prefix_len),
        RegValue::Link(bytes) => format_hex_value("hex(6):", bytes, prefix_len),
        RegValue::ResourceList(bytes) => format_hex_value("hex(8):", bytes, prefix_len),
        RegValue::FullResourceDescriptor(bytes) => format_hex_value("hex(9):", bytes, prefix_len),
        RegValue::ResourceRequirementsList(bytes) => format_hex_value("hex(a):", bytes, prefix_len),
        RegValue::Unknown { type_id, data } => {
            let tag = format!("hex({type_id:x}):");
            format_hex_value(&tag, data, prefix_len)
        }
    }
}

/// Formats hex bytes with `regedit.exe`-compatible 80-column `,\r\n  ` line wrapping.
fn format_hex_value(tag: &str, bytes: &[u8], prefix_len: usize) -> String {
    const WRAP_COL: usize = 78;

    let mut out = String::from(tag);
    if bytes.is_empty() {
        return out;
    }

    let mut col = prefix_len + tag.len();
    for (idx, byte) in bytes.iter().enumerate() {
        let is_last = idx + 1 == bytes.len();
        let token_len = if is_last { 2 } else { 3 }; // "xx" or "xx,"

        if idx > 0 && col + token_len > WRAP_COL {
            out.push_str("\\\r\n  ");
            col = 2;
        }

        let _ = write!(out, "{byte:02x}");
        if !is_last {
            out.push(',');
        }
        col += token_len;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{DiffOptions, compute_diff};
    use crate::model::{RegistryKeySnapshot, Snapshot};

    #[test]
    fn formats_default_value_deletion_and_all_reg_value_types() {
        let mut before = Snapshot::default();
        let mut after = Snapshot::default();

        before.registry.insert_key(
            RegistryKeySnapshot::new(r"HKCU\SOFTWARE\Types")
                .with_value("NoneVal", RegValue::None(vec![]))
                .with_value("BinEmpty", RegValue::Binary(vec![]))
                .with_value("BigEndian", RegValue::DwordBigEndian(0x0102_0304))
                .with_value("LinkVal", RegValue::Link(vec![0xaa, 0xbb]))
                .with_value("ResList", RegValue::ResourceList(vec![0x01]))
                .with_value("FullRes", RegValue::FullResourceDescriptor(vec![0x02]))
                .with_value("ReqRes", RegValue::ResourceRequirementsList(vec![0x03]))
                .with_value(
                    "Custom",
                    RegValue::Unknown {
                        type_id: 0x2a,
                        data: vec![0xde, 0xad],
                    },
                ),
        );
        after.registry.insert_key(
            RegistryKeySnapshot::new(r"HKCU\SOFTWARE\Types")
                .with_value("", RegValue::Sz("added-default".to_string())),
        );

        let diff = compute_diff(&before, &after, DiffOptions::default());
        let undo = generate_undo_reg(
            &diff,
            RegExportOptions {
                encoding: RegEncoding::Utf8,
                include_comments: false,
            },
        );

        assert!(undo.content.contains("@=-\r\n"));
        assert!(undo.content.contains("\"NoneVal\"=hex(0):\r\n"));
        assert!(undo.content.contains("\"BinEmpty\"=hex:\r\n"));
        assert!(
            undo.content
                .contains("\"BigEndian\"=hex(5):01,02,03,04\r\n")
        );
        assert!(undo.content.contains("\"LinkVal\"=hex(6):aa,bb\r\n"));
        assert!(undo.content.contains("\"ResList\"=hex(8):01\r\n"));
        assert!(undo.content.contains("\"FullRes\"=hex(9):02\r\n"));
        assert!(undo.content.contains("\"ReqRes\"=hex(a):03\r\n"));
        assert!(undo.content.contains("\"Custom\"=hex(2a):de,ad\r\n"));
    }

    #[test]
    fn hex_line_wrapping_never_ends_with_trailing_continuation() {
        let data: Vec<u8> = (0u8..120u8).collect();
        let formatted = format_reg_value(&RegValue::Binary(data), 12);
        assert!(formatted.contains(",\\\r\n  "));
        assert!(!formatted.ends_with('\\'));
        assert!(!formatted.ends_with(','));
        for line in formatted.split("\r\n") {
            assert!(line.len() <= 82, "wrapped line too long: {line}");
        }
    }

    #[test]
    fn protected_system_keys_refuse_recursive_deletion_and_emit_value_deletions() {
        use std::collections::{BTreeMap, BTreeSet};

        let before = Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("before".into()));
        let mut after = Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("after".into()));

        for protected in [
            "HKEY_LOCAL_MACHINE",
            "HKEY_CURRENT_USER",
            "HKEY_CLASSES_ROOT",
            "HKEY_USERS",
            "HKEY_CURRENT_CONFIG",
            r"HKEY_LOCAL_MACHINE\SOFTWARE",
            r"HKEY_LOCAL_MACHINE\SYSTEM",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services",
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            r"HKEY_CURRENT_USER\SOFTWARE",
            r"HKEY_CURRENT_USER\SOFTWARE\Classes",
            r"HKEY_CURRENT_USER\Environment",
            r"HKEY_USERS\S-1-5-21-12345\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ] {
            assert!(
                is_protected_system_key(protected),
                "expected {protected} to be protected"
            );
            after.registry.keys.insert(
                protected.to_string(),
                RegistryKeySnapshot {
                    path: protected.to_string(),
                    values: BTreeMap::new(),
                },
            );
        }

        let diff = compute_diff(&before, &after, DiffOptions::default());
        let undo = generate_undo_reg(&diff, RegExportOptions::default());
        assert!(
            undo.content
                .contains("; WARNING: refused protected system key deletion:")
        );
        assert_eq!(undo.keys_to_delete, 0);
        assert!(!undo.content.contains("[-HKEY_LOCAL_MACHINE"));
        assert!(!undo.content.contains("[-HKEY_CURRENT_USER"));
        assert!(!undo.content.contains("[-HKEY_CLASSES_ROOT"));
        assert!(!undo.content.contains("[-HKEY_USERS"));
        assert!(!undo.content.contains("[-HKEY_CURRENT_CONFIG"));

        // Non-protected vendor/app subkeys should still be deleted cleanly when parents existed.
        let mut before_apps = Snapshot::empty(BTreeSet::from([Scope::Registry]), None);
        for parent in [
            r"HKEY_LOCAL_MACHINE\SOFTWARE",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services",
        ] {
            before_apps.registry.keys.insert(
                parent.to_string(),
                RegistryKeySnapshot {
                    path: parent.to_string(),
                    values: BTreeMap::new(),
                },
            );
        }
        let mut after_apps = before_apps.clone();
        after_apps.registry.insert_key(
            RegistryKeySnapshot::new(r"HKLM\SOFTWARE\AcmeSuite")
                .with_value("Installed", RegValue::Dword(1)),
        );
        after_apps.registry.insert_key(
            RegistryKeySnapshot::new(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeSuite",
            )
            .with_value("DisplayName", RegValue::Sz("Acme".to_string())),
        );
        after_apps.registry.insert_key(
            RegistryKeySnapshot::new(r"HKLM\SYSTEM\CurrentControlSet\Services\AcmeSvc")
                .with_value("Type", RegValue::Dword(0x10)),
        );

        let apps_diff = compute_diff(&before_apps, &after_apps, DiffOptions::default());
        let apps_undo = generate_undo_reg(&apps_diff, RegExportOptions::default());
        assert!(
            apps_undo
                .content
                .contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\AcmeSuite]\r\n")
        );
        assert!(
            apps_undo
                .content
                .contains("[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AcmeSuite]\r\n")
        );
        assert!(
            apps_undo.content.contains(
                "[-HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\AcmeSvc]\r\n"
            )
        );
        assert_eq!(apps_undo.keys_to_delete, 3);
        assert_eq!(apps_undo.values_to_delete, 0);

        // When a newly created protected container (e.g. Policies\Explorer\Run) sits under an
        // existing parent, refuse [-key] but emit safe value-level deletions.
        let before_container = Snapshot::empty(BTreeSet::from([Scope::Registry]), None);
        let mut after_container = Snapshot::empty(BTreeSet::from([Scope::Registry]), None);
        after_container.registry.insert_key(
            RegistryKeySnapshot::new(
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            )
            .with_value("AddedRunVal", RegValue::Sz(r"C:\evil.exe".to_string())),
        );
        let container_diff =
            compute_diff(&before_container, &after_container, DiffOptions::default());
        let container_undo = generate_undo_reg(&container_diff, RegExportOptions::default());
        assert!(!container_undo.content.contains(
            "[-HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run]"
        ));
        assert!(container_undo.content.contains(
            "[HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run]\r\n\"AddedRunVal\"=-\r\n"
        ));
        assert_eq!(container_undo.keys_to_delete, 0);
        assert_eq!(container_undo.values_to_delete, 1);

        // Short hive aliases and HKEY_USERS\<SID>\<depth1> roots must also be protected.
        for alias_protected in [
            "HKLM",
            "HKCU",
            "HKCR",
            "HKU",
            "HKCC",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"hklm\system\currentcontrolset\services",
            r"HKCU\Environment",
            r"HKU\S-1-5-21-12345\Control Panel",
            r"HKEY_USERS\S-1-5-21-12345\System",
            r"HKEY_USERS\S-1-5-21-12345\Control Panel",
            r"HKCR\CLSID",
        ] {
            assert!(
                is_protected_system_key(alias_protected),
                "expected alias/depth-1 key {alias_protected} to be protected"
            );
        }
        assert!(!is_protected_system_key(
            r"HKEY_USERS\S-1-5-21-12345\SOFTWARE\AcmeSuite"
        ));
        assert!(!is_protected_system_key(r"HKLM\SOFTWARE\AcmeSuite"));

        // Protected added key whose values are ALL unrepresentable must NOT emit a bare [key] header,
        // and section 3 with only warning comments must NOT emit the "Revert value changes" header.
        let mut before_only_bad = Snapshot::empty(BTreeSet::from([Scope::Registry]), None);
        before_only_bad.registry.insert_key(
            RegistryKeySnapshot::new(r"HKCU\SOFTWARE\Existing")
                .with_value("Keep", RegValue::Dword(1)),
        );
        let mut after_only_bad = Snapshot::empty(BTreeSet::from([Scope::Registry]), None);
        after_only_bad.registry.insert_key(
            RegistryKeySnapshot::new(
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            )
            .with_value("Bad\nRun", RegValue::Sz("x".to_string())),
        );
        after_only_bad.registry.insert_key(
            RegistryKeySnapshot::new(r"HKCU\SOFTWARE\Existing")
                .with_value("Keep", RegValue::Dword(1))
                .with_value("Bad\rMod", RegValue::Sz("y".to_string())),
        );
        let only_bad_diff = compute_diff(&before_only_bad, &after_only_bad, DiffOptions::default());
        let only_bad_undo = generate_undo_reg(&only_bad_diff, RegExportOptions::default());
        assert!(
            !only_bad_undo.content.contains(
                "[HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run]"
            )
        );
        assert!(
            !only_bad_undo
                .content
                .contains("; === Revert value changes in existing registry keys ===")
        );
        assert_eq!(only_bad_undo.values_to_delete, 0);
        assert_eq!(only_bad_undo.values_to_restore, 0);

        // Even when section 1 emits a valid value deletion (values_to_delete == 1), section 3 with
        // only unrepresentable warnings must NOT emit the "Revert value changes" header.
        let mut after_mixed = after_only_bad.clone();
        after_mixed.registry.insert_key(
            RegistryKeySnapshot::new(
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            )
            .with_value("ValidRunVal", RegValue::Sz("ok.exe".to_string())),
        );
        let mixed_diff = compute_diff(&before_only_bad, &after_mixed, DiffOptions::default());
        let mixed_undo = generate_undo_reg(&mixed_diff, RegExportOptions::default());
        assert_eq!(mixed_undo.values_to_delete, 1);
        assert!(mixed_undo.content.contains("\"ValidRunVal\"=-\r\n"));
        assert!(
            !mixed_undo
                .content
                .contains("; === Revert value changes in existing registry keys ===")
        );
    }

    #[test]
    fn rejects_invalid_injected_key_paths_and_unrepresentable_value_names() {
        use std::collections::{BTreeMap, BTreeSet};

        let mut before = Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("before".into()));
        let mut after = Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("after".into()));

        // Maliciously crafted Diff with injected key path & unrepresentable value names.
        let bad_added_path = "HKEY_CURRENT_USER\\SOFTWARE\\Legit]\r\n[-HKEY_LOCAL_MACHINE\\SYSTEM";
        after.registry.keys.insert(
            bad_added_path.to_string(),
            RegistryKeySnapshot {
                path: bad_added_path.to_string(),
                values: BTreeMap::new(),
            },
        );
        after.registry.keys.insert(
            "BOGUS_HIVE\\Foo".to_string(),
            RegistryKeySnapshot {
                path: "BOGUS_HIVE\\Foo".to_string(),
                values: BTreeMap::new(),
            },
        );

        let mut before_mod_vals = BTreeMap::new();
        before_mod_vals.insert("SafeVal".to_string(), RegValue::Dword(1));
        before_mod_vals.insert("Null\0Val".to_string(), RegValue::Sz("old".to_string()));
        before.registry.keys.insert(
            r"HKEY_CURRENT_USER\SOFTWARE\App".to_string(),
            RegistryKeySnapshot {
                path: r"HKEY_CURRENT_USER\SOFTWARE\App".to_string(),
                values: before_mod_vals,
            },
        );

        let mut after_mod_vals = BTreeMap::new();
        after_mod_vals.insert("SafeVal".to_string(), RegValue::Dword(2));
        after_mod_vals.insert("Bad\nName".to_string(), RegValue::Sz("1".to_string()));
        after_mod_vals.insert("Bad\rName".to_string(), RegValue::Sz("2".to_string()));
        after.registry.keys.insert(
            r"HKEY_CURRENT_USER\SOFTWARE\App".to_string(),
            RegistryKeySnapshot {
                path: r"HKEY_CURRENT_USER\SOFTWARE\App".to_string(),
                values: after_mod_vals,
            },
        );

        let diff = compute_diff(&before, &after, DiffOptions::default());
        let undo = generate_undo_reg(&diff, RegExportOptions::default());

        assert!(!undo.content.contains("\n[-HKEY_LOCAL_MACHINE\\SYSTEM]"));
        assert!(!undo.content.contains("[-BOGUS_HIVE"));
        assert!(!undo.content.contains("\"Bad Name\"=-"));
        assert!(!undo.content.contains("\"Null Val\"="));
        assert!(
            undo.content
                .contains("; WARNING: skipped invalid registry key path")
        );
        assert!(
            undo.content
                .contains("; WARNING: skipped unrepresentable registry value name")
        );
        assert!(undo.content.contains("\"SafeVal\"=dword:00000001\r\n"));
        assert_eq!(undo.keys_to_delete, 0);
        assert_eq!(undo.values_to_delete, 0);
        assert_eq!(undo.values_to_restore, 1);
    }

    #[test]
    fn guards_after_warnings_target_mismatches_and_max_depth_removed_keys() {
        use crate::config::RegistryWatchTarget;
        use crate::model::{CollectionWarning, RegistryHive};
        use std::collections::BTreeSet;

        // 1. Removed key unreadable in AFTER snapshot must not be recreated, and removed key at
        //    max_depth emits a warning comment.
        let targets = vec![RegistryWatchTarget::new(
            RegistryHive::HkeyLocalMachine,
            r"SOFTWARE",
            1,
        )];
        let mut before = Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("before".into()));
        before.metadata.registry_targets.clone_from(&targets);
        before.registry.insert_key(
            RegistryKeySnapshot::new(r"HKLM\SOFTWARE\RemovedAtMaxDepth")
                .with_value("Version", RegValue::Sz("1.0".to_string())),
        );
        before.registry.insert_key(
            RegistryKeySnapshot::new(r"HKLM\SOFTWARE\UnreadableInAfter")
                .with_value("Secret", RegValue::Dword(9)),
        );

        let mut after = Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("after".into()));
        after.metadata.registry_targets = targets;
        after.warnings.push(CollectionWarning {
            scope: Scope::Registry,
            target: r"HKEY_LOCAL_MACHINE\SOFTWARE\UnreadableInAfter".to_string(),
            message: "access denied".to_string(),
        });

        let diff = compute_diff(&before, &after, DiffOptions::default());
        let undo = generate_undo_reg(&diff, RegExportOptions::default());

        assert!(
            !undo
                .content
                .contains("[HKEY_LOCAL_MACHINE\\SOFTWARE\\UnreadableInAfter]\r\n")
        );
        assert!(
            undo.content
                .contains("Skipped recreating HKEY_LOCAL_MACHINE\\SOFTWARE\\UnreadableInAfter")
        );
        assert!(
            undo.content
                .contains("[HKEY_LOCAL_MACHINE\\SOFTWARE\\RemovedAtMaxDepth]\r\n")
        );
        assert!(undo.content.contains(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\RemovedAtMaxDepth sits at watch target max_depth"
        ));
        assert_eq!(undo.keys_to_recreate, 1);

        // 2. Mismatched registry targets between BEFORE (AppA@4) and AFTER (Microsoft@3) must NOT
        //    delete unwatched keys in AFTER (neither via compute_diff nor direct generate_undo_reg).
        let mut b_mismatch =
            Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("before".into()));
        b_mismatch.metadata.registry_targets = vec![RegistryWatchTarget::new(
            RegistryHive::HkeyLocalMachine,
            r"SOFTWARE\AppA",
            4,
        )];
        let mut a_mismatch =
            Snapshot::empty(BTreeSet::from([Scope::Registry]), Some("after".into()));
        a_mismatch.metadata.registry_targets = vec![
            RegistryWatchTarget::new(RegistryHive::HkeyLocalMachine, r"SOFTWARE\AppA", 4),
            RegistryWatchTarget::new(RegistryHive::HkeyLocalMachine, r"SOFTWARE\VendorB", 3),
        ];
        a_mismatch.registry.insert_key(
            RegistryKeySnapshot::new(r"HKLM\SOFTWARE\AppA\NewSub")
                .with_value("K", RegValue::Dword(1)),
        );
        a_mismatch.registry.insert_key(
            RegistryKeySnapshot::new(r"HKLM\SOFTWARE\VendorB\PreExisting")
                .with_value("K", RegValue::Dword(2)),
        );

        let mismatch_diff = compute_diff(&b_mismatch, &a_mismatch, DiffOptions::default());
        assert_eq!(mismatch_diff.registry.added_keys.len(), 1);
        assert_eq!(
            mismatch_diff.registry.added_keys[0].path,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\AppA\NewSub"
        );
        let mismatch_undo = generate_undo_reg(&mismatch_diff, RegExportOptions::default());
        assert_eq!(mismatch_undo.keys_to_delete, 1);
        assert!(!mismatch_undo.content.contains("VendorB"));
    }
}
