use std::fmt::Write as _;
use std::path::Path;

use crate::diff::{RegistryValueChange, SnapshotDiff};
use crate::error::Result;
use crate::model::{RegValue, encode_multi_sz_utf16le, encode_utf16le_nul};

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

/// Sanitizes arbitrary command text for inclusion in a single `;` `.reg` comment line so
/// newlines or NULs can never break out into active `.reg` directives or violate CRLF endings.
fn sanitize_reg_comment_line(input: &str) -> String {
    input.replace("\r\n", " ").replace(['\r', '\n', '\0'], " ")
}

/// Generates a Windows Registry Editor Version 5.00 undo `.reg` script that reverts
/// every captured registry change in `diff` back to the "before" state.
pub fn generate_undo_reg(diff: &SnapshotDiff, options: RegExportOptions) -> UndoRegExport {
    let before_missing_registry_scope = (!diff.before_metadata.scopes.is_empty()
        || !diff.after_metadata.scopes.is_empty())
        && !diff
            .before_metadata
            .scopes
            .contains(&crate::config::Scope::Registry)
        && diff
            .after_metadata
            .scopes
            .contains(&crate::config::Scope::Registry);

    let unreadable_before_targets: Vec<&str> = diff
        .before_warnings
        .iter()
        .filter(|w| w.scope == crate::config::Scope::Registry)
        .map(|w| w.target.as_str())
        .collect();

    let raw_top_added_keys = diff.registry.top_level_added_keys();
    let mut top_added_keys = Vec::new();
    let mut skipped_unreadable_deletions = Vec::new();
    if !before_missing_registry_scope {
        for key in raw_top_added_keys {
            if unreadable_before_targets
                .iter()
                .any(|target| matches_unreadable_registry_target(&key.path, target))
            {
                skipped_unreadable_deletions.push(key);
            } else {
                top_added_keys.push(key);
            }
        }
    }

    let removed_keys = diff.registry.removed_keys_parent_first();

    let keys_to_delete = top_added_keys.len();
    let keys_to_recreate = removed_keys.len();
    let mut values_to_delete = 0usize;
    let mut values_to_restore = 0usize;

    for key in &removed_keys {
        values_to_restore += key.values.len();
    }
    for modified_key in &diff.registry.modified_keys {
        for change in &modified_key.value_changes {
            match change {
                RegistryValueChange::Added { .. } => values_to_delete += 1,
                RegistryValueChange::Removed { .. } | RegistryValueChange::Modified { .. } => {
                    values_to_restore += 1;
                }
            }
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
        if before_missing_registry_scope {
            out.push_str("; SAFETY GUARD: Key deletions omitted because the BEFORE snapshot did not capture the registry scope.\r\n\r\n");
        }
        for skipped in &skipped_unreadable_deletions {
            let _ = write!(
                out,
                "; SAFETY GUARD: Skipped deleting {} because it was unreadable in the BEFORE snapshot.\r\n",
                sanitize_reg_comment_line(&skipped.path)
            );
        }
        if !skipped_unreadable_deletions.is_empty() {
            out.push_str("\r\n");
        }
    }

    if !top_added_keys.is_empty() {
        if options.include_comments {
            out.push_str("; === Remove registry keys added during installation ===\r\n");
        }
        for key in &top_added_keys {
            let _ = write!(out, "[-{}]\r\n\r\n", key.path);
        }
    }

    if !removed_keys.is_empty() {
        if options.include_comments {
            out.push_str("; === Recreate registry keys removed during installation ===\r\n");
        }
        for key in &removed_keys {
            let _ = write!(out, "[{}]\r\n", key.path);
            for (name, value) in &key.values {
                write_value_assignment(&mut out, name, value);
            }
            out.push_str("\r\n");
        }
    }

    if !diff.registry.modified_keys.is_empty() {
        if options.include_comments {
            out.push_str("; === Revert value changes in existing registry keys ===\r\n");
        }
        for modified_key in &diff.registry.modified_keys {
            let _ = write!(out, "[{}]\r\n", modified_key.path);
            for change in &modified_key.value_changes {
                match change {
                    RegistryValueChange::Added { name, .. } => {
                        let lhs = format_value_name(name);
                        let _ = write!(out, "{lhs}=-\r\n");
                    }
                    RegistryValueChange::Removed { name, value } => {
                        write_value_assignment(&mut out, name, value);
                    }
                    RegistryValueChange::Modified { name, before, .. } => {
                        write_value_assignment(&mut out, name, before);
                    }
                }
            }
            out.push_str("\r\n");
        }
    }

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

fn write_value_assignment(out: &mut String, name: &str, value: &RegValue) {
    let lhs = format_value_name(name);
    let prefix = format!("{lhs}=");
    let rhs = format_reg_value(value, prefix.len());
    let _ = write!(out, "{prefix}{rhs}\r\n");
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
            // Literal CR/LF/NUL inside `"..."` is invalid or truncates in .reg syntax;
            // encode losslessly as hex(1): UTF-16LE.
            if s.contains(['\r', '\n', '\0']) {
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
}
