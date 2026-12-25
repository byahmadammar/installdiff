use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::EntryScope;

/// Persistent Windows environment variable (Machine or User scope).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVar {
    pub name: String,
    pub value: String,
    /// `true` when stored as `REG_EXPAND_SZ`, `false` when stored as `REG_SZ`.
    pub expandable: bool,
    pub scope: EntryScope,
}

/// Snapshot of persistent Machine and User environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EnvSnapshot {
    pub machine: BTreeMap<String, EnvVar>,
    pub user: BTreeMap<String, EnvVar>,
}

impl EnvSnapshot {
    /// Returns the raw `PATH` value (matched case-insensitively) for a scope, if present.
    pub fn path_value(&self, scope: EntryScope) -> Option<&str> {
        let map = match scope {
            EntryScope::Machine => &self.machine,
            EntryScope::User => &self.user,
        };
        map.values()
            .find(|var| var.name.eq_ignore_ascii_case("PATH"))
            .map(|var| var.value.as_str())
    }

    /// Parses the `PATH` entries for a scope.
    pub fn path_entries(&self, scope: EntryScope) -> Vec<String> {
        self.path_value(scope)
            .map(parse_path_entries)
            .unwrap_or_default()
    }
}

/// Splits a Windows semicolon-delimited `PATH` string into non-empty entries, preserving order.
pub fn parse_path_entries(raw: &str) -> Vec<String> {
    raw.split(';')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Normalizes a Windows PATH entry for case- and trailing-slash-insensitive comparison.
pub fn normalize_path_entry(entry: &str) -> String {
    let trimmed = entry.trim().replace('/', "\\");
    let stripped = if trimmed.len() == 3 && trimmed.ends_with(":\\") {
        trimmed.as_str()
    } else {
        trimmed.trim_end_matches('\\')
    };
    stripped.to_ascii_lowercase()
}
