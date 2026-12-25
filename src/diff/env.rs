use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::diff::items::ModifiedItem;
use crate::model::{EntryScope, EnvSnapshot, EnvVar, normalize_path_entry, parse_path_entries};

/// Semantic diff of semicolon-delimited `PATH` entries for a single scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathDiff {
    pub scope: EntryScope,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// True if raw `PATH` text changed without adding/removing distinct entries (e.g. reordered).
    pub reordered_or_reformatted: bool,
    pub before_raw: Option<String>,
    pub after_raw: Option<String>,
}

impl PathDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && !self.reordered_or_reformatted
    }

    pub fn total_changes(&self) -> usize {
        let count = self.added.len() + self.removed.len();
        if count == 0 && self.reordered_or_reformatted {
            1
        } else {
            count
        }
    }
}

/// Environment variable diff for either Machine or User scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvScopeDiff {
    pub scope: EntryScope,
    pub path: PathDiff,
    /// Non-`PATH` variables added.
    pub added: Vec<EnvVar>,
    /// Non-`PATH` variables removed.
    pub removed: Vec<EnvVar>,
    /// Non-`PATH` variables modified.
    pub modified: Vec<ModifiedItem<EnvVar>>,
}

impl EnvScopeDiff {
    pub fn is_empty(&self) -> bool {
        self.path.is_empty()
            && self.added.is_empty()
            && self.removed.is_empty()
            && self.modified.is_empty()
    }

    pub fn total_changes(&self) -> usize {
        self.path.total_changes() + self.added.len() + self.removed.len() + self.modified.len()
    }
}

/// Combined persistent Machine and User environment variable diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvDiff {
    pub machine: EnvScopeDiff,
    pub user: EnvScopeDiff,
}

impl Default for EnvDiff {
    fn default() -> Self {
        Self {
            machine: EnvScopeDiff {
                scope: EntryScope::Machine,
                path: PathDiff {
                    scope: EntryScope::Machine,
                    added: Vec::new(),
                    removed: Vec::new(),
                    reordered_or_reformatted: false,
                    before_raw: None,
                    after_raw: None,
                },
                added: Vec::new(),
                removed: Vec::new(),
                modified: Vec::new(),
            },
            user: EnvScopeDiff {
                scope: EntryScope::User,
                path: PathDiff {
                    scope: EntryScope::User,
                    added: Vec::new(),
                    removed: Vec::new(),
                    reordered_or_reformatted: false,
                    before_raw: None,
                    after_raw: None,
                },
                added: Vec::new(),
                removed: Vec::new(),
                modified: Vec::new(),
            },
        }
    }
}

impl EnvDiff {
    pub fn is_empty(&self) -> bool {
        self.machine.is_empty() && self.user.is_empty()
    }

    pub fn total_changes(&self) -> usize {
        self.machine.total_changes() + self.user.total_changes()
    }
}

pub fn diff_env(before: &EnvSnapshot, after: &EnvSnapshot) -> EnvDiff {
    EnvDiff {
        machine: diff_env_scope(EntryScope::Machine, &before.machine, &after.machine),
        user: diff_env_scope(EntryScope::User, &before.user, &after.user),
    }
}

fn diff_env_scope(
    scope: EntryScope,
    before: &BTreeMap<String, EnvVar>,
    after: &BTreeMap<String, EnvVar>,
) -> EnvScopeDiff {
    let before_map: BTreeMap<String, &EnvVar> = before
        .values()
        .map(|v| (v.name.to_ascii_lowercase(), v))
        .collect();
    let after_map: BTreeMap<String, &EnvVar> = after
        .values()
        .map(|v| (v.name.to_ascii_lowercase(), v))
        .collect();

    let before_path = before_map.get("path").map(|v| v.value.clone());
    let after_path = after_map.get("path").map(|v| v.value.clone());
    let path = diff_path(scope, before_path, after_path);

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();

    for (norm_name, after_var) in &after_map {
        if norm_name == "path" {
            continue;
        }
        match before_map.get(norm_name) {
            None => added.push((*after_var).clone()),
            Some(before_var) => {
                if before_var.value != after_var.value
                    || before_var.expandable != after_var.expandable
                {
                    modified.push(ModifiedItem {
                        before: (*before_var).clone(),
                        after: (*after_var).clone(),
                    });
                }
            }
        }
    }

    for (norm_name, before_var) in &before_map {
        if norm_name == "path" {
            continue;
        }
        if !after_map.contains_key(norm_name) {
            removed.push((*before_var).clone());
        }
    }

    EnvScopeDiff {
        scope,
        path,
        added,
        removed,
        modified,
    }
}

fn diff_path(scope: EntryScope, before_raw: Option<String>, after_raw: Option<String>) -> PathDiff {
    let before_entries = before_raw
        .as_deref()
        .map(parse_path_entries)
        .unwrap_or_default();
    let after_entries = after_raw
        .as_deref()
        .map(parse_path_entries)
        .unwrap_or_default();

    let before_set: BTreeSet<String> = before_entries
        .iter()
        .map(|e| normalize_path_entry(e))
        .collect();
    let after_set: BTreeSet<String> = after_entries
        .iter()
        .map(|e| normalize_path_entry(e))
        .collect();

    let mut added = Vec::new();
    let mut seen_added = BTreeSet::new();
    for entry in &after_entries {
        let norm = normalize_path_entry(entry);
        if !before_set.contains(&norm) && seen_added.insert(norm) {
            added.push(entry.clone());
        }
    }

    let mut removed = Vec::new();
    let mut seen_removed = BTreeSet::new();
    for entry in &before_entries {
        let norm = normalize_path_entry(entry);
        if !after_set.contains(&norm) && seen_removed.insert(norm) {
            removed.push(entry.clone());
        }
    }

    let reordered_or_reformatted =
        added.is_empty() && removed.is_empty() && before_raw != after_raw;

    PathDiff {
        scope,
        added,
        removed,
        reordered_or_reformatted,
        before_raw,
        after_raw,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_path_reordering_without_false_additions_or_removals() {
        let mut before = EnvSnapshot::default();
        let mut after = EnvSnapshot::default();

        before.user.insert(
            "Path".to_string(),
            EnvVar {
                name: "Path".to_string(),
                value: r"C:\A\;C:\B".to_string(),
                expandable: true,
                scope: EntryScope::User,
            },
        );
        after.user.insert(
            "PATH".to_string(),
            EnvVar {
                name: "PATH".to_string(),
                value: r"C:\B;c:\a".to_string(),
                expandable: true,
                scope: EntryScope::User,
            },
        );

        let diff = diff_env(&before, &after);
        assert_eq!(diff.user.path.added.len(), 0);
        assert_eq!(diff.user.path.removed.len(), 0);
        assert!(diff.user.path.reordered_or_reformatted);
        assert_eq!(diff.user.total_changes(), 1);
    }

    #[test]
    fn tracks_env_var_modifications_and_removals_case_insensitively() {
        let mut before = EnvSnapshot::default();
        let mut after = EnvSnapshot::default();

        before.machine.insert(
            "Java_Home".to_string(),
            EnvVar {
                name: "Java_Home".to_string(),
                value: r"C:\Java\17".to_string(),
                expandable: false,
                scope: EntryScope::Machine,
            },
        );
        before.machine.insert(
            "OLD_VAR".to_string(),
            EnvVar {
                name: "OLD_VAR".to_string(),
                value: "1".to_string(),
                expandable: false,
                scope: EntryScope::Machine,
            },
        );
        after.machine.insert(
            "JAVA_HOME".to_string(),
            EnvVar {
                name: "JAVA_HOME".to_string(),
                value: r"C:\Java\21".to_string(),
                expandable: false,
                scope: EntryScope::Machine,
            },
        );

        let diff = diff_env(&before, &after);
        assert_eq!(diff.machine.modified.len(), 1);
        assert_eq!(diff.machine.removed.len(), 1);
        assert_eq!(diff.machine.added.len(), 0);
    }
}
