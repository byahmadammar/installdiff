use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::{RegValue, RegistryKeySnapshot, RegistrySnapshot};

/// Individual value change inside an existing Windows Registry key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum RegistryValueChange {
    Added {
        name: String,
        value: RegValue,
    },
    Removed {
        name: String,
        value: RegValue,
    },
    Modified {
        name: String,
        before: RegValue,
        after: RegValue,
    },
}

impl RegistryValueChange {
    pub fn name(&self) -> &str {
        match self {
            Self::Added { name, .. } | Self::Removed { name, .. } | Self::Modified { name, .. } => {
                name
            }
        }
    }
}

/// Set of value-level changes under a registry key that existed in both snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryKeyModification {
    pub path: String,
    pub value_changes: Vec<RegistryValueChange>,
}

/// Structured diff of selected Windows Registry subtrees.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RegistryDiff {
    /// Keys created after the before snapshot (sorted by canonical path).
    pub added_keys: Vec<RegistryKeySnapshot>,
    /// Keys deleted since the before snapshot (sorted by canonical path).
    pub removed_keys: Vec<RegistryKeySnapshot>,
    /// Existing keys whose values were added, removed, or modified.
    pub modified_keys: Vec<RegistryKeyModification>,
}

impl RegistryDiff {
    pub fn total_changes(&self) -> usize {
        let modified_values: usize = self
            .modified_keys
            .iter()
            .map(|k| k.value_changes.len())
            .sum();
        self.added_keys.len() + self.removed_keys.len() + modified_values
    }

    pub fn is_empty(&self) -> bool {
        self.added_keys.is_empty() && self.removed_keys.is_empty() && self.modified_keys.is_empty()
    }

    /// Returns only the top-most added keys (omitting child keys whose parent key was also added),
    /// because deleting `[-Parent]` in a Windows `.reg` file recursively removes its entire subtree.
    pub fn top_level_added_keys(&self) -> Vec<&RegistryKeySnapshot> {
        let mut sorted: Vec<&RegistryKeySnapshot> = self.added_keys.iter().collect();
        sorted.sort_by(|a, b| {
            path_depth(&a.path).cmp(&path_depth(&b.path)).then_with(|| {
                a.path
                    .to_ascii_lowercase()
                    .cmp(&b.path.to_ascii_lowercase())
            })
        });

        let mut kept: Vec<&RegistryKeySnapshot> = Vec::new();
        let mut kept_prefixes: Vec<String> = Vec::new();

        for key in sorted {
            let lower = key.path.to_ascii_lowercase();
            let covered_by_ancestor = kept_prefixes
                .iter()
                .any(|prefix| lower.starts_with(prefix.as_str()));
            if !covered_by_ancestor {
                kept_prefixes.push(format!("{lower}\\"));
                kept.push(key);
            }
        }

        kept.sort_by(|a, b| {
            a.path
                .to_ascii_lowercase()
                .cmp(&b.path.to_ascii_lowercase())
        });
        kept
    }

    /// Returns removed keys ordered parent-before-child so `.reg` restoration creates ancestors first.
    pub fn removed_keys_parent_first(&self) -> Vec<&RegistryKeySnapshot> {
        let mut sorted: Vec<&RegistryKeySnapshot> = self.removed_keys.iter().collect();
        sorted.sort_by(|a, b| {
            path_depth(&a.path).cmp(&path_depth(&b.path)).then_with(|| {
                a.path
                    .to_ascii_lowercase()
                    .cmp(&b.path.to_ascii_lowercase())
            })
        });
        sorted
    }
}

/// Computes a case-insensitive Windows registry diff while preserving original key/value casing.
pub fn diff_registry(before: &RegistrySnapshot, after: &RegistrySnapshot) -> RegistryDiff {
    let before_map: BTreeMap<String, &RegistryKeySnapshot> = before
        .keys
        .values()
        .map(|k| (k.path.to_ascii_lowercase(), k))
        .collect();
    let after_map: BTreeMap<String, &RegistryKeySnapshot> = after
        .keys
        .values()
        .map(|k| (k.path.to_ascii_lowercase(), k))
        .collect();

    let mut diff = RegistryDiff::default();

    for (norm_path, after_key) in &after_map {
        match before_map.get(norm_path) {
            None => diff.added_keys.push((*after_key).clone()),
            Some(before_key) => {
                let value_changes = diff_key_values(&before_key.values, &after_key.values);
                if !value_changes.is_empty() {
                    diff.modified_keys.push(RegistryKeyModification {
                        path: before_key.path.clone(),
                        value_changes,
                    });
                }
            }
        }
    }

    for (norm_path, before_key) in &before_map {
        if !after_map.contains_key(norm_path) {
            diff.removed_keys.push((*before_key).clone());
        }
    }

    diff.added_keys.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });
    diff.removed_keys.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });
    diff.modified_keys.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });

    diff
}

fn diff_key_values(
    before: &BTreeMap<String, RegValue>,
    after: &BTreeMap<String, RegValue>,
) -> Vec<RegistryValueChange> {
    let before_map: BTreeMap<String, (&String, &RegValue)> = before
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), (k, v)))
        .collect();
    let after_map: BTreeMap<String, (&String, &RegValue)> = after
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), (k, v)))
        .collect();

    let mut changes = Vec::new();

    for (norm_name, (after_name, after_val)) in &after_map {
        match before_map.get(norm_name) {
            None => changes.push(RegistryValueChange::Added {
                name: (*after_name).clone(),
                value: (*after_val).clone(),
            }),
            Some((before_name, before_val)) => {
                if *before_val != *after_val {
                    changes.push(RegistryValueChange::Modified {
                        name: (*before_name).clone(),
                        before: (*before_val).clone(),
                        after: (*after_val).clone(),
                    });
                }
            }
        }
    }

    for (norm_name, (before_name, before_val)) in &before_map {
        if !after_map.contains_key(norm_name) {
            changes.push(RegistryValueChange::Removed {
                name: (*before_name).clone(),
                value: (*before_val).clone(),
            });
        }
    }

    changes.sort_by(|a, b| {
        a.name()
            .to_ascii_lowercase()
            .cmp(&b.name().to_ascii_lowercase())
    });
    changes
}

fn path_depth(path: &str) -> usize {
    path.matches('\\').count()
}
