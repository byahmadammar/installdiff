use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::{is_registry_path_covered, registry_provenance_matches};
use crate::model::{RegValue, RegistryKeySnapshot, RegistrySnapshot, Snapshot};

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
        use std::collections::HashSet;

        let mut indexed: Vec<(usize, String, &RegistryKeySnapshot)> = self
            .added_keys
            .iter()
            .map(|k| (path_depth(&k.path), k.path.to_ascii_lowercase(), k))
            .collect();
        indexed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut kept: Vec<(String, &RegistryKeySnapshot)> = Vec::new();
        let mut kept_paths: HashSet<String> = HashSet::new();

        for (_, lower, key) in indexed {
            let mut covered_by_ancestor = false;
            if !kept_paths.is_empty() {
                for (idx, b) in lower.bytes().enumerate() {
                    if b == b'\\' && kept_paths.contains(&lower[..idx]) {
                        covered_by_ancestor = true;
                        break;
                    }
                }
            }
            if !covered_by_ancestor {
                kept_paths.insert(lower.clone());
                kept.push((lower, key));
            }
        }

        kept.sort_by(|a, b| a.0.cmp(&b.0));
        kept.into_iter().map(|(_, key)| key).collect()
    }

    /// Returns removed keys ordered parent-before-child so `.reg` restoration creates ancestors first.
    pub fn removed_keys_parent_first(&self) -> Vec<&RegistryKeySnapshot> {
        let mut sorted: Vec<&RegistryKeySnapshot> = self.removed_keys.iter().collect();
        sorted.sort_by_cached_key(|k| (path_depth(&k.path), k.path.to_ascii_lowercase()));
        sorted
    }
}

/// Computes a case-insensitive Windows registry diff while preserving original key/value casing.
pub fn diff_registry(before: &RegistrySnapshot, after: &RegistrySnapshot) -> RegistryDiff {
    diff_registry_internal(before, after, None)
}

/// Computes a registry diff while intersecting watched target/exclusion coverage whenever both
/// snapshots carry non-empty registry target provenance that differs.
pub fn diff_registry_for_snapshots(before: &Snapshot, after: &Snapshot) -> RegistryDiff {
    let intersect_with = if !before.metadata.registry_targets.is_empty()
        && !after.metadata.registry_targets.is_empty()
        && !registry_provenance_matches(
            &before.metadata.registry_targets,
            &before.metadata.registry_excludes,
            &after.metadata.registry_targets,
            &after.metadata.registry_excludes,
        ) {
        Some((
            before.metadata.registry_targets.as_slice(),
            before.metadata.registry_excludes.as_slice(),
            after.metadata.registry_targets.as_slice(),
            after.metadata.registry_excludes.as_slice(),
        ))
    } else {
        None
    };

    diff_registry_internal(&before.registry, &after.registry, intersect_with)
}

type TargetIntersection<'a> = Option<(
    &'a [crate::config::RegistryWatchTarget],
    &'a [String],
    &'a [crate::config::RegistryWatchTarget],
    &'a [String],
)>;

fn diff_registry_internal(
    before: &RegistrySnapshot,
    after: &RegistrySnapshot,
    intersection: TargetIntersection<'_>,
) -> RegistryDiff {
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

    // `after_map` and `before_map` are already ordered by lowercase canonical path, so
    // `added_keys`, `modified_keys`, and `removed_keys` are emitted in sorted order directly.
    for (norm_path, after_key) in &after_map {
        match before_map.get(norm_path) {
            None => {
                let allowed = match intersection {
                    Some((b_targets, b_excludes, a_targets, a_excludes)) => {
                        is_registry_path_covered(&after_key.path, b_targets, b_excludes)
                            && is_registry_path_covered(&after_key.path, a_targets, a_excludes)
                    }
                    None => true,
                };
                if allowed {
                    diff.added_keys.push((*after_key).clone());
                }
            }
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
            let allowed = match intersection {
                Some((b_targets, b_excludes, a_targets, a_excludes)) => {
                    is_registry_path_covered(&before_key.path, b_targets, b_excludes)
                        && is_registry_path_covered(&before_key.path, a_targets, a_excludes)
                }
                None => true,
            };
            if allowed {
                diff.removed_keys.push((*before_key).clone());
            }
        }
    }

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

    changes.sort_by_cached_key(|c| c.name().to_ascii_lowercase());
    changes
}

fn path_depth(path: &str) -> usize {
    path.bytes().filter(|&b| b == b'\\').count()
}
