use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::{
    FolderEntry, FolderSnapshot, InstalledProgram, ScheduledTask, StartupEntry, WindowsService,
};

/// A pair of before/after values representing a modified entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifiedItem<T> {
    pub before: T,
    pub after: T,
}

/// Generic diff container for added, removed, and modified entities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionDiff<T> {
    pub added: Vec<T>,
    pub removed: Vec<T>,
    pub modified: Vec<ModifiedItem<T>>,
}

impl<T> Default for CollectionDiff<T> {
    fn default() -> Self {
        Self {
            added: Vec::new(),
            removed: Vec::new(),
            modified: Vec::new(),
        }
    }
}

impl<T> CollectionDiff<T> {
    pub fn total_changes(&self) -> usize {
        self.added.len() + self.removed.len() + self.modified.len()
    }

    pub fn is_empty(&self) -> bool {
        self.total_changes() == 0
    }
}

/// Diff of top-level entries inside a single watched folder root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDiff {
    pub label: String,
    pub root_path: String,
    pub added: Vec<FolderEntry>,
    pub removed: Vec<FolderEntry>,
    pub modified: Vec<ModifiedItem<FolderEntry>>,
}

impl FolderDiff {
    pub fn total_changes(&self) -> usize {
        self.added.len() + self.removed.len() + self.modified.len()
    }

    pub fn is_empty(&self) -> bool {
        self.total_changes() == 0
    }
}

fn diff_keyed<T, FKey, FEq>(
    before: &[T],
    after: &[T],
    key_fn: FKey,
    eq_fn: FEq,
) -> CollectionDiff<T>
where
    T: Clone,
    FKey: Fn(&T) -> String,
    FEq: Fn(&T, &T) -> bool,
{
    let mut before_groups: BTreeMap<String, Vec<(String, &T)>> = BTreeMap::new();
    for item in before {
        let raw_key = key_fn(item);
        before_groups
            .entry(raw_key.to_ascii_lowercase())
            .or_default()
            .push((raw_key, item));
    }

    let mut after_groups: BTreeMap<String, Vec<(String, &T)>> = BTreeMap::new();
    for item in after {
        let raw_key = key_fn(item);
        after_groups
            .entry(raw_key.to_ascii_lowercase())
            .or_default()
            .push((raw_key, item));
    }

    let mut all_keys: Vec<String> = before_groups
        .keys()
        .chain(after_groups.keys())
        .cloned()
        .collect();
    all_keys.sort();
    all_keys.dedup();

    let mut diff = CollectionDiff::default();

    for norm_key in all_keys {
        let b_list = before_groups.get(&norm_key).map_or(&[][..], Vec::as_slice);
        let a_list = after_groups.get(&norm_key).map_or(&[][..], Vec::as_slice);

        let mut b_used = vec![false; b_list.len()];
        let mut a_used = vec![false; a_list.len()];

        // Pair exact-cased keys first.
        for (bi, (b_raw, b_item)) in b_list.iter().enumerate() {
            for (ai, (a_raw, a_item)) in a_list.iter().enumerate() {
                if !a_used[ai] && b_raw == a_raw {
                    b_used[bi] = true;
                    a_used[ai] = true;
                    if !eq_fn(b_item, a_item) {
                        diff.modified.push(ModifiedItem {
                            before: (*b_item).clone(),
                            after: (*a_item).clone(),
                        });
                    }
                    break;
                }
            }
        }

        // Pair any remaining case-variant entries within the group.
        let mut b_rem = b_list
            .iter()
            .enumerate()
            .filter(|(bi, _)| !b_used[*bi])
            .map(|(bi, _)| bi)
            .collect::<Vec<_>>()
            .into_iter();
        let mut a_rem = a_list
            .iter()
            .enumerate()
            .filter(|(ai, _)| !a_used[*ai])
            .map(|(ai, _)| ai)
            .collect::<Vec<_>>()
            .into_iter();

        while let (Some(bi), Some(ai)) = (b_rem.next(), a_rem.next()) {
            b_used[bi] = true;
            a_used[ai] = true;
            if !eq_fn(b_list[bi].1, a_list[ai].1) {
                diff.modified.push(ModifiedItem {
                    before: b_list[bi].1.clone(),
                    after: a_list[ai].1.clone(),
                });
            }
        }

        for (ai, (_, a_item)) in a_list.iter().enumerate() {
            if !a_used[ai] {
                diff.added.push((*a_item).clone());
            }
        }
        for (bi, (_, b_item)) in b_list.iter().enumerate() {
            if !b_used[bi] {
                diff.removed.push((*b_item).clone());
            }
        }
    }

    diff
}

pub fn diff_programs(
    before: &[InstalledProgram],
    after: &[InstalledProgram],
) -> CollectionDiff<InstalledProgram> {
    diff_keyed(before, after, |p| p.id.clone(), |a, b| a == b)
}

pub fn diff_services(
    before: &[WindowsService],
    after: &[WindowsService],
    include_runtime_state: bool,
) -> CollectionDiff<WindowsService> {
    diff_keyed(
        before,
        after,
        |s| s.name.clone(),
        |a, b| a.matches_for_diff(b, include_runtime_state),
    )
}

pub fn diff_tasks(
    before: &[ScheduledTask],
    after: &[ScheduledTask],
) -> CollectionDiff<ScheduledTask> {
    diff_keyed(before, after, |t| t.path.clone(), |a, b| a == b)
}

pub fn diff_startup(
    before: &[StartupEntry],
    after: &[StartupEntry],
) -> CollectionDiff<StartupEntry> {
    diff_keyed(before, after, |s| s.id.clone(), |a, b| a == b)
}

pub fn diff_folders(
    before: &[FolderSnapshot],
    after: &[FolderSnapshot],
    include_mtimes: bool,
) -> Vec<FolderDiff> {
    let before_map: BTreeMap<String, &FolderSnapshot> = before
        .iter()
        .map(|f| (f.root_path.to_ascii_lowercase(), f))
        .collect();
    let after_map: BTreeMap<String, &FolderSnapshot> = after
        .iter()
        .map(|f| (f.root_path.to_ascii_lowercase(), f))
        .collect();

    let mut all_keys: Vec<String> = before_map.keys().chain(after_map.keys()).cloned().collect();
    all_keys.sort();
    all_keys.dedup();

    let mut diffs = Vec::new();
    for norm_root in all_keys {
        let before_folder = before_map.get(&norm_root).copied();
        let after_folder = after_map.get(&norm_root).copied();

        let (label, root_path) = match (after_folder, before_folder) {
            (Some(a), _) => (a.label.clone(), a.root_path.clone()),
            (None, Some(b)) => (b.label.clone(), b.root_path.clone()),
            (None, None) => continue,
        };

        let before_entries = before_folder.map_or(&[][..], |f| f.entries.as_slice());
        let after_entries = after_folder.map_or(&[][..], |f| f.entries.as_slice());

        let item_diff = diff_keyed(
            before_entries,
            after_entries,
            |e| e.name.clone(),
            |a, b| a.matches_for_diff(b, include_mtimes),
        );

        if !item_diff.is_empty() {
            diffs.push(FolderDiff {
                label,
                root_path,
                added: item_diff.added,
                removed: item_diff.removed,
                modified: item_diff.modified,
            });
        }
    }

    diffs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryScope, StartupKind};

    #[test]
    fn diff_keyed_preserves_case_colliding_entries_without_overwrite() {
        let before = vec![
            StartupEntry {
                id: "Run::App".to_string(),
                name: "App".to_string(),
                command: "one.exe".to_string(),
                location: "Run".to_string(),
                kind: StartupKind::RegistryRun,
                scope: EntryScope::User,
            },
            StartupEntry {
                id: "Run::app".to_string(),
                name: "app".to_string(),
                command: "two.exe".to_string(),
                location: "Run".to_string(),
                kind: StartupKind::RegistryRun,
                scope: EntryScope::User,
            },
        ];
        let after = vec![
            StartupEntry {
                id: "Run::App".to_string(),
                name: "App".to_string(),
                command: "one.exe".to_string(),
                location: "Run".to_string(),
                kind: StartupKind::RegistryRun,
                scope: EntryScope::User,
            },
            StartupEntry {
                id: "Run::app".to_string(),
                name: "app".to_string(),
                command: "two-updated.exe".to_string(),
                location: "Run".to_string(),
                kind: StartupKind::RegistryRun,
                scope: EntryScope::User,
            },
        ];

        let diff = diff_startup(&before, &after);
        assert_eq!(diff.added.len(), 0);
        assert_eq!(diff.removed.len(), 0);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].before.command, "two.exe");
        assert_eq!(diff.modified[0].after.command, "two-updated.exe");
    }
}
