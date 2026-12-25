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
    let before_map: BTreeMap<String, &T> = before
        .iter()
        .map(|item| (key_fn(item).to_ascii_lowercase(), item))
        .collect();
    let after_map: BTreeMap<String, &T> = after
        .iter()
        .map(|item| (key_fn(item).to_ascii_lowercase(), item))
        .collect();

    let mut diff = CollectionDiff::default();

    for (norm_key, after_item) in &after_map {
        match before_map.get(norm_key) {
            None => diff.added.push((*after_item).clone()),
            Some(before_item) => {
                if !eq_fn(before_item, after_item) {
                    diff.modified.push(ModifiedItem {
                        before: (*before_item).clone(),
                        after: (*after_item).clone(),
                    });
                }
            }
        }
    }

    for (norm_key, before_item) in &before_map {
        if !after_map.contains_key(norm_key) {
            diff.removed.push((*before_item).clone());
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
