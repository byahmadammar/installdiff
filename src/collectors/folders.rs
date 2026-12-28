use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Utc};

use crate::config::{CollectionConfig, FolderWatchTarget, Scope};
use crate::model::{CollectionWarning, FolderEntry, FolderEntryKind, FolderSnapshot};

/// Resolves the standard Windows Program Files, `ProgramData`, and `AppData` folders.
pub fn default_windows_folder_targets() -> Vec<FolderWatchTarget> {
    let mut targets = Vec::new();
    let mut seen_paths = BTreeSet::new();

    let candidates: Vec<(&str, Option<PathBuf>)> = vec![
        ("Program Files", env_path("ProgramFiles")),
        ("Program Files (x86)", env_path("ProgramFiles(x86)")),
        ("ProgramData", env_path("ProgramData")),
        ("AppData\\Roaming", env_path("APPDATA")),
        ("AppData\\Local", env_path("LOCALAPPDATA")),
        (
            "AppData\\LocalLow",
            env_path("USERPROFILE").map(|p| p.join("AppData").join("LocalLow")),
        ),
    ];

    for (label, path_opt) in candidates {
        if let Some(path) = path_opt {
            let norm = path.to_string_lossy().to_ascii_lowercase();
            if seen_paths.insert(norm) {
                targets.push(FolderWatchTarget::new(label, path));
            }
        }
    }

    targets
}

/// Resolves the final deduplicated list of folders to scan for a given config.
pub fn resolve_folder_targets(config: &CollectionConfig) -> Vec<FolderWatchTarget> {
    let mut result = if config.replace_default_folders {
        Vec::new()
    } else {
        default_windows_folder_targets()
    };

    let mut seen: BTreeSet<String> = result
        .iter()
        .map(|t| t.path.to_string_lossy().to_ascii_lowercase())
        .collect();

    for extra in &config.extra_folders {
        let norm = extra.path.to_string_lossy().to_ascii_lowercase();
        if seen.insert(norm) {
            result.push(extra.clone());
        }
    }

    result
}

/// Captures top-level directory and file listings for all configured folder targets.
pub fn collect_folders(
    targets: &[FolderWatchTarget],
    warnings: &mut Vec<CollectionWarning>,
) -> Vec<FolderSnapshot> {
    targets
        .iter()
        .map(|target| collect_single_folder(target, warnings))
        .collect()
}

/// Captures top-level entries for a single watched directory root.
pub fn collect_single_folder(
    target: &FolderWatchTarget,
    warnings: &mut Vec<CollectionWarning>,
) -> FolderSnapshot {
    let root_str = target.path.to_string_lossy().into_owned();
    match fs::symlink_metadata(&target.path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return FolderSnapshot {
                label: target.label.clone(),
                root_path: root_str,
                exists: false,
                entries: Vec::new(),
            };
        }
        Err(err) => {
            warnings.push(CollectionWarning {
                scope: Scope::Folders,
                target: root_str.clone(),
                message: format!("unable to inspect directory: {err}"),
            });
            return FolderSnapshot {
                label: target.label.clone(),
                root_path: root_str,
                exists: false,
                entries: Vec::new(),
            };
        }
        Ok(_) => {}
    }

    let read_dir = match fs::read_dir(&target.path) {
        Ok(rd) => rd,
        Err(err) => {
            warnings.push(CollectionWarning {
                scope: Scope::Folders,
                target: root_str.clone(),
                message: format!("unable to read directory: {err}"),
            });
            return FolderSnapshot {
                label: target.label.clone(),
                root_path: root_str,
                exists: true,
                entries: Vec::new(),
            };
        }
    };

    let mut entries = Vec::new();
    for entry_res in read_dir {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Folders,
                    target: root_str.clone(),
                    message: format!("directory entry read error: {err}"),
                });
                continue;
            }
        };

        let name = entry.file_name().to_string_lossy().into_owned();
        let (kind, size_bytes, modified_utc) = match fs::symlink_metadata(entry.path()) {
            Ok(meta) => {
                let ft = meta.file_type();
                let kind = if ft.is_symlink() {
                    FolderEntryKind::Symlink
                } else if ft.is_dir() {
                    FolderEntryKind::Directory
                } else if ft.is_file() {
                    FolderEntryKind::File
                } else {
                    FolderEntryKind::Other
                };
                let size = if kind == FolderEntryKind::File {
                    Some(meta.len())
                } else {
                    None
                };
                let modified = meta.modified().ok().map(DateTime::<Utc>::from);
                (kind, size, modified)
            }
            Err(err) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Folders,
                    target: entry.path().to_string_lossy().into_owned(),
                    message: format!("unable to inspect directory entry: {err}"),
                });
                (FolderEntryKind::Other, None, None)
            }
        };

        entries.push(FolderEntry {
            name,
            kind,
            size_bytes,
            modified_utc,
        });
    }

    entries.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    });

    FolderSnapshot {
        label: target.label.clone(),
        root_path: root_str,
        exists: true,
        entries,
    }
}

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}
