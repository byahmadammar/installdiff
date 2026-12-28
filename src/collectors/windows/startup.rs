use std::fs;
use std::path::PathBuf;

use crate::collectors::windows::registry_api::{
    OpenKeyOutcome, OwnedRegKey, RegView, format_win32_reg_error,
};
use crate::config::Scope;
use crate::model::{CollectionWarning, EntryScope, RegistryHive, StartupEntry, StartupKind};

/// Collects Windows startup / autorun entries from Registry Run/RunOnce/Policy keys
/// and both User and Common Startup folders.
pub fn collect_startup_entries(warnings: &mut Vec<CollectionWarning>) -> Vec<StartupEntry> {
    let mut entries = Vec::new();

    let reg_sources = [
        (
            RegistryHive::HkeyLocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            RegView::View64,
            StartupKind::RegistryRun,
            EntryScope::Machine,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            RegistryHive::HkeyLocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            RegView::View64,
            StartupKind::RegistryRunOnce,
            EntryScope::Machine,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            RegistryHive::HkeyLocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            RegView::View32,
            StartupKind::RegistryRun,
            EntryScope::Machine,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            RegistryHive::HkeyLocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            RegView::View32,
            StartupKind::RegistryRunOnce,
            EntryScope::Machine,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            RegistryHive::HkeyCurrentUser,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            RegView::View64,
            StartupKind::RegistryRun,
            EntryScope::User,
            r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            RegistryHive::HkeyCurrentUser,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            RegView::View64,
            StartupKind::RegistryRunOnce,
            EntryScope::User,
            r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            RegistryHive::HkeyLocalMachine,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            RegView::View64,
            StartupKind::RegistryPolicyRun,
            EntryScope::Machine,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ),
        (
            RegistryHive::HkeyCurrentUser,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            RegView::View64,
            StartupKind::RegistryPolicyRun,
            EntryScope::User,
            r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ),
    ];

    for (hive, subkey, view, kind, scope, canonical_loc) in reg_sources {
        let root = OwnedRegKey::root(hive);
        let key = match root.open_subkey(subkey, view) {
            OpenKeyOutcome::Opened(k) => k,
            OpenKeyOutcome::NotFound => continue,
            OpenKeyOutcome::AccessDenied => {
                warnings.push(CollectionWarning {
                    scope: Scope::Startup,
                    target: canonical_loc.to_string(),
                    message: "access denied reading startup registry key".to_string(),
                });
                continue;
            }
            OpenKeyOutcome::OtherError(code) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Startup,
                    target: canonical_loc.to_string(),
                    message: format!("Win32 error {code} opening startup registry key"),
                });
                continue;
            }
        };

        let values = match key.enum_values() {
            Ok(v) => v,
            Err(code) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Startup,
                    target: canonical_loc.to_string(),
                    message: format_win32_reg_error(code, "enumerating startup values"),
                });
                continue;
            }
        };

        for (name, val) in values {
            if name.is_empty() {
                continue;
            }
            let command = val
                .as_str()
                .map_or_else(|| val.display_preview(), ToString::to_string);
            entries.push(StartupEntry {
                id: format!("{canonical_loc}::{name}"),
                name,
                command,
                location: canonical_loc.to_string(),
                kind,
                scope,
            });
        }
    }

    // Startup folders (User + All Users / Common)
    let folder_sources = [
        (
            std::env::var_os("APPDATA").map(|p| {
                PathBuf::from(p)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("Startup")
            }),
            EntryScope::User,
        ),
        (
            std::env::var_os("ProgramData").map(|p| {
                PathBuf::from(p)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("Startup")
            }),
            EntryScope::Machine,
        ),
    ];

    for (dir_opt, scope) in folder_sources {
        let Some(dir) = dir_opt else {
            continue;
        };
        if !dir.exists() {
            continue;
        }
        let loc_str = dir.to_string_lossy().into_owned();
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Startup,
                    target: loc_str,
                    message: format!("unable to list startup folder: {err}"),
                });
                continue;
            }
        };
        for item_res in rd {
            let item = match item_res {
                Ok(i) => i,
                Err(err) => {
                    warnings.push(CollectionWarning {
                        scope: Scope::Startup,
                        target: loc_str.clone(),
                        message: format!("error reading startup folder entry: {err}"),
                    });
                    continue;
                }
            };
            let name = item.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let full_path = item.path().to_string_lossy().into_owned();
            entries.push(StartupEntry {
                id: format!("{loc_str}::{name}"),
                name,
                command: full_path,
                location: loc_str.clone(),
                kind: StartupKind::StartupFolder,
                scope,
            });
        }
    }

    entries.sort_by_key(|a| a.id.to_ascii_lowercase());

    entries
}
