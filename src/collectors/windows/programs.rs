use std::collections::BTreeMap;

use crate::collectors::windows::registry_api::{
    OpenKeyOutcome, OwnedRegKey, RegView, format_win32_reg_error,
};
use crate::config::{CollectionConfig, Scope};
use crate::model::{CollectionWarning, InstalledProgram, ProgramScope, RegValue, RegistryHive};

const UNINSTALL_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

/// Collects installed programs from 64-bit and 32-bit Machine and User Uninstall keys.
pub fn collect_installed_programs(
    config: &CollectionConfig,
    warnings: &mut Vec<CollectionWarning>,
) -> Vec<InstalledProgram> {
    let sources = [
        (
            RegistryHive::HkeyLocalMachine,
            UNINSTALL_SUBKEY,
            RegView::View64,
            ProgramScope::Machine64,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            RegistryHive::HkeyLocalMachine,
            UNINSTALL_SUBKEY,
            RegView::View32,
            ProgramScope::Machine32,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            RegistryHive::HkeyCurrentUser,
            UNINSTALL_SUBKEY,
            RegView::View64,
            ProgramScope::User64,
            r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
        (
            RegistryHive::HkeyCurrentUser,
            UNINSTALL_SUBKEY,
            RegView::View32,
            ProgramScope::User32,
            r"HKEY_CURRENT_USER\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ),
    ];

    let mut programs = Vec::new();
    let mut seen_ids = std::collections::BTreeSet::new();

    for (hive, subkey, view, scope, canonical_base) in sources {
        let root = OwnedRegKey::root(hive);
        let uninstall_key = match root.open_subkey(subkey, view) {
            OpenKeyOutcome::Opened(k) => k,
            OpenKeyOutcome::NotFound => continue,
            OpenKeyOutcome::AccessDenied => {
                warnings.push(CollectionWarning {
                    scope: Scope::Programs,
                    target: canonical_base.to_string(),
                    message: "access denied reading Uninstall registry key".to_string(),
                });
                continue;
            }
            OpenKeyOutcome::OtherError(code) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Programs,
                    target: canonical_base.to_string(),
                    message: format!("Win32 error {code} reading Uninstall key"),
                });
                continue;
            }
        };

        let subkeys = match uninstall_key.enum_subkeys() {
            Ok(list) => list,
            Err(code) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Programs,
                    target: canonical_base.to_string(),
                    message: format!("Win32 error {code} enumerating Uninstall entries"),
                });
                continue;
            }
        };

        for entry_name in subkeys {
            let entry_path = format!("{canonical_base}\\{entry_name}");
            let entry_key = match uninstall_key.open_subkey(&entry_name, view) {
                OpenKeyOutcome::Opened(k) => k,
                OpenKeyOutcome::NotFound => continue,
                OpenKeyOutcome::AccessDenied => {
                    warnings.push(CollectionWarning {
                        scope: Scope::Programs,
                        target: entry_path,
                        message: "access denied opening Uninstall entry".to_string(),
                    });
                    continue;
                }
                OpenKeyOutcome::OtherError(code) => {
                    warnings.push(CollectionWarning {
                        scope: Scope::Programs,
                        target: entry_path,
                        message: format!("Win32 error {code} opening Uninstall entry"),
                    });
                    continue;
                }
            };

            let values = match entry_key.enum_values() {
                Ok(v) => v,
                Err(code) => {
                    warnings.push(CollectionWarning {
                        scope: Scope::Programs,
                        target: entry_path,
                        message: format_win32_reg_error(code, "enumerating Uninstall entry values"),
                    });
                    continue;
                }
            };

            let display_name = get_string(&values, "DisplayName");
            let uninstall_string = get_string(&values, "UninstallString");
            let quiet_uninstall_string = get_string(&values, "QuietUninstallString");

            // Skip empty placeholder keys that have neither DisplayName nor UninstallString/QuietUninstallString.
            let name = match display_name.filter(|s| !s.trim().is_empty()) {
                Some(n) => n,
                None if uninstall_string.is_some() || quiet_uninstall_string.is_some() => {
                    entry_name.clone()
                }
                None => continue,
            };

            let system_component = get_dword(&values, "SystemComponent") == Some(1);
            if system_component && !config.include_system_components {
                continue;
            }

            let id = format!("{}\\{entry_name}", scope.as_str());
            if !seen_ids.insert(id.to_ascii_lowercase()) {
                continue;
            }

            programs.push(InstalledProgram {
                id,
                scope,
                registry_key: format!("{canonical_base}\\{entry_name}"),
                display_name: name,
                display_version: get_string(&values, "DisplayVersion"),
                publisher: get_string(&values, "Publisher"),
                install_location: get_string(&values, "InstallLocation"),
                uninstall_string,
                quiet_uninstall_string,
                install_date: get_string(&values, "InstallDate"),
                estimated_size_kb: get_dword(&values, "EstimatedSize").map(u64::from),
                system_component,
            });
        }
    }

    programs.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| a.id.to_ascii_lowercase().cmp(&b.id.to_ascii_lowercase()))
    });

    programs
}

fn get_string(values: &BTreeMap<String, RegValue>, key: &str) -> Option<String> {
    values.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case(key) {
            v.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        } else {
            None
        }
    })
}

fn get_dword(values: &BTreeMap<String, RegValue>, key: &str) -> Option<u32> {
    values.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case(key) {
            match v {
                RegValue::Dword(n) => Some(*n),
                RegValue::Qword(n) => u32::try_from(*n).ok(),
                _ => None,
            }
        } else {
            None
        }
    })
}
