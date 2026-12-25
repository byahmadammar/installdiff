use crate::collectors::windows::registry_api::{OpenKeyOutcome, OwnedRegKey, RegView};
use crate::config::{CollectionConfig, RegistryWatchTarget, Scope};
use crate::model::{CollectionWarning, RegistryKeySnapshot, RegistrySnapshot};

/// Collects all configured registry subtrees up to each target's bounded recursion depth.
pub fn collect_registry_trees(
    config: &CollectionConfig,
    warnings: &mut Vec<CollectionWarning>,
) -> RegistrySnapshot {
    let mut snapshot = RegistrySnapshot::default();

    for target in &config.registry_targets {
        collect_target(target, config, &mut snapshot, warnings);
    }

    snapshot
}

fn collect_target(
    target: &RegistryWatchTarget,
    config: &CollectionConfig,
    snapshot: &mut RegistrySnapshot,
    warnings: &mut Vec<CollectionWarning>,
) {
    let full_path = target.full_path();
    if config.is_registry_excluded(&full_path) {
        return;
    }

    let root = OwnedRegKey::root(target.hive);
    match root.open_subkey(&target.subkey, RegView::View64) {
        OpenKeyOutcome::Opened(key) => {
            walk_key(
                &key,
                &full_path,
                target.max_depth,
                config,
                snapshot,
                warnings,
            );
        }
        OpenKeyOutcome::NotFound => {}
        OpenKeyOutcome::AccessDenied => {
            warnings.push(CollectionWarning {
                scope: Scope::Registry,
                target: full_path,
                message:
                    "access denied opening registry key (run elevated for full HKLM visibility)"
                        .to_string(),
            });
        }
        OpenKeyOutcome::OtherError(code) => {
            warnings.push(CollectionWarning {
                scope: Scope::Registry,
                target: full_path,
                message: format!("Win32 error {code} opening registry key"),
            });
        }
    }
}

fn walk_key(
    key: &OwnedRegKey,
    full_path: &str,
    remaining_depth: usize,
    config: &CollectionConfig,
    snapshot: &mut RegistrySnapshot,
    warnings: &mut Vec<CollectionWarning>,
) {
    if config.is_registry_excluded(full_path) {
        return;
    }

    let values = match key.enum_values() {
        Ok(vals) => vals,
        Err(code) => {
            warnings.push(CollectionWarning {
                scope: Scope::Registry,
                target: full_path.to_string(),
                message: format!("Win32 error {code} enumerating values"),
            });
            return;
        }
    };

    snapshot.insert_key(RegistryKeySnapshot {
        path: full_path.to_string(),
        values,
    });

    if remaining_depth == 0 {
        return;
    }

    let subkeys = match key.enum_subkeys() {
        Ok(subs) => subs,
        Err(code) => {
            warnings.push(CollectionWarning {
                scope: Scope::Registry,
                target: full_path.to_string(),
                message: format!("Win32 error {code} enumerating subkeys"),
            });
            return;
        }
    };

    for child_name in subkeys {
        let child_path = format!("{full_path}\\{child_name}");
        if config.is_registry_excluded(&child_path) {
            continue;
        }
        match key.open_subkey(&child_name, RegView::View64) {
            OpenKeyOutcome::Opened(child_key) => {
                walk_key(
                    &child_key,
                    &child_path,
                    remaining_depth - 1,
                    config,
                    snapshot,
                    warnings,
                );
            }
            OpenKeyOutcome::NotFound => {}
            OpenKeyOutcome::AccessDenied => {
                warnings.push(CollectionWarning {
                    scope: Scope::Registry,
                    target: child_path,
                    message: "access denied".to_string(),
                });
            }
            OpenKeyOutcome::OtherError(code) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Registry,
                    target: child_path,
                    message: format!("Win32 error {code} opening subkey"),
                });
            }
        }
    }
}
