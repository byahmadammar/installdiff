use std::collections::HashMap;

use crate::collectors::windows::registry_api::{
    OpenKeyOutcome, OwnedRegKey, RegView, format_win32_reg_error,
};
use crate::config::{CollectionConfig, RegistryWatchTarget, Scope};
use crate::model::{CollectionWarning, RegistryKeySnapshot, RegistrySnapshot};

struct WalkState<'a> {
    config: &'a CollectionConfig,
    snapshot: RegistrySnapshot,
    warnings: &'a mut Vec<CollectionWarning>,
    visited_depths: HashMap<String, usize>,
    key_cap_reached: bool,
}

/// Collects all configured registry subtrees up to each target's bounded recursion depth.
pub fn collect_registry_trees(
    config: &CollectionConfig,
    warnings: &mut Vec<CollectionWarning>,
) -> RegistrySnapshot {
    let mut state = WalkState {
        config,
        snapshot: RegistrySnapshot::default(),
        warnings,
        visited_depths: HashMap::new(),
        key_cap_reached: false,
    };

    for target in &config.registry_targets {
        if state.key_cap_reached {
            break;
        }
        collect_target(target, &mut state);
    }

    state.snapshot
}

fn collect_target(target: &RegistryWatchTarget, state: &mut WalkState<'_>) {
    let full_path = target.full_path();
    if state.config.is_registry_excluded(&full_path) {
        return;
    }

    let root = OwnedRegKey::root(target.hive);
    match root.open_subkey_no_follow(&target.subkey, RegView::View64) {
        OpenKeyOutcome::Opened(key) => {
            match key.is_symbolic_link() {
                Ok(true) => {
                    state.warnings.push(CollectionWarning {
                        scope: Scope::Registry,
                        target: full_path,
                        message: "skipped registry symbolic link (REG_LINK)".to_string(),
                    });
                    return;
                }
                Ok(false) => {}
                Err(code) => {
                    state.warnings.push(CollectionWarning {
                        scope: Scope::Registry,
                        target: full_path,
                        message: format_win32_reg_error(code, "checking registry link status"),
                    });
                    return;
                }
            }
            walk_key(&key, &full_path, target.max_depth, state);
        }
        OpenKeyOutcome::NotFound => {}
        OpenKeyOutcome::AccessDenied => {
            state.warnings.push(CollectionWarning {
                scope: Scope::Registry,
                target: full_path,
                message:
                    "access denied opening registry key (run elevated for full HKLM visibility)"
                        .to_string(),
            });
        }
        OpenKeyOutcome::OtherError(code) => {
            state.warnings.push(CollectionWarning {
                scope: Scope::Registry,
                target: full_path,
                message: format!("Win32 error {code} opening registry key"),
            });
        }
    }
}

fn walk_key(key: &OwnedRegKey, full_path: &str, remaining_depth: usize, state: &mut WalkState<'_>) {
    if state.key_cap_reached || state.config.is_registry_excluded(full_path) {
        return;
    }

    let lower_path = full_path.to_ascii_lowercase();
    let prev_depth = state.visited_depths.get(&lower_path).copied();
    if prev_depth.is_some_and(|prev| prev >= remaining_depth) {
        return;
    }
    state.visited_depths.insert(lower_path, remaining_depth);

    // Only enumerate values and insert key the first time this path is visited.
    if prev_depth.is_none() {
        let max_keys = state.config.max_reg_keys;
        if max_keys > 0 && state.snapshot.keys.len() >= max_keys {
            state.key_cap_reached = true;
            state.warnings.push(CollectionWarning {
                scope: Scope::Registry,
                target: full_path.to_string(),
                message: format!(
                    "registry collection truncated at max_reg_keys cap ({max_keys}); remaining keys skipped"
                ),
            });
            return;
        }

        let outcome = match key.enum_values_with_limit(Some(state.config.max_value_bytes)) {
            Ok(res) => res,
            Err(code) => {
                state.warnings.push(CollectionWarning {
                    scope: Scope::Registry,
                    target: full_path.to_string(),
                    message: format_win32_reg_error(code, "enumerating values"),
                });
                return;
            }
        };
        let values = outcome.values;
        let skipped_oversized = outcome.skipped_oversized;

        for (val_name, val_len) in skipped_oversized {
            let display_name = if val_name.is_empty() {
                "(Default)".to_string()
            } else {
                val_name
            };
            state.warnings.push(CollectionWarning {
                scope: Scope::Registry,
                target: full_path.to_string(),
                message: format!(
                    "skipped registry value '{display_name}' ({val_len} bytes exceeds max_value_bytes cap {})",
                    crate::collectors::windows::registry_api::effective_value_byte_cap(
                        state.config.max_value_bytes
                    )
                ),
            });
        }

        state.snapshot.insert_key(RegistryKeySnapshot {
            path: full_path.to_string(),
            values,
        });
    }

    if remaining_depth == 0 || state.key_cap_reached {
        return;
    }

    let subkeys = match key.enum_subkeys() {
        Ok(subs) => subs,
        Err(code) => {
            state.warnings.push(CollectionWarning {
                scope: Scope::Registry,
                target: full_path.to_string(),
                message: format_win32_reg_error(code, "enumerating subkeys"),
            });
            return;
        }
    };

    for child_name in subkeys {
        if state.key_cap_reached {
            break;
        }
        let child_path = format!("{full_path}\\{child_name}");
        if state.config.is_registry_excluded(&child_path) {
            continue;
        }
        if state
            .visited_depths
            .get(&child_path.to_ascii_lowercase())
            .is_some_and(|&prev| prev >= remaining_depth - 1)
        {
            continue;
        }

        match key.open_subkey_no_follow(&child_name, RegView::View64) {
            OpenKeyOutcome::Opened(child_key) => {
                match child_key.is_symbolic_link() {
                    Ok(true) => {
                        state.warnings.push(CollectionWarning {
                            scope: Scope::Registry,
                            target: child_path,
                            message: "skipped registry symbolic link (REG_LINK)".to_string(),
                        });
                        continue;
                    }
                    Ok(false) => {}
                    Err(code) => {
                        state.warnings.push(CollectionWarning {
                            scope: Scope::Registry,
                            target: child_path,
                            message: format_win32_reg_error(
                                code,
                                "checking subkey symbolic link status",
                            ),
                        });
                        continue;
                    }
                }
                walk_key(&child_key, &child_path, remaining_depth - 1, state);
            }
            OpenKeyOutcome::NotFound => {}
            OpenKeyOutcome::AccessDenied => {
                state.warnings.push(CollectionWarning {
                    scope: Scope::Registry,
                    target: child_path,
                    message: "access denied".to_string(),
                });
            }
            OpenKeyOutcome::OtherError(code) => {
                state.warnings.push(CollectionWarning {
                    scope: Scope::Registry,
                    target: child_path,
                    message: format!("Win32 error {code} opening subkey"),
                });
            }
        }
    }
}
