use std::collections::BTreeMap;

use crate::collectors::windows::registry_api::{
    OpenKeyOutcome, OwnedRegKey, RegView, format_win32_reg_error,
};
use crate::config::Scope;
use crate::model::{CollectionWarning, EntryScope, EnvSnapshot, EnvVar, RegValue, RegistryHive};

const MACHINE_ENV_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
const USER_ENV_SUBKEY: &str = r"Environment";

/// Collects persistent Machine and User environment variables directly from the Windows Registry
/// so changes made by child installers are captured accurately (unlike process-local `std::env`).
pub fn collect_env_snapshot(warnings: &mut Vec<CollectionWarning>) -> EnvSnapshot {
    let machine = collect_scope_env(
        RegistryHive::HkeyLocalMachine,
        MACHINE_ENV_SUBKEY,
        EntryScope::Machine,
        warnings,
    );
    let user = collect_scope_env(
        RegistryHive::HkeyCurrentUser,
        USER_ENV_SUBKEY,
        EntryScope::User,
        warnings,
    );

    EnvSnapshot { machine, user }
}

fn collect_scope_env(
    hive: RegistryHive,
    subkey: &str,
    scope: EntryScope,
    warnings: &mut Vec<CollectionWarning>,
) -> BTreeMap<String, EnvVar> {
    let mut vars = BTreeMap::new();
    let full_path = format!("{}\\{subkey}", hive.canonical_name());
    let root = OwnedRegKey::root(hive);

    let key = match root.open_subkey(subkey, RegView::View64) {
        OpenKeyOutcome::Opened(k) => k,
        OpenKeyOutcome::NotFound => return vars,
        OpenKeyOutcome::AccessDenied => {
            warnings.push(CollectionWarning {
                scope: Scope::Env,
                target: full_path,
                message: "access denied reading environment registry key".to_string(),
            });
            return vars;
        }
        OpenKeyOutcome::OtherError(code) => {
            warnings.push(CollectionWarning {
                scope: Scope::Env,
                target: full_path,
                message: format!("Win32 error {code} reading environment registry key"),
            });
            return vars;
        }
    };

    let values = match key.enum_values() {
        Ok(v) => v,
        Err(code) => {
            warnings.push(CollectionWarning {
                scope: Scope::Env,
                target: full_path,
                message: format_win32_reg_error(code, "enumerating environment variables"),
            });
            return vars;
        }
    };

    for (name, val) in values {
        if name.is_empty() {
            continue;
        }
        let (value_str, expandable) = match val {
            RegValue::Sz(s) => (s, false),
            RegValue::ExpandSz(s) => (s, true),
            other => (other.display_preview(), false),
        };
        vars.insert(
            name.clone(),
            EnvVar {
                name,
                value: value_str,
                expandable,
                scope,
            },
        );
    }

    vars
}
