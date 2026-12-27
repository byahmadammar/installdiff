pub mod env;
pub mod hosts;
pub mod items;
pub mod registry;

use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{InstallDiffError, Result};
use crate::model::{
    CollectionWarning, InstalledProgram, ScheduledTask, Snapshot, SnapshotMetadata, StartupEntry,
    WindowsService,
};

pub use env::{EnvDiff, EnvScopeDiff, PathDiff};
pub use hosts::{HostsDiff, HostsMapping, HostsMappingModified};
pub use items::{CollectionDiff, FolderDiff, ModifiedItem};
pub use registry::{RegistryDiff, RegistryKeyModification, RegistryValueChange};

/// Current JSON schema version for serialized `SnapshotDiff` files.
pub const DIFF_SCHEMA_VERSION: u32 = 1;

/// Options controlling sensitivity of snapshot comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiffOptions {
    /// Include transient service runtime state transitions (`Running` <-> `Stopped`).
    pub include_service_state: bool,
    /// Include directory/file timestamp ticks even when no entries were added/removed/resized.
    pub include_folder_mtimes: bool,
}

/// High-level summary counters across all 8 monitored Windows domains.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiffSummary {
    pub programs: usize,
    pub services: usize,
    pub scheduled_tasks: usize,
    pub startup_entries: usize,
    pub registry_keys_added: usize,
    pub registry_keys_removed: usize,
    pub registry_values_changed: usize,
    pub env_changes: usize,
    pub hosts_changes: usize,
    pub folder_changes: usize,
    pub total_changes: usize,
}

impl DiffSummary {
    pub const fn has_changes(&self) -> bool {
        self.total_changes > 0
    }
}

/// Structured diff between a before and after `Snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub schema_version: u32,
    pub generated_at: DateTime<Utc>,
    pub before_metadata: SnapshotMetadata,
    pub after_metadata: SnapshotMetadata,
    pub installer_command: Option<String>,
    pub installer_exit_code: Option<i32>,
    pub installer_duration_ms: Option<u64>,
    pub summary: DiffSummary,
    pub programs: CollectionDiff<InstalledProgram>,
    pub services: CollectionDiff<WindowsService>,
    pub scheduled_tasks: CollectionDiff<ScheduledTask>,
    pub startup_entries: CollectionDiff<StartupEntry>,
    pub registry: RegistryDiff,
    pub env: EnvDiff,
    pub hosts: Option<HostsDiff>,
    pub folders: Vec<FolderDiff>,
    pub before_warnings: Vec<CollectionWarning>,
    pub after_warnings: Vec<CollectionWarning>,
}

impl SnapshotDiff {
    /// Saves this diff atomically to disk as pretty-printed JSON.
    pub fn save_json(&self, path: &Path) -> Result<()> {
        crate::atomic_io::write_json_pretty_atomic(path, self)
    }

    /// Loads a previously saved `SnapshotDiff` from JSON and validates its schema version.
    pub fn load_json(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|source| InstallDiffError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let diff: Self = serde_json::from_str(&raw)?;
        if diff.schema_version != DIFF_SCHEMA_VERSION {
            return Err(InstallDiffError::UnsupportedSchemaVersion {
                kind: "diff",
                found: diff.schema_version,
                expected: DIFF_SCHEMA_VERSION,
            });
        }
        Ok(diff)
    }
}

/// Computes a full structured diff between `before` and `after` snapshots.
pub fn compute_diff(before: &Snapshot, after: &Snapshot, options: DiffOptions) -> SnapshotDiff {
    let programs = items::diff_programs(&before.programs, &after.programs);
    let services = items::diff_services(
        &before.services,
        &after.services,
        options.include_service_state,
    );
    let scheduled_tasks = items::diff_tasks(&before.scheduled_tasks, &after.scheduled_tasks);
    let startup_entries = items::diff_startup(&before.startup_entries, &after.startup_entries);
    let registry = registry::diff_registry(&before.registry, &after.registry);
    let env = env::diff_env(&before.env, &after.env);

    // Do not fabricate false "hosts deleted / all mappings removed" diffs when either snapshot
    // could not read the hosts file (the read error is preserved in warnings).
    let hosts_unreadable = before
        .warnings
        .iter()
        .chain(after.warnings.iter())
        .any(|w| w.scope == crate::config::Scope::Hosts);
    let hosts = if hosts_unreadable {
        None
    } else {
        hosts::diff_hosts(before.hosts.as_ref(), after.hosts.as_ref()).filter(|h| !h.is_empty())
    };

    // Exclude folder roots whose directory listing failed from fabricating false removals.
    let unreadable_folders: std::collections::BTreeSet<String> = before
        .warnings
        .iter()
        .chain(after.warnings.iter())
        .filter(|w| {
            w.scope == crate::config::Scope::Folders
                && (w.message.starts_with("unable to read directory:")
                    || w.message.starts_with("unable to inspect directory:"))
        })
        .map(|w| w.target.to_ascii_lowercase())
        .collect();
    let folders: Vec<FolderDiff> = items::diff_folders(
        &before.folders,
        &after.folders,
        options.include_folder_mtimes,
    )
    .into_iter()
    .filter(|fd| !unreadable_folders.contains(&fd.root_path.to_ascii_lowercase()))
    .collect();

    let registry_values_changed: usize = registry
        .modified_keys
        .iter()
        .map(|k| k.value_changes.len())
        .sum();
    let folder_changes: usize = folders.iter().map(FolderDiff::total_changes).sum();
    let hosts_changes = hosts.as_ref().map_or(0, HostsDiff::total_changes);

    let total_changes = programs.total_changes()
        + services.total_changes()
        + scheduled_tasks.total_changes()
        + startup_entries.total_changes()
        + registry.added_keys.len()
        + registry.removed_keys.len()
        + registry_values_changed
        + env.total_changes()
        + hosts_changes
        + folder_changes;

    let summary = DiffSummary {
        programs: programs.total_changes(),
        services: services.total_changes(),
        scheduled_tasks: scheduled_tasks.total_changes(),
        startup_entries: startup_entries.total_changes(),
        registry_keys_added: registry.added_keys.len(),
        registry_keys_removed: registry.removed_keys.len(),
        registry_values_changed,
        env_changes: env.total_changes(),
        hosts_changes,
        folder_changes,
        total_changes,
    };

    SnapshotDiff {
        schema_version: DIFF_SCHEMA_VERSION,
        generated_at: Utc::now(),
        before_metadata: before.metadata.clone(),
        after_metadata: after.metadata.clone(),
        installer_command: None,
        installer_exit_code: None,
        installer_duration_ms: None,
        summary,
        programs,
        services,
        scheduled_tasks,
        startup_entries,
        registry,
        env,
        hosts,
        folders,
        before_warnings: before.warnings.clone(),
        after_warnings: after.warnings.clone(),
    }
}
