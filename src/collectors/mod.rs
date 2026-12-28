pub mod folders;
pub mod hosts;
pub mod tasks_xml;

#[cfg(windows)]
pub mod windows;

use crate::config::{CollectionConfig, Scope};
use crate::error::Result;
use crate::model::{
    CollectionWarning, EnvSnapshot, FolderSnapshot, HostsSnapshot, InstalledProgram,
    RegistrySnapshot, ScheduledTask, Snapshot, StartupEntry, WindowsService,
};

/// Abstraction over OS-level system inspection so snapshot collection can be
/// exercised natively on Windows and deterministically tested on any platform.
pub trait SystemCollector: Send + Sync {
    fn collect_programs(
        &self,
        config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<InstalledProgram>>;

    fn collect_services(
        &self,
        config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<WindowsService>>;

    fn collect_scheduled_tasks(
        &self,
        config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<ScheduledTask>>;

    fn collect_startup_entries(
        &self,
        config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<StartupEntry>>;

    fn collect_registry(
        &self,
        config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<RegistrySnapshot>;

    fn collect_env(
        &self,
        config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<EnvSnapshot>;

    fn collect_hosts(
        &self,
        config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<HostsSnapshot> {
        let path = config
            .hosts_path
            .clone()
            .unwrap_or_else(hosts::default_hosts_path);
        Ok(hosts::collect_hosts_file(&path, warnings))
    }

    fn collect_folders(
        &self,
        config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<FolderSnapshot>> {
        let targets = folders::resolve_folder_targets(config);
        Ok(folders::collect_folders(&targets, warnings))
    }
}

/// Captures a full `Snapshot` using the supplied `SystemCollector` and `CollectionConfig`.
pub fn collect_snapshot(
    collector: &dyn SystemCollector,
    config: &CollectionConfig,
    label: Option<String>,
) -> Result<Snapshot> {
    let mut snapshot = Snapshot::empty(config.scopes.clone(), label);
    if config.has_scope(Scope::Registry) {
        snapshot
            .metadata
            .registry_targets
            .clone_from(&config.registry_targets);
        snapshot
            .metadata
            .registry_excludes
            .clone_from(&config.registry_excludes);
    }
    let mut warnings = Vec::new();

    if config.has_scope(Scope::Programs) {
        snapshot.programs = collector.collect_programs(config, &mut warnings)?;
    }
    if config.has_scope(Scope::Services) {
        snapshot.services = collector.collect_services(config, &mut warnings)?;
    }
    if config.has_scope(Scope::ScheduledTasks) {
        snapshot.scheduled_tasks = collector.collect_scheduled_tasks(config, &mut warnings)?;
    }
    if config.has_scope(Scope::Startup) {
        snapshot.startup_entries = collector.collect_startup_entries(config, &mut warnings)?;
    }
    if config.has_scope(Scope::Registry) {
        snapshot.registry = collector.collect_registry(config, &mut warnings)?;
    }
    if config.has_scope(Scope::Env) {
        snapshot.env = collector.collect_env(config, &mut warnings)?;
    }
    if config.has_scope(Scope::Hosts) {
        snapshot.hosts = Some(collector.collect_hosts(config, &mut warnings)?);
    }
    if config.has_scope(Scope::Folders) {
        snapshot.folders = collector.collect_folders(config, &mut warnings)?;
    }

    snapshot.warnings = warnings;
    Ok(snapshot)
}

/// Constructs the platform's live system collector (Windows only).
#[cfg(windows)]
pub fn live_collector() -> Result<Box<dyn SystemCollector>> {
    Ok(Box::new(windows::WindowsCollector))
}

/// Returns `InstallDiffError::UnsupportedPlatform` on non-Windows targets.
#[cfg(not(windows))]
pub fn live_collector() -> Result<Box<dyn SystemCollector>> {
    Err(crate::error::InstallDiffError::UnsupportedPlatform)
}
