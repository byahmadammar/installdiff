pub mod env;
pub mod programs;
pub mod registry;
pub mod registry_api;
pub mod services;
pub mod startup;
pub mod tasks;

use crate::collectors::SystemCollector;
use crate::config::CollectionConfig;
use crate::error::Result;
use crate::model::{
    CollectionWarning, EnvSnapshot, InstalledProgram, RegistrySnapshot, ScheduledTask,
    StartupEntry, WindowsService,
};

/// Native Windows collector using Win32 Registry APIs, Service Control Manager,
/// Task Scheduler XML, hosts file, and filesystem inspection.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsCollector;

impl SystemCollector for WindowsCollector {
    fn collect_programs(
        &self,
        config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<InstalledProgram>> {
        Ok(programs::collect_installed_programs(config, warnings))
    }

    fn collect_services(
        &self,
        _config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<WindowsService>> {
        Ok(services::collect_windows_services(warnings))
    }

    fn collect_scheduled_tasks(
        &self,
        _config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<ScheduledTask>> {
        Ok(tasks::collect_scheduled_tasks(warnings))
    }

    fn collect_startup_entries(
        &self,
        _config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<Vec<StartupEntry>> {
        Ok(startup::collect_startup_entries(warnings))
    }

    fn collect_registry(
        &self,
        config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<RegistrySnapshot> {
        Ok(registry::collect_registry_trees(config, warnings))
    }

    fn collect_env(
        &self,
        _config: &CollectionConfig,
        warnings: &mut Vec<CollectionWarning>,
    ) -> Result<EnvSnapshot> {
        Ok(env::collect_env_snapshot(warnings))
    }
}
