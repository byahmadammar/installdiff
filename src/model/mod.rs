pub mod env;
pub mod folder;
pub mod hosts;
pub mod program;
pub mod registry;
pub mod service;
pub mod startup;
pub mod task;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::Scope;
use crate::error::{InstallDiffError, Result};

pub use env::{EnvSnapshot, EnvVar, normalize_path_entry, parse_path_entries};
pub use folder::{FolderEntry, FolderEntryKind, FolderSnapshot};
pub use hosts::{HostsEntry, HostsSnapshot, parse_hosts_content};
pub use program::{InstalledProgram, ProgramScope};
pub use registry::{
    RegValue, RegistryHive, RegistryKeySnapshot, RegistrySnapshot, canonicalize_registry_path,
    decode_utf16le_multi_sz, decode_utf16le_string, encode_multi_sz_utf16le, encode_utf16le_nul,
};
pub use service::{ServiceKind, ServiceStartType, ServiceState, WindowsService};
pub use startup::{EntryScope, StartupEntry, StartupKind};
pub use task::{ScheduledTask, TaskAction};

/// Current JSON schema version for serialized `Snapshot` files.
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Non-fatal warning recorded during snapshot collection (e.g., access denied on a restricted key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionWarning {
    pub scope: Scope,
    pub target: String,
    pub message: String,
}

/// Provenance metadata stored inside each snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    pub captured_at: DateTime<Utc>,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub installdiff_version: String,
    pub scopes: BTreeSet<Scope>,
    pub label: Option<String>,
}

impl Default for SnapshotMetadata {
    fn default() -> Self {
        Self {
            captured_at: Utc::now(),
            hostname: detect_hostname(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            installdiff_version: env!("CARGO_PKG_VERSION").to_string(),
            scopes: Scope::all().iter().copied().collect(),
            label: None,
        }
    }
}

/// Complete point-in-time snapshot of a Windows system's installer-relevant state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema_version: u32,
    pub metadata: SnapshotMetadata,
    pub programs: Vec<InstalledProgram>,
    pub services: Vec<WindowsService>,
    pub scheduled_tasks: Vec<ScheduledTask>,
    pub startup_entries: Vec<StartupEntry>,
    pub registry: RegistrySnapshot,
    pub env: EnvSnapshot,
    pub hosts: Option<HostsSnapshot>,
    pub folders: Vec<FolderSnapshot>,
    pub warnings: Vec<CollectionWarning>,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            metadata: SnapshotMetadata::default(),
            programs: Vec::new(),
            services: Vec::new(),
            scheduled_tasks: Vec::new(),
            startup_entries: Vec::new(),
            registry: RegistrySnapshot::default(),
            env: EnvSnapshot::default(),
            hosts: None,
            folders: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

impl Snapshot {
    /// Creates an empty snapshot tagged with the given scopes and optional label.
    pub fn empty(scopes: BTreeSet<Scope>, label: Option<String>) -> Self {
        Self {
            metadata: SnapshotMetadata {
                scopes,
                label,
                ..SnapshotMetadata::default()
            },
            ..Self::default()
        }
    }

    /// Saves this snapshot to disk as pretty-printed JSON.
    pub fn save_json(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| InstallDiffError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json).map_err(|source| InstallDiffError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Loads a snapshot from a JSON file on disk.
    pub fn load_json(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|source| InstallDiffError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(serde_json::from_str(&raw)?)
    }
}

fn detect_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown-host".to_string())
}
