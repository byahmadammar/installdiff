use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{InstallDiffError, Result};
use crate::model::RegistryHive;

/// Individual system domains that `InstallDiff` can snapshot and compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Programs,
    Services,
    ScheduledTasks,
    Startup,
    Registry,
    Env,
    Hosts,
    Folders,
}

impl Scope {
    /// Returns every supported snapshot scope in canonical display order.
    pub const fn all() -> &'static [Self] {
        &[
            Self::Programs,
            Self::Services,
            Self::ScheduledTasks,
            Self::Startup,
            Self::Registry,
            Self::Env,
            Self::Hosts,
            Self::Folders,
        ]
    }

    /// Short CLI identifier for this scope.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Programs => "programs",
            Self::Services => "services",
            Self::ScheduledTasks => "tasks",
            Self::Startup => "startup",
            Self::Registry => "registry",
            Self::Env => "env",
            Self::Hosts => "hosts",
            Self::Folders => "folders",
        }
    }
}

impl FromStr for Scope {
    type Err = InstallDiffError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "programs" | "program" | "apps" => Ok(Self::Programs),
            "services" | "service" | "svc" => Ok(Self::Services),
            "tasks" | "task" | "scheduled_tasks" | "scheduled-tasks" => Ok(Self::ScheduledTasks),
            "startup" | "autoruns" | "run" => Ok(Self::Startup),
            "registry" | "reg" => Ok(Self::Registry),
            "env" | "environment" | "path" => Ok(Self::Env),
            "hosts" | "host" => Ok(Self::Hosts),
            "folders" | "folder" | "dirs" | "directories" => Ok(Self::Folders),
            other => Err(InstallDiffError::UnknownScope(other.to_string())),
        }
    }
}

/// A registry root path and bounded recursion depth to snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryWatchTarget {
    pub hive: RegistryHive,
    pub subkey: String,
    /// Maximum subkey recursion depth (`0` = only values of this key, `1` = direct child keys too, etc.).
    pub max_depth: usize,
}

impl RegistryWatchTarget {
    /// Creates a new watch target with normalized backslashes.
    pub fn new(hive: RegistryHive, subkey: impl Into<String>, max_depth: usize) -> Self {
        let normalized = subkey
            .into()
            .replace('/', "\\")
            .trim_matches('\\')
            .to_string();
        Self {
            hive,
            subkey: normalized,
            max_depth,
        }
    }

    /// Canonical full key path using full hive name (e.g. `HKEY_LOCAL_MACHINE\SOFTWARE\...`).
    pub fn full_path(&self) -> String {
        if self.subkey.is_empty() {
            self.hive.canonical_name().to_string()
        } else {
            format!("{}\\{}", self.hive.canonical_name(), self.subkey)
        }
    }

    /// Parses a user-supplied spec like `HKLM\SOFTWARE\MyVendor` or `HKCU\SOFTWARE\MyApp@4`.
    pub fn parse(spec: &str, default_depth: usize) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(InstallDiffError::InvalidRegistryPath {
                path: spec.to_string(),
                reason: "registry path cannot be empty".to_string(),
            });
        }

        let (path_part, depth) = match trimmed.rsplit_once('@') {
            Some((left, right))
                if !right.is_empty() && right.chars().all(|c| c.is_ascii_digit()) =>
            {
                let parsed_depth =
                    right
                        .parse::<usize>()
                        .map_err(|_| InstallDiffError::InvalidRegistryPath {
                            path: spec.to_string(),
                            reason: format!("invalid depth '@{right}'"),
                        })?;
                (left, parsed_depth)
            }
            _ => (trimmed, default_depth),
        };

        let normalized = path_part.replace('/', "\\");
        let (hive_str, subkey) = match normalized.split_once('\\') {
            Some((h, rest)) => (h, rest),
            None => (normalized.as_str(), ""),
        };

        let hive = RegistryHive::from_str(hive_str).map_err(|_| {
            InstallDiffError::InvalidRegistryPath {
                path: spec.to_string(),
                reason: format!(
                    "unrecognized hive '{hive_str}' (expected HKLM, HKCU, HKCR, HKU, or HKCC)"
                ),
            }
        })?;

        Ok(Self::new(hive, subkey, depth))
    }
}

/// A monitored top-level filesystem folder with a human-readable label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderWatchTarget {
    pub label: String,
    pub path: PathBuf,
}

impl FolderWatchTarget {
    pub fn new(label: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            label: label.into(),
            path: path.into(),
        }
    }
}

/// Configuration controlling what a snapshot captures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionConfig {
    /// Enabled snapshot domains.
    pub scopes: BTreeSet<Scope>,
    /// Selected registry subtrees to capture.
    pub registry_targets: Vec<RegistryWatchTarget>,
    /// Case-insensitive substring patterns of registry paths to skip (reduces OS noise).
    pub registry_excludes: Vec<String>,
    /// Optional explicit override for the hosts file path.
    pub hosts_path: Option<PathBuf>,
    /// Extra user-specified directories to inspect top-level contents of.
    pub extra_folders: Vec<FolderWatchTarget>,
    /// When `true`, replaces default Program Files/AppData folders with `extra_folders`.
    pub replace_default_folders: bool,
    /// Include hidden/system uninstall entries (`SystemComponent = 1`).
    pub include_system_components: bool,
}

impl Default for CollectionConfig {
    fn default() -> Self {
        Self {
            scopes: Scope::all().iter().copied().collect(),
            registry_targets: default_registry_targets(),
            registry_excludes: default_registry_excludes(),
            hosts_path: None,
            extra_folders: Vec::new(),
            replace_default_folders: false,
            include_system_components: false,
        }
    }
}

impl CollectionConfig {
    /// Returns `true` if the given scope is enabled.
    pub fn has_scope(&self, scope: Scope) -> bool {
        self.scopes.contains(&scope)
    }

    /// Returns `true` if a canonical registry path matches any configured exclusion pattern.
    pub fn is_registry_excluded(&self, full_path: &str) -> bool {
        let lower = full_path.to_ascii_lowercase();
        self.registry_excludes
            .iter()
            .any(|pattern| !pattern.is_empty() && lower.contains(&pattern.to_ascii_lowercase()))
    }
}

/// Curated default Windows registry subtrees covering common installer footprints
/// while avoiding noisy OS caches (e.g. MUI/MRU/BAM).
pub fn default_registry_targets() -> Vec<RegistryWatchTarget> {
    use RegistryHive::{HkeyCurrentUser as HKCU, HkeyLocalMachine as HKLM};

    vec![
        // Startup / Autoruns
        RegistryWatchTarget::new(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 1),
        RegistryWatchTarget::new(
            HKLM,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            1,
        ),
        RegistryWatchTarget::new(
            HKLM,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            1,
        ),
        RegistryWatchTarget::new(
            HKLM,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            1,
        ),
        RegistryWatchTarget::new(HKCU, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 1),
        RegistryWatchTarget::new(
            HKCU,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            1,
        ),
        // Uninstall metadata
        RegistryWatchTarget::new(
            HKLM,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            2,
        ),
        RegistryWatchTarget::new(
            HKLM,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            2,
        ),
        RegistryWatchTarget::new(
            HKCU,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            2,
        ),
        // App Paths (registered executables)
        RegistryWatchTarget::new(
            HKLM,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            2,
        ),
        RegistryWatchTarget::new(
            HKCU,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            2,
        ),
        // Persistent Environment & PATH
        RegistryWatchTarget::new(
            HKLM,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            0,
        ),
        RegistryWatchTarget::new(HKCU, r"Environment", 0),
        // Shell / Execution hooks
        RegistryWatchTarget::new(
            HKLM,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            2,
        ),
        RegistryWatchTarget::new(
            HKLM,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers",
            2,
        ),
        RegistryWatchTarget::new(
            HKLM,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects",
            2,
        ),
        // Top-level SOFTWARE vendor keys (depth 1 catches newly created vendor roots cleanly)
        RegistryWatchTarget::new(HKLM, r"SOFTWARE", 1),
        RegistryWatchTarget::new(HKLM, r"SOFTWARE\WOW6432Node", 1),
        RegistryWatchTarget::new(HKCU, r"SOFTWARE", 1),
        // User-scoped file associations & URI protocols
        RegistryWatchTarget::new(HKCU, r"SOFTWARE\Classes", 1),
    ]
}

/// Default noisy Windows registry paths skipped during recursive walks.
pub fn default_registry_excludes() -> Vec<String> {
    vec![
        r"\Local Settings\MuiCache".to_string(),
        r"\Shell\BagMRU".to_string(),
        r"\Shell\Bags".to_string(),
        r"\Explorer\ComDlg32".to_string(),
        r"\Explorer\RunMRU".to_string(),
        r"\Explorer\RecentDocs".to_string(),
        r"\Explorer\UserAssist".to_string(),
        r"\Microsoft\Windows\CurrentVersion\CloudStore".to_string(),
    ]
}
