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

    /// Returns the relative key depth of `canonical_path` beneath this watch target (`Some(0)` if
    /// equal to `self.full_path()`, `Some(1)` for direct child, etc.), or `None` if outside it.
    pub fn relative_depth(&self, canonical_path: &str) -> Option<usize> {
        let target_norm = self
            .full_path()
            .trim()
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        let path_norm = canonical_path
            .trim()
            .trim_end_matches('\\')
            .to_ascii_lowercase();

        if path_norm == target_norm {
            return Some(0);
        }

        let rest = path_norm.strip_prefix(&target_norm)?.strip_prefix('\\')?;
        let depth = rest.split('\\').filter(|seg| !seg.is_empty()).count();
        Some(depth)
    }

    /// Returns `true` if `canonical_path` lies within this watch target's `max_depth`.
    pub fn covers_path(&self, canonical_path: &str) -> bool {
        self.relative_depth(canonical_path)
            .is_some_and(|depth| depth <= self.max_depth)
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

/// Default cap on total registry keys captured per snapshot (`0` = unlimited).
pub const DEFAULT_MAX_REG_KEYS: usize = 50_000;

/// Default cap on individual registry value data size in bytes (`1 MiB`, `0` = unlimited up to 16 MiB).
pub const DEFAULT_MAX_VALUE_BYTES: usize = 1_048_576;

const fn default_max_reg_keys() -> usize {
    DEFAULT_MAX_REG_KEYS
}

const fn default_max_value_bytes() -> usize {
    DEFAULT_MAX_VALUE_BYTES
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
    /// Maximum total registry keys captured per snapshot (`0` = unlimited).
    #[serde(default = "default_max_reg_keys")]
    pub max_reg_keys: usize,
    /// Maximum byte size per individual registry value (`0` = unlimited up to 16 MiB hard cap).
    #[serde(default = "default_max_value_bytes")]
    pub max_value_bytes: usize,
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
            max_reg_keys: DEFAULT_MAX_REG_KEYS,
            max_value_bytes: DEFAULT_MAX_VALUE_BYTES,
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
        is_path_excluded(full_path, &self.registry_excludes)
    }
}

/// Returns `true` if `full_path` matches any case-insensitive exclusion pattern.
pub fn is_path_excluded(full_path: &str, excludes: &[String]) -> bool {
    let lower = full_path.to_ascii_lowercase();
    excludes
        .iter()
        .any(|pattern| !pattern.is_empty() && lower.contains(&pattern.to_ascii_lowercase()))
}

/// Returns `true` if `canonical_path` is covered by at least one watch target and not excluded
/// along the walked subpath from that target down to `canonical_path`.
pub fn is_registry_path_covered(
    canonical_path: &str,
    targets: &[RegistryWatchTarget],
    excludes: &[String],
) -> bool {
    let path_norm = canonical_path.trim().trim_end_matches('\\');
    for target in targets {
        let Some(depth) = target.relative_depth(path_norm) else {
            continue;
        };
        if depth > target.max_depth {
            continue;
        }
        let target_full = target.full_path();
        if is_path_excluded(&target_full, excludes) || is_path_excluded(path_norm, excludes) {
            continue;
        }
        // Check intermediate segments from target_full down to path_norm as walk_key would.
        let mut excluded_ancestor = false;
        let target_len = target_full.len();
        if path_norm.len() > target_len {
            for (idx, b) in path_norm.bytes().enumerate() {
                if idx > target_len && b == b'\\' && is_path_excluded(&path_norm[..idx], excludes) {
                    excluded_ancestor = true;
                    break;
                }
            }
        }
        if !excluded_ancestor {
            return true;
        }
    }
    false
}

/// Returns `true` when `canonical_path` sits at `max_depth` for every covering target (meaning
/// deeper child subkeys were not captured during collection).
pub fn is_registry_path_at_max_depth(
    canonical_path: &str,
    targets: &[RegistryWatchTarget],
) -> bool {
    let mut covered = false;
    for target in targets {
        let Some(depth) = target.relative_depth(canonical_path) else {
            continue;
        };
        if depth <= target.max_depth {
            covered = true;
            if depth < target.max_depth {
                return false;
            }
        }
    }
    covered
}

/// Returns `true` when two snapshots share identical normalized watch targets and exclusions.
pub fn registry_provenance_matches(
    before_targets: &[RegistryWatchTarget],
    before_excludes: &[String],
    after_targets: &[RegistryWatchTarget],
    after_excludes: &[String],
) -> bool {
    let norm_targets = |list: &[RegistryWatchTarget]| -> BTreeSet<(RegistryHive, String, usize)> {
        list.iter()
            .map(|t| (t.hive, t.subkey.to_ascii_lowercase(), t.max_depth))
            .collect()
    };
    let norm_excludes = |list: &[String]| -> BTreeSet<String> {
        list.iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    };

    norm_targets(before_targets) == norm_targets(after_targets)
        && norm_excludes(before_excludes) == norm_excludes(after_excludes)
}

/// Deduplicates exact/case-colliding registry watch targets (retaining the deepest `max_depth`)
/// and drops child targets strictly subsumed by an ancestor target's depth.
pub fn deduplicate_registry_targets(targets: Vec<RegistryWatchTarget>) -> Vec<RegistryWatchTarget> {
    let mut merged: Vec<RegistryWatchTarget> = Vec::with_capacity(targets.len());
    for target in targets {
        let key_lower = target.subkey.to_ascii_lowercase();
        if let Some(existing) = merged
            .iter_mut()
            .find(|t| t.hive == target.hive && t.subkey.eq_ignore_ascii_case(&key_lower))
        {
            if target.max_depth > existing.max_depth {
                existing.max_depth = target.max_depth;
            }
        } else {
            merged.push(target);
        }
    }

    let mut result = Vec::with_capacity(merged.len());
    for (idx, candidate) in merged.iter().enumerate() {
        let candidate_path = candidate.full_path();
        let subsumed = merged.iter().enumerate().any(|(other_idx, other)| {
            if other_idx == idx {
                return false;
            }
            other.relative_depth(&candidate_path).is_some_and(|delta| {
                delta > 0 && other.max_depth >= delta.saturating_add(candidate.max_depth)
            })
        });
        if !subsumed {
            result.push(candidate.clone());
        }
    }
    result
}

/// Curated default Windows registry subtrees covering common installer footprints
/// while avoiding noisy OS caches (e.g. MUI/MRU/BAM).
pub fn default_registry_targets() -> Vec<RegistryWatchTarget> {
    use RegistryHive::{HkeyCurrentUser as HKCU, HkeyLocalMachine as HKLM};

    deduplicate_registry_targets(vec![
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
        RegistryWatchTarget::new(
            HKLM,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            1,
        ),
        RegistryWatchTarget::new(HKCU, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 1),
        RegistryWatchTarget::new(
            HKCU,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            1,
        ),
        RegistryWatchTarget::new(
            HKCU,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            1,
        ),
        RegistryWatchTarget::new(
            HKCU,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            1,
        ),
        RegistryWatchTarget::new(
            HKCU,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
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
        RegistryWatchTarget::new(
            HKCU,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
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
        // Top-level SOFTWARE vendor keys (depth 1 catches newly created vendor roots cleanly;
        // runtime traversal deduplicates overlapping WOW6432Node/Classes roots automatically)
        RegistryWatchTarget::new(HKLM, r"SOFTWARE", 1),
        RegistryWatchTarget::new(HKLM, r"SOFTWARE\WOW6432Node", 1),
        RegistryWatchTarget::new(HKCU, r"SOFTWARE", 1),
        // User-scoped file associations & URI protocols
        RegistryWatchTarget::new(HKCU, r"SOFTWARE\Classes", 1),
    ])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_targets_include_policies_and_hkcu_wow64_and_deduplicate_merges_overlaps() {
        let targets = default_registry_targets();
        let full_paths: Vec<String> = targets.iter().map(RegistryWatchTarget::full_path).collect();
        assert!(full_paths.iter().any(|p| p == r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"));
        assert!(full_paths.iter().any(|p| p == r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"));
        assert!(
            full_paths.iter().any(|p| p
                == r"HKEY_CURRENT_USER\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")
        );
        assert!(full_paths.iter().any(|p| p
            == r"HKEY_CURRENT_USER\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"));
        assert!(full_paths.iter().any(|p| p == r"HKEY_CURRENT_USER\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"));

        // Exact duplicates merge to max depth; ancestor target subsumes shallower child.
        let deduped = deduplicate_registry_targets(vec![
            RegistryWatchTarget::new(RegistryHive::HkeyLocalMachine, r"SOFTWARE", 2),
            RegistryWatchTarget::new(RegistryHive::HkeyLocalMachine, r"SOFTWARE\WOW6432Node", 1),
            RegistryWatchTarget::new(RegistryHive::HkeyCurrentUser, r"SOFTWARE\App", 2),
            RegistryWatchTarget::new(RegistryHive::HkeyCurrentUser, r"software\app", 5),
        ]);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].full_path(), r"HKEY_LOCAL_MACHINE\SOFTWARE");
        assert_eq!(deduped[0].max_depth, 2);
        assert_eq!(deduped[1].full_path(), r"HKEY_CURRENT_USER\SOFTWARE\App");
        assert_eq!(deduped[1].max_depth, 5);
    }

    #[test]
    fn registry_path_coverage_and_max_depth_checks() {
        let targets = vec![RegistryWatchTarget::new(
            RegistryHive::HkeyLocalMachine,
            r"SOFTWARE",
            1,
        )];
        let excludes = vec![r"\Microsoft".to_string()];

        assert!(is_registry_path_covered(
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Acme",
            &targets,
            &excludes
        ));
        assert!(!is_registry_path_covered(
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Acme\Deep",
            &targets,
            &excludes
        ));
        assert!(!is_registry_path_covered(
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft",
            &targets,
            &excludes
        ));
        assert!(is_registry_path_at_max_depth(
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Acme",
            &targets
        ));
        assert!(!is_registry_path_at_max_depth(
            r"HKEY_LOCAL_MACHINE\SOFTWARE",
            &targets
        ));
    }
}
