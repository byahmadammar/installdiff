use serde::{Deserialize, Serialize};

/// Scope of a startup or environment entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryScope {
    Machine,
    User,
}

impl EntryScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Machine => "Machine",
            Self::User => "User",
        }
    }
}

/// Mechanism by which a startup item runs at Windows logon/boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupKind {
    RegistryRun,
    RegistryRunOnce,
    RegistryPolicyRun,
    StartupFolder,
}

impl StartupKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegistryRun => "Registry Run",
            Self::RegistryRunOnce => "Registry RunOnce",
            Self::RegistryPolicyRun => "Policy Run",
            Self::StartupFolder => "Startup Folder",
        }
    }
}

/// An autorun entry captured from Registry Run/RunOnce keys or Startup folders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    /// Stable identifier combining location and entry name.
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub kind: StartupKind,
    pub scope: EntryScope,
}
