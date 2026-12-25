use serde::{Deserialize, Serialize};

/// Registry hive / architecture view where an installed program entry lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramScope {
    Machine64,
    Machine32,
    User64,
    User32,
}

impl ProgramScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Machine64 => "HKLM64",
            Self::Machine32 => "HKLM32",
            Self::User64 => "HKCU64",
            Self::User32 => "HKCU32",
        }
    }
}

/// An installed application discovered from Windows Uninstall registry keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledProgram {
    /// Stable identifier (`<SCOPE>\<SubkeyName>`).
    pub id: String,
    pub scope: ProgramScope,
    pub registry_key: String,
    pub display_name: String,
    pub display_version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub install_date: Option<String>,
    pub estimated_size_kb: Option<u64>,
    pub system_component: bool,
}

impl InstalledProgram {
    /// Human-friendly display label combining name and optional version.
    pub fn display_label(&self) -> String {
        match &self.display_version {
            Some(ver) if !ver.is_empty() => format!("{} ({ver})", self.display_name),
            _ => self.display_name.clone(),
        }
    }
}
