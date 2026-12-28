use serde::{Deserialize, Serialize};

/// Startup configuration of a Windows service or driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStartType {
    Boot,
    System,
    Auto,
    AutoDelayed,
    Demand,
    Disabled,
    Unknown(u32),
}

impl ServiceStartType {
    /// Converts a Windows `SERVICE_*_START` / registry `Start` DWORD and delayed flag.
    pub const fn from_win32(start: u32, delayed_auto: bool) -> Self {
        match start {
            0 => Self::Boot,
            1 => Self::System,
            2 if delayed_auto => Self::AutoDelayed,
            2 => Self::Auto,
            3 => Self::Demand,
            4 => Self::Disabled,
            other => Self::Unknown(other),
        }
    }

    pub fn label(self) -> String {
        match self {
            Self::Boot => "Boot".to_string(),
            Self::System => "System".to_string(),
            Self::Auto => "Automatic".to_string(),
            Self::AutoDelayed => "Automatic (Delayed)".to_string(),
            Self::Demand => "Manual".to_string(),
            Self::Disabled => "Disabled".to_string(),
            Self::Unknown(v) => format!("Unknown({v})"),
        }
    }
}

/// Service type category derived from Windows `Type` bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    KernelDriver,
    FileSystemDriver,
    Win32OwnProcess,
    Win32ShareProcess,
    UserService,
    Other(u32),
}

impl ServiceKind {
    pub const fn from_win32(service_type: u32) -> Self {
        // Mask out interactive flag (0x100) for primary kind classification.
        match service_type & !0x0100 {
            0x01 => Self::KernelDriver,
            0x02 => Self::FileSystemDriver,
            0x10 => Self::Win32OwnProcess,
            0x20 => Self::Win32ShareProcess,
            v if (v & 0x40) != 0 || (v & 0x80) != 0 => Self::UserService,
            other => Self::Other(other),
        }
    }

    pub fn label(self) -> String {
        match self {
            Self::KernelDriver => "KernelDriver".to_string(),
            Self::FileSystemDriver => "FileSystemDriver".to_string(),
            Self::Win32OwnProcess => "Win32OwnProcess".to_string(),
            Self::Win32ShareProcess => "Win32ShareProcess".to_string(),
            Self::UserService => "UserService".to_string(),
            Self::Other(v) => format!("Other(0x{v:x})"),
        }
    }
}

/// Current runtime state reported by Service Control Manager (informational by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
    Unknown,
}

impl ServiceState {
    pub const fn from_win32(state: u32) -> Self {
        match state {
            1 => Self::Stopped,
            2 => Self::StartPending,
            3 => Self::StopPending,
            4 => Self::Running,
            5 => Self::ContinuePending,
            6 => Self::PausePending,
            7 => Self::Paused,
            _ => Self::Unknown,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Stopped => "Stopped",
            Self::StartPending => "StartPending",
            Self::StopPending => "StopPending",
            Self::Running => "Running",
            Self::ContinuePending => "ContinuePending",
            Self::PausePending => "PausePending",
            Self::Paused => "Paused",
            Self::Unknown => "Unknown",
        }
    }
}

/// A Windows service or driver entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsService {
    /// Service key name (unique within Windows SCM).
    pub name: String,
    pub display_name: Option<String>,
    pub binary_path: Option<String>,
    #[serde(default)]
    pub service_dll: Option<String>,
    #[serde(default)]
    pub failure_command: Option<String>,
    pub start_type: ServiceStartType,
    pub kind: ServiceKind,
    pub account: Option<String>,
    pub description: Option<String>,
    /// Live SCM runtime state if queried; excluded from default structural diff to avoid noise.
    pub state: Option<ServiceState>,
}

impl WindowsService {
    /// Compares persistent service configuration fields, optionally including runtime `state`.
    pub fn matches_for_diff(&self, other: &Self, include_runtime_state: bool) -> bool {
        let structural_eq = self.display_name == other.display_name
            && self.binary_path == other.binary_path
            && self.service_dll == other.service_dll
            && self.failure_command == other.failure_command
            && self.start_type == other.start_type
            && self.kind == other.kind
            && self.account == other.account
            && self.description == other.description;

        if include_runtime_state {
            structural_eq && self.state == other.state
        } else {
            structural_eq
        }
    }
}
