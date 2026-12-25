use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Entry type for a top-level item inside a monitored folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderEntryKind {
    Directory,
    File,
    Symlink,
    Other,
}

impl FolderEntryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "dir",
            Self::File => "file",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }
}

/// A top-level directory or file inside Program Files, `AppData`, or another watched folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderEntry {
    pub name: String,
    pub kind: FolderEntryKind,
    pub size_bytes: Option<u64>,
    pub modified_utc: Option<DateTime<Utc>>,
}

impl FolderEntry {
    /// Compares two entries for diffing; ignores noisy directory timestamp ticks unless requested.
    pub fn matches_for_diff(&self, other: &Self, include_mtimes: bool) -> bool {
        if self.kind != other.kind {
            return false;
        }
        if self.kind == FolderEntryKind::File && self.size_bytes != other.size_bytes {
            return false;
        }
        if include_mtimes && self.modified_utc != other.modified_utc {
            return false;
        }
        true
    }
}

/// Snapshot of top-level entries inside a single watched directory root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderSnapshot {
    pub label: String,
    pub root_path: String,
    pub exists: bool,
    pub entries: Vec<FolderEntry>,
}
