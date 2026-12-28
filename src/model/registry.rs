use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{InstallDiffError, Result};

/// Standard Windows Registry root hives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RegistryHive {
    HkeyLocalMachine,
    HkeyCurrentUser,
    HkeyClassesRoot,
    HkeyUsers,
    HkeyCurrentConfig,
}

impl RegistryHive {
    /// Full canonical hive name required by Windows `.reg` files.
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::HkeyLocalMachine => "HKEY_LOCAL_MACHINE",
            Self::HkeyCurrentUser => "HKEY_CURRENT_USER",
            Self::HkeyClassesRoot => "HKEY_CLASSES_ROOT",
            Self::HkeyUsers => "HKEY_USERS",
            Self::HkeyCurrentConfig => "HKEY_CURRENT_CONFIG",
        }
    }

    /// Abbreviated hive prefix (e.g. `HKLM`, `HKCU`).
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::HkeyLocalMachine => "HKLM",
            Self::HkeyCurrentUser => "HKCU",
            Self::HkeyClassesRoot => "HKCR",
            Self::HkeyUsers => "HKU",
            Self::HkeyCurrentConfig => "HKCC",
        }
    }
}

impl fmt::Display for RegistryHive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

impl FromStr for RegistryHive {
    type Err = InstallDiffError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => Ok(Self::HkeyLocalMachine),
            "HKCU" | "HKEY_CURRENT_USER" => Ok(Self::HkeyCurrentUser),
            "HKCR" | "HKEY_CLASSES_ROOT" => Ok(Self::HkeyClassesRoot),
            "HKU" | "HKEY_USERS" => Ok(Self::HkeyUsers),
            "HKCC" | "HKEY_CURRENT_CONFIG" => Ok(Self::HkeyCurrentConfig),
            other => Err(InstallDiffError::InvalidRegistryPath {
                path: other.to_string(),
                reason: "unknown Windows registry hive".to_string(),
            }),
        }
    }
}

/// Canonicalizes a registry key path (expands short hive prefixes, normalizes slashes).
pub fn canonicalize_registry_path(path: &str) -> String {
    let normalized = path.trim().replace('/', "\\");
    let trimmed = normalized.trim_end_matches('\\');
    match trimmed.split_once('\\') {
        Some((hive_str, rest)) => match RegistryHive::from_str(hive_str) {
            Ok(hive) => {
                let clean_rest = rest.trim_matches('\\');
                if clean_rest.is_empty() {
                    hive.canonical_name().to_string()
                } else {
                    format!("{}\\{clean_rest}", hive.canonical_name())
                }
            }
            Err(_) => trimmed.to_string(),
        },
        None => match RegistryHive::from_str(trimmed) {
            Ok(hive) => hive.canonical_name().to_string(),
            Err(_) => trimmed.to_string(),
        },
    }
}

/// Lossless typed representation of any Windows Registry value (`REG_*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum RegValue {
    /// `REG_NONE` (0)
    None(Vec<u8>),
    /// `REG_SZ` (1)
    Sz(String),
    /// `REG_EXPAND_SZ` (2)
    ExpandSz(String),
    /// `REG_BINARY` (3)
    Binary(Vec<u8>),
    /// `REG_DWORD` (4)
    Dword(u32),
    /// `REG_DWORD_BIG_ENDIAN` (5)
    DwordBigEndian(u32),
    /// `REG_LINK` (6)
    Link(Vec<u8>),
    /// `REG_MULTI_SZ` (7)
    MultiSz(Vec<String>),
    /// `REG_RESOURCE_LIST` (8)
    ResourceList(Vec<u8>),
    /// `REG_FULL_RESOURCE_DESCRIPTOR` (9)
    FullResourceDescriptor(Vec<u8>),
    /// `REG_RESOURCE_REQUIREMENTS_LIST` (10)
    ResourceRequirementsList(Vec<u8>),
    /// `REG_QWORD` (11)
    Qword(u64),
    /// Any custom or malformed Windows registry type preserved losslessly.
    Unknown { type_id: u32, data: Vec<u8> },
}

impl RegValue {
    /// Decodes a raw `(REG_*, bytes)` buffer returned by `RegEnumValueW` / `RegQueryValueExW`.
    pub fn from_raw(type_id: u32, bytes: &[u8]) -> Self {
        match type_id {
            0 => Self::None(bytes.to_vec()),
            1 => Self::Sz(decode_utf16le_string(bytes)),
            2 => Self::ExpandSz(decode_utf16le_string(bytes)),
            3 => Self::Binary(bytes.to_vec()),
            4 => {
                if bytes.len() == 4 {
                    Self::Dword(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                } else {
                    Self::Unknown {
                        type_id,
                        data: bytes.to_vec(),
                    }
                }
            }
            5 => {
                if bytes.len() == 4 {
                    Self::DwordBigEndian(u32::from_be_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3],
                    ]))
                } else {
                    Self::Unknown {
                        type_id,
                        data: bytes.to_vec(),
                    }
                }
            }
            6 => Self::Link(bytes.to_vec()),
            7 => Self::MultiSz(decode_utf16le_multi_sz(bytes)),
            8 => Self::ResourceList(bytes.to_vec()),
            9 => Self::FullResourceDescriptor(bytes.to_vec()),
            10 => Self::ResourceRequirementsList(bytes.to_vec()),
            11 => {
                if bytes.len() == 8 {
                    Self::Qword(u64::from_le_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                        bytes[7],
                    ]))
                } else {
                    Self::Unknown {
                        type_id,
                        data: bytes.to_vec(),
                    }
                }
            }
            _ => Self::Unknown {
                type_id,
                data: bytes.to_vec(),
            },
        }
    }

    /// Numeric Win32 `REG_*` type identifier.
    pub const fn win32_type_id(&self) -> u32 {
        match self {
            Self::None(_) => 0,
            Self::Sz(_) => 1,
            Self::ExpandSz(_) => 2,
            Self::Binary(_) => 3,
            Self::Dword(_) => 4,
            Self::DwordBigEndian(_) => 5,
            Self::Link(_) => 6,
            Self::MultiSz(_) => 7,
            Self::ResourceList(_) => 8,
            Self::FullResourceDescriptor(_) => 9,
            Self::ResourceRequirementsList(_) => 10,
            Self::Qword(_) => 11,
            Self::Unknown { type_id, .. } => *type_id,
        }
    }

    /// Standard Windows symbolic type name (e.g. `REG_SZ`, `REG_DWORD`).
    pub fn type_name(&self) -> String {
        match self {
            Self::None(_) => "REG_NONE".to_string(),
            Self::Sz(_) => "REG_SZ".to_string(),
            Self::ExpandSz(_) => "REG_EXPAND_SZ".to_string(),
            Self::Binary(_) => "REG_BINARY".to_string(),
            Self::Dword(_) => "REG_DWORD".to_string(),
            Self::DwordBigEndian(_) => "REG_DWORD_BIG_ENDIAN".to_string(),
            Self::Link(_) => "REG_LINK".to_string(),
            Self::MultiSz(_) => "REG_MULTI_SZ".to_string(),
            Self::ResourceList(_) => "REG_RESOURCE_LIST".to_string(),
            Self::FullResourceDescriptor(_) => "REG_FULL_RESOURCE_DESCRIPTOR".to_string(),
            Self::ResourceRequirementsList(_) => "REG_RESOURCE_REQUIREMENTS_LIST".to_string(),
            Self::Qword(_) => "REG_QWORD".to_string(),
            Self::Unknown { type_id, .. } => format!("REG_TYPE(0x{type_id:x})"),
        }
    }

    /// Concise human-readable representation for diff reports.
    pub fn display_preview(&self) -> String {
        match self {
            Self::Sz(s) | Self::ExpandSz(s) => format!("\"{}\"", truncate_preview(s, 140)),
            Self::Dword(v) => format!("0x{v:08x} ({v})"),
            Self::DwordBigEndian(v) => format!("0x{v:08x} BE ({v})"),
            Self::Qword(v) => format!("0x{v:016x} ({v})"),
            Self::MultiSz(items) => {
                let joined = items.join(" | ");
                format!("[{}]", truncate_preview(&joined, 140))
            }
            Self::Binary(b)
            | Self::None(b)
            | Self::Link(b)
            | Self::ResourceList(b)
            | Self::FullResourceDescriptor(b)
            | Self::ResourceRequirementsList(b)
            | Self::Unknown { data: b, .. } => format_hex_preview(b, 16),
        }
    }

    /// Extracts string content when value is `REG_SZ` or `REG_EXPAND_SZ`.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Sz(s) | Self::ExpandSz(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Decodes a UTF-16LE byte buffer into a Rust `String`, stripping trailing NUL code units.
pub fn decode_utf16le_string(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

/// Decodes a Windows `REG_MULTI_SZ` UTF-16LE buffer into individual strings.
pub fn decode_utf16le_multi_sz(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();

    let mut result = Vec::new();
    let mut current = Vec::new();

    for unit in units {
        if unit == 0 {
            if current.is_empty() {
                // Double NUL terminates REG_MULTI_SZ.
                break;
            }
            result.push(String::from_utf16_lossy(&current));
            current.clear();
        } else {
            current.push(unit);
        }
    }

    if !current.is_empty() {
        result.push(String::from_utf16_lossy(&current));
    }

    result
}

/// Encodes a string as UTF-16LE bytes with a single trailing NUL terminator.
pub fn encode_utf16le_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16().chain(std::iter::once(0u16)) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Encodes a `REG_MULTI_SZ` string list as UTF-16LE bytes with double NUL termination.
/// Empty items are omitted because an empty string in `REG_MULTI_SZ` forms a double-NUL
/// terminator that truncates all subsequent entries on Windows import.
pub fn encode_multi_sz_utf16le(items: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut count = 0usize;
    for item in items {
        let units: Vec<u16> = item.encode_utf16().filter(|&u| u != 0).collect();
        if units.is_empty() {
            continue;
        }
        for unit in units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
        count += 1;
    }
    if count == 0 {
        return vec![0, 0];
    }
    out.extend_from_slice(&[0, 0]);
    out
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

fn format_hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.is_empty() {
        return "(empty, 0 bytes)".to_string();
    }
    let shown: Vec<String> = bytes
        .iter()
        .take(max_bytes)
        .map(|b| format!("{b:02x}"))
        .collect();
    if bytes.len() > max_bytes {
        format!("{} ... ({} bytes)", shown.join(" "), bytes.len())
    } else {
        format!("{} ({} bytes)", shown.join(" "), bytes.len())
    }
}

/// Captured values of a single Windows Registry key.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RegistryKeySnapshot {
    /// Canonical key path (e.g. `HKEY_LOCAL_MACHINE\SOFTWARE\MyApp`).
    pub path: String,
    /// Map of value name (`""` for `(Default)`) to typed registry value.
    pub values: BTreeMap<String, RegValue>,
}

impl RegistryKeySnapshot {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: canonicalize_registry_path(&path.into()),
            values: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_value(mut self, name: impl Into<String>, value: RegValue) -> Self {
        self.values.insert(name.into(), value);
        self
    }
}

/// Complete snapshot of all selected registry subtrees.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RegistrySnapshot {
    /// Map of canonical key path -> captured key snapshot.
    pub keys: BTreeMap<String, RegistryKeySnapshot>,
}

impl RegistrySnapshot {
    pub fn insert_key(&mut self, key: RegistryKeySnapshot) {
        let canonical = canonicalize_registry_path(&key.path);
        let mut normalized_key = key;
        normalized_key.path.clone_from(&canonical);
        self.keys.insert(canonical, normalized_key);
    }

    pub fn total_values(&self) -> usize {
        self.keys.values().map(|k| k.values.len()).sum()
    }
}
