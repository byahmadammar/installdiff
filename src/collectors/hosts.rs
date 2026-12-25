use std::fs;
use std::path::{Path, PathBuf};

use crate::config::Scope;
use crate::model::{CollectionWarning, HostsSnapshot};

/// Resolves the default Windows hosts file path (`%SystemRoot%\System32\drivers\etc\hosts`).
pub fn default_hosts_path() -> PathBuf {
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    sys_root
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

/// Collects a snapshot of the specified hosts file path.
pub fn collect_hosts_file(path: &Path, warnings: &mut Vec<CollectionWarning>) -> HostsSnapshot {
    let path_str = path.to_string_lossy().into_owned();
    if !path.exists() {
        return HostsSnapshot::missing(path_str);
    }

    match fs::read(path) {
        Ok(bytes) => {
            let content = decode_hosts_bytes(&bytes);
            HostsSnapshot::from_content(path_str, &content)
        }
        Err(err) => {
            warnings.push(CollectionWarning {
                scope: Scope::Hosts,
                target: path_str.clone(),
                message: format!("unable to read hosts file: {err}"),
            });
            HostsSnapshot::missing(path_str)
        }
    }
}

fn decode_hosts_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}
