use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A single active mapping line parsed from the Windows `hosts` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsEntry {
    pub ip: String,
    pub hostnames: Vec<String>,
    pub comment: Option<String>,
    pub line_number: usize,
}

/// Snapshot of `%SystemRoot%\System32\drivers\etc\hosts`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostsSnapshot {
    pub path: String,
    pub exists: bool,
    pub sha256: Option<String>,
    pub raw_lines: Vec<String>,
    pub entries: Vec<HostsEntry>,
}

impl HostsSnapshot {
    /// Builds a `HostsSnapshot` directly from raw file contents.
    pub fn from_content(path: impl Into<String>, content: &str) -> Self {
        let stripped = content.strip_prefix('\u{feff}').unwrap_or(content);
        let mut hasher = Sha256::new();
        hasher.update(stripped.as_bytes());
        let digest = hasher
            .finalize()
            .iter()
            .fold(String::with_capacity(64), |mut acc, b| {
                use std::fmt::Write;
                let _ = write!(&mut acc, "{b:02x}");
                acc
            });

        let raw_lines: Vec<String> = stripped.lines().map(ToString::to_string).collect();
        let entries = parse_hosts_content(stripped);

        Self {
            path: path.into(),
            exists: true,
            sha256: Some(digest),
            raw_lines,
            entries,
        }
    }

    /// Builds a `HostsSnapshot` representing a missing hosts file.
    pub fn missing(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            exists: false,
            sha256: None,
            raw_lines: Vec::new(),
            entries: Vec::new(),
        }
    }
}

/// Parses active `(ip, hostnames...)` mappings from hosts file text, skipping comments & blank lines.
pub fn parse_hosts_content(content: &str) -> Vec<HostsEntry> {
    let stripped = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut entries = Vec::new();

    for (idx, line) in stripped.lines().enumerate() {
        let (code_part, comment_part) = match line.split_once('#') {
            Some((left, right)) => {
                let c = right.trim();
                (
                    left.trim(),
                    if c.is_empty() {
                        None
                    } else {
                        Some(c.to_string())
                    },
                )
            }
            None => (line.trim(), None),
        };

        if code_part.is_empty() {
            continue;
        }

        let mut tokens = code_part.split_whitespace();
        let Some(ip) = tokens.next() else {
            continue;
        };

        let hostnames: Vec<String> = tokens.map(ToString::to_string).collect();
        if hostnames.is_empty() {
            continue;
        }

        entries.push(HostsEntry {
            ip: ip.to_string(),
            hostnames,
            comment: comment_part,
            line_number: idx + 1,
        });
    }

    entries
}
