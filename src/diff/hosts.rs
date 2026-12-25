use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::HostsSnapshot;

/// A single `(hostname -> ip)` mapping from the Windows `hosts` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsMapping {
    pub hostname: String,
    pub ip: String,
    pub comment: Option<String>,
}

/// A hostname whose mapped IP address changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsMappingModified {
    pub hostname: String,
    pub before_ip: String,
    pub after_ip: String,
}

/// Semantic and raw diff of the Windows `hosts` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsDiff {
    pub path: String,
    pub existed_before: bool,
    pub exists_after: bool,
    pub raw_changed: bool,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub added_mappings: Vec<HostsMapping>,
    pub removed_mappings: Vec<HostsMapping>,
    pub modified_mappings: Vec<HostsMappingModified>,
    pub added_raw_lines: Vec<String>,
    pub removed_raw_lines: Vec<String>,
}

impl HostsDiff {
    pub fn is_empty(&self) -> bool {
        self.existed_before == self.exists_after
            && !self.raw_changed
            && self.added_mappings.is_empty()
            && self.removed_mappings.is_empty()
            && self.modified_mappings.is_empty()
    }

    pub fn total_changes(&self) -> usize {
        let semantic =
            self.added_mappings.len() + self.removed_mappings.len() + self.modified_mappings.len();
        if semantic > 0 {
            semantic
        } else {
            usize::from(self.raw_changed || self.existed_before != self.exists_after)
        }
    }
}

pub fn diff_hosts(
    before: Option<&HostsSnapshot>,
    after: Option<&HostsSnapshot>,
) -> Option<HostsDiff> {
    let (b, a) = match (before, after) {
        (None, None) => return None,
        (Some(b), Some(a)) => (b.clone(), a.clone()),
        (Some(b), None) => (b.clone(), HostsSnapshot::missing(b.path.clone())),
        (None, Some(a)) => (HostsSnapshot::missing(a.path.clone()), a.clone()),
    };

    let before_map = flatten_mappings(&b);
    let after_map = flatten_mappings(&a);

    let mut added_mappings = Vec::new();
    let mut removed_mappings = Vec::new();
    let mut modified_mappings = Vec::new();

    for (norm_host, after_entry) in &after_map {
        match before_map.get(norm_host) {
            None => added_mappings.push(after_entry.clone()),
            Some(before_entry) => {
                if !before_entry.ip.eq_ignore_ascii_case(&after_entry.ip) {
                    modified_mappings.push(HostsMappingModified {
                        hostname: after_entry.hostname.clone(),
                        before_ip: before_entry.ip.clone(),
                        after_ip: after_entry.ip.clone(),
                    });
                }
            }
        }
    }

    for (norm_host, before_entry) in &before_map {
        if !after_map.contains_key(norm_host) {
            removed_mappings.push(before_entry.clone());
        }
    }

    let raw_changed = b.sha256 != a.sha256;
    let (added_raw_lines, removed_raw_lines) = if raw_changed {
        diff_raw_lines(&b.raw_lines, &a.raw_lines)
    } else {
        (Vec::new(), Vec::new())
    };

    Some(HostsDiff {
        path: if a.path.is_empty() { b.path } else { a.path },
        existed_before: b.exists,
        exists_after: a.exists,
        raw_changed,
        before_sha256: b.sha256,
        after_sha256: a.sha256,
        added_mappings,
        removed_mappings,
        modified_mappings,
        added_raw_lines,
        removed_raw_lines,
    })
}

fn flatten_mappings(snapshot: &HostsSnapshot) -> BTreeMap<String, HostsMapping> {
    let mut map = BTreeMap::new();
    for entry in &snapshot.entries {
        for host in &entry.hostnames {
            let norm = host.to_ascii_lowercase();
            // Keep first effective mapping per hostname (Windows resolver precedence).
            map.entry(norm).or_insert_with(|| HostsMapping {
                hostname: host.clone(),
                ip: entry.ip.clone(),
                comment: entry.comment.clone(),
            });
        }
    }
    map
}

fn diff_raw_lines(before: &[String], after: &[String]) -> (Vec<String>, Vec<String>) {
    let mut before_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for line in before {
        *before_counts.entry(line.as_str()).or_insert(0) += 1;
    }

    let mut after_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for line in after {
        *after_counts.entry(line.as_str()).or_insert(0) += 1;
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();

    for line in after {
        let b_count = before_counts.get_mut(line.as_str());
        if let Some(c) = b_count
            && *c > 0
        {
            *c -= 1;
            continue;
        }
        added.push(line.clone());
    }

    for line in before {
        let a_count = after_counts.get_mut(line.as_str());
        if let Some(c) = a_count
            && *c > 0
        {
            *c -= 1;
            continue;
        }
        removed.push(line.clone());
    }

    (added, removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_comment_only_hosts_edits_via_raw_hash_and_lines() {
        let b = HostsSnapshot::from_content("hosts", "127.0.0.1 localhost\n");
        let a = HostsSnapshot::from_content("hosts", "127.0.0.1 localhost\n# Added by Setup\n");

        let diff = diff_hosts(Some(&b), Some(&a)).unwrap();
        assert!(!diff.is_empty());
        assert!(diff.raw_changed);
        assert_eq!(diff.added_mappings.len(), 0);
        assert_eq!(diff.added_raw_lines, vec!["# Added by Setup"]);
        assert_eq!(diff.total_changes(), 1);
    }

    #[test]
    fn detects_hosts_file_creation_from_missing() {
        let b = HostsSnapshot::missing("hosts");
        let a = HostsSnapshot::from_content("hosts", "127.0.0.1 app.local\n");

        let diff = diff_hosts(Some(&b), Some(&a)).unwrap();
        assert!(!diff.existed_before);
        assert!(diff.exists_after);
        assert_eq!(diff.added_mappings.len(), 1);
    }
}
