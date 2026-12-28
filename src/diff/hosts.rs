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

    let before_map = group_mappings(&b);
    let after_map = group_mappings(&a);

    let mut all_hosts: Vec<String> = before_map.keys().chain(after_map.keys()).cloned().collect();
    all_hosts.sort();
    all_hosts.dedup();

    let mut added_mappings = Vec::new();
    let mut removed_mappings = Vec::new();
    let mut modified_mappings = Vec::new();

    for norm_host in all_hosts {
        let before_list = before_map.get(&norm_host).map_or(&[][..], Vec::as_slice);
        let after_list = after_map.get(&norm_host).map_or(&[][..], Vec::as_slice);

        let mut before_matched = vec![false; before_list.len()];
        let mut after_matched = vec![false; after_list.len()];

        // 1. Exact IP matches (case-insensitive) cancel out 1-to-1.
        for (bi, b_entry) in before_list.iter().enumerate() {
            for (ai, a_entry) in after_list.iter().enumerate() {
                if !after_matched[ai] && b_entry.ip.eq_ignore_ascii_case(&a_entry.ip) {
                    before_matched[bi] = true;
                    after_matched[ai] = true;
                    break;
                }
            }
        }

        // 2. Pair remaining unmatched entries within the same IP family (IPv4 with IPv4, IPv6 with IPv6).
        for want_ipv6 in [false, true] {
            let mut b_rem = before_list
                .iter()
                .enumerate()
                .filter(|(bi, m)| !before_matched[*bi] && m.ip.contains(':') == want_ipv6)
                .map(|(bi, _)| bi)
                .collect::<Vec<_>>()
                .into_iter();
            let mut a_rem = after_list
                .iter()
                .enumerate()
                .filter(|(ai, m)| !after_matched[*ai] && m.ip.contains(':') == want_ipv6)
                .map(|(ai, _)| ai)
                .collect::<Vec<_>>()
                .into_iter();

            while let (Some(bi), Some(ai)) = (b_rem.next(), a_rem.next()) {
                before_matched[bi] = true;
                after_matched[ai] = true;
                modified_mappings.push(HostsMappingModified {
                    hostname: after_list[ai].hostname.clone(),
                    before_ip: before_list[bi].ip.clone(),
                    after_ip: after_list[ai].ip.clone(),
                });
            }
        }

        // 3. Pair any single remaining cross-family repoint (e.g. IPv4 replaced with IPv6).
        let mut b_any = before_list
            .iter()
            .enumerate()
            .filter(|(bi, _)| !before_matched[*bi])
            .map(|(bi, _)| bi)
            .collect::<Vec<_>>()
            .into_iter();
        let mut a_any = after_list
            .iter()
            .enumerate()
            .filter(|(ai, _)| !after_matched[*ai])
            .map(|(ai, _)| ai)
            .collect::<Vec<_>>()
            .into_iter();
        while let (Some(bi), Some(ai)) = (b_any.next(), a_any.next()) {
            before_matched[bi] = true;
            after_matched[ai] = true;
            modified_mappings.push(HostsMappingModified {
                hostname: after_list[ai].hostname.clone(),
                before_ip: before_list[bi].ip.clone(),
                after_ip: after_list[ai].ip.clone(),
            });
        }

        // 4. Anything left unmatched is genuinely added or removed.
        for (ai, a_entry) in after_list.iter().enumerate() {
            if !after_matched[ai] {
                added_mappings.push(a_entry.clone());
            }
        }
        for (bi, b_entry) in before_list.iter().enumerate() {
            if !before_matched[bi] {
                removed_mappings.push(b_entry.clone());
            }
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

fn group_mappings(snapshot: &HostsSnapshot) -> BTreeMap<String, Vec<HostsMapping>> {
    let mut map: BTreeMap<String, Vec<HostsMapping>> = BTreeMap::new();
    for entry in &snapshot.entries {
        for host in &entry.hostnames {
            let norm = host.to_ascii_lowercase();
            let list = map.entry(norm).or_default();
            if !list.iter().any(|m| m.ip.eq_ignore_ascii_case(&entry.ip)) {
                list.push(HostsMapping {
                    hostname: host.clone(),
                    ip: entry.ip.clone(),
                    comment: entry.comment.clone(),
                });
            }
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

    #[test]
    fn preserves_multiple_ipv4_and_ipv6_mappings_per_hostname() {
        let b = HostsSnapshot::from_content(
            "hosts",
            "127.0.0.1 localhost\n10.0.0.1 app.local\n::1 app.local\n",
        );
        let a = HostsSnapshot::from_content(
            "hosts",
            "127.0.0.1 localhost\n::1 localhost\n10.0.0.2 app.local\n::1 app.local\n",
        );

        let diff = diff_hosts(Some(&b), Some(&a)).unwrap();
        assert_eq!(diff.added_mappings.len(), 1);
        assert_eq!(diff.added_mappings[0].hostname, "localhost");
        assert_eq!(diff.added_mappings[0].ip, "::1");
        assert_eq!(diff.removed_mappings.len(), 0);
        assert_eq!(diff.modified_mappings.len(), 1);
        assert_eq!(diff.modified_mappings[0].hostname, "app.local");
        assert_eq!(diff.modified_mappings[0].before_ip, "10.0.0.1");
        assert_eq!(diff.modified_mappings[0].after_ip, "10.0.0.2");
    }
}
