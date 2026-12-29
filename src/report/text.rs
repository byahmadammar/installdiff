use std::fmt::Write as _;

use crate::config::registry_provenance_matches;
use crate::diff::{EnvScopeDiff, RegistryValueChange, SnapshotDiff};
use crate::model::{InstalledProgram, ScheduledTask, Snapshot, WindowsService};
use crate::report::RenderOptions;
use crate::report::style::Palette;
use crate::sanitize::sanitize_untrusted;

const RULE_WIDTH: usize = 76;

/// Renders a calm, structured Aegis Native terminal diff report (ANSI-colored or plain text).
pub fn render_text_report(diff: &SnapshotDiff, options: RenderOptions) -> String {
    let p = Palette::new(options.color);
    let mut out = String::new();

    // Header
    let _ = writeln!(
        out,
        "{}  {}",
        p.bold("InstallDiff Report"),
        p.muted(&format!("v{}", env!("CARGO_PKG_VERSION")))
    );
    let _ = writeln!(out, "{}", p.rule(RULE_WIDTH));

    if let Some(cmd) = &diff.installer_command {
        let _ = writeln!(
            out,
            "  {} {}",
            p.muted("Command  :"),
            sanitize_untrusted(cmd)
        );
    }
    if let Some(code) = diff.installer_exit_code {
        let (note, styled_code) = match code {
            0 => (" (success)", p.added(&code.to_string())),
            3010 => (
                " (success - reboot required)",
                p.modified(&code.to_string()),
            ),
            1641 => (
                " (success - reboot initiated)",
                p.modified(&code.to_string()),
            ),
            _ => (" (non-zero exit)", p.removed(&code.to_string())),
        };
        if p.color {
            let _ = writeln!(
                out,
                "  {} {}{}",
                p.muted("Exit Code:"),
                styled_code,
                p.muted(note)
            );
        } else {
            let _ = writeln!(out, "  Exit Code: {code}{note}");
        }
    }
    if let Some(ms) = diff.installer_duration_ms {
        let secs = ms / 1000;
        let hundredths = (ms % 1000) / 10;
        let _ = writeln!(out, "  {} {secs}.{hundredths:02}s", p.muted("Duration :"));
    }

    let host = sanitize_untrusted(&diff.after_metadata.hostname);
    let os = sanitize_untrusted(&diff.after_metadata.os);
    let arch = sanitize_untrusted(&diff.after_metadata.arch);
    let _ = writeln!(
        out,
        "  {} {} {}",
        p.muted("Host     :"),
        host,
        p.muted(&format!("({os}/{arch})"))
    );
    let _ = writeln!(
        out,
        "  {} {}",
        p.muted("Before   :"),
        diff.before_metadata.captured_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "  {} {}",
        p.muted("After    :"),
        diff.after_metadata.captured_at.to_rfc3339()
    );

    if !diff.before_metadata.registry_targets.is_empty()
        && !diff.after_metadata.registry_targets.is_empty()
        && !registry_provenance_matches(
            &diff.before_metadata.registry_targets,
            &diff.before_metadata.registry_excludes,
            &diff.after_metadata.registry_targets,
            &diff.after_metadata.registry_excludes,
        )
    {
        let _ = writeln!(
            out,
            "  {} {}",
            p.modified("Note     :"),
            p.modified(
                "Registry watch targets/excludes differed; diff intersected mutually covered targets"
            )
        );
    }

    // Summary Table
    write_summary_table(&mut out, diff, p);

    let s = &diff.summary;
    if !s.has_changes() && !options.show_empty_sections {
        let _ = writeln!(out);
        let _ = writeln!(out, "  {}", p.muted("No system changes detected."));
        write_warnings_text(&mut out, diff, p);
        return out;
    }

    // 1. Installed Programs
    if !diff.programs.is_empty() || options.show_empty_sections {
        write_section_header(
            &mut out,
            "Installed Programs",
            diff.programs.total_changes(),
            p,
        );
        if diff.programs.is_empty() {
            let _ = writeln!(out, "  {}", p.muted("(no changes)"));
        }
        for prog in &diff.programs.added {
            write_program_entry(&mut out, &p.added("+"), prog, p);
        }
        for prog in &diff.programs.removed {
            write_program_entry(&mut out, &p.removed("-"), prog, p);
        }
        for item in &diff.programs.modified {
            let name = sanitize_untrusted(&item.after.display_name);
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                p.modified("~"),
                p.bold(&name),
                p.muted(item.after.scope.as_str())
            );
            if item.before.display_version != item.after.display_version {
                write_delta_kv(
                    &mut out,
                    "version",
                    item.before.display_version.as_deref().unwrap_or("(none)"),
                    item.after.display_version.as_deref().unwrap_or("(none)"),
                    p,
                );
            }
            if item.before.install_location != item.after.install_location {
                write_delta_kv(
                    &mut out,
                    "location",
                    item.before.install_location.as_deref().unwrap_or("(none)"),
                    item.after.install_location.as_deref().unwrap_or("(none)"),
                    p,
                );
            }
            if item.before.publisher != item.after.publisher {
                write_delta_kv(
                    &mut out,
                    "publisher",
                    item.before.publisher.as_deref().unwrap_or("(none)"),
                    item.after.publisher.as_deref().unwrap_or("(none)"),
                    p,
                );
            }
        }
    }

    // 2. Windows Services
    if !diff.services.is_empty() || options.show_empty_sections {
        write_section_header(
            &mut out,
            "Windows Services",
            diff.services.total_changes(),
            p,
        );
        if diff.services.is_empty() {
            let _ = writeln!(out, "  {}", p.muted("(no changes)"));
        }
        for svc in &diff.services.added {
            write_service_entry(&mut out, &p.added("+"), svc, p);
        }
        for svc in &diff.services.removed {
            write_service_entry(&mut out, &p.removed("-"), svc, p);
        }
        for item in &diff.services.modified {
            let name = sanitize_untrusted(&item.after.name);
            let _ = writeln!(out, "  {}  {}", p.modified("~"), p.bold(&name));
            if item.before.start_type != item.after.start_type {
                write_delta_kv(
                    &mut out,
                    "start",
                    &item.before.start_type.label(),
                    &item.after.start_type.label(),
                    p,
                );
            }
            if item.before.binary_path != item.after.binary_path {
                write_delta_kv(
                    &mut out,
                    "binary",
                    item.before.binary_path.as_deref().unwrap_or("(none)"),
                    item.after.binary_path.as_deref().unwrap_or("(none)"),
                    p,
                );
            }
            if item.before.service_dll != item.after.service_dll {
                write_delta_kv(
                    &mut out,
                    "ServiceDll",
                    item.before.service_dll.as_deref().unwrap_or("(none)"),
                    item.after.service_dll.as_deref().unwrap_or("(none)"),
                    p,
                );
            }
            if item.before.failure_command != item.after.failure_command {
                write_delta_kv(
                    &mut out,
                    "FailureCmd",
                    item.before.failure_command.as_deref().unwrap_or("(none)"),
                    item.after.failure_command.as_deref().unwrap_or("(none)"),
                    p,
                );
            }
            if item.before.account != item.after.account {
                write_delta_kv(
                    &mut out,
                    "account",
                    item.before.account.as_deref().unwrap_or("(none)"),
                    item.after.account.as_deref().unwrap_or("(none)"),
                    p,
                );
            }
            if item.before.state != item.after.state {
                write_delta_kv(
                    &mut out,
                    "state",
                    item.before.state.map_or("Unknown", |st| st.label()),
                    item.after.state.map_or("Unknown", |st| st.label()),
                    p,
                );
            }
        }
    }

    // 3. Scheduled Tasks
    if !diff.scheduled_tasks.is_empty() || options.show_empty_sections {
        write_section_header(
            &mut out,
            "Scheduled Tasks",
            diff.scheduled_tasks.total_changes(),
            p,
        );
        if diff.scheduled_tasks.is_empty() {
            let _ = writeln!(out, "  {}", p.muted("(no changes)"));
        }
        for task in &diff.scheduled_tasks.added {
            write_task_entry(&mut out, &p.added("+"), task, p);
        }
        for task in &diff.scheduled_tasks.removed {
            write_task_entry(&mut out, &p.removed("-"), task, p);
        }
        for item in &diff.scheduled_tasks.modified {
            let path = sanitize_untrusted(&item.after.path);
            let _ = writeln!(out, "  {}  {}", p.modified("~"), p.bold(&path));
            if item.before.enabled != item.after.enabled {
                write_delta_kv(
                    &mut out,
                    "enabled",
                    if item.before.enabled { "true" } else { "false" },
                    if item.after.enabled { "true" } else { "false" },
                    p,
                );
            }
            if item.before.actions != item.after.actions {
                write_delta_kv(
                    &mut out,
                    "actions",
                    &item.before.actions_summary(),
                    &item.after.actions_summary(),
                    p,
                );
            }
            if item.before.triggers != item.after.triggers {
                let before_tr = format!("[{}]", item.before.triggers.join(", "));
                let after_tr = format!("[{}]", item.after.triggers.join(", "));
                write_delta_kv(&mut out, "triggers", &before_tr, &after_tr, p);
            }
        }
    }

    // 4. Startup Entries
    if !diff.startup_entries.is_empty() || options.show_empty_sections {
        write_section_header(
            &mut out,
            "Startup Entries",
            diff.startup_entries.total_changes(),
            p,
        );
        if diff.startup_entries.is_empty() {
            let _ = writeln!(out, "  {}", p.muted("(no changes)"));
        }
        for entry in &diff.startup_entries.added {
            let name = sanitize_untrusted(&entry.name);
            let cmd = sanitize_untrusted(&entry.command);
            let loc = sanitize_untrusted(&entry.location);
            let meta = format!("{} · {}", entry.scope.as_str(), entry.kind.as_str());
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                p.added("+"),
                p.bold(&name),
                p.muted(&meta)
            );
            let _ = writeln!(out, "     {} {cmd}", p.muted("command   "));
            let _ = writeln!(out, "     {} {}", p.muted("location  "), p.muted(&loc));
        }
        for entry in &diff.startup_entries.removed {
            let name = sanitize_untrusted(&entry.name);
            let cmd = sanitize_untrusted(&entry.command);
            let loc = sanitize_untrusted(&entry.location);
            let meta = format!("{} · {}", entry.scope.as_str(), entry.kind.as_str());
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                p.removed("-"),
                p.bold(&name),
                p.muted(&meta)
            );
            let _ = writeln!(out, "     {} {cmd}", p.muted("command   "));
            let _ = writeln!(out, "     {} {}", p.muted("location  "), p.muted(&loc));
        }
        for item in &diff.startup_entries.modified {
            let name = sanitize_untrusted(&item.after.name);
            let loc = sanitize_untrusted(&item.after.location);
            let before_cmd = sanitize_untrusted(&item.before.command);
            let after_cmd = sanitize_untrusted(&item.after.command);
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                p.modified("~"),
                p.bold(&name),
                p.muted(&loc)
            );
            let _ = writeln!(out, "     {} {before_cmd}", p.muted("before    "));
            let _ = writeln!(out, "     {} {after_cmd}", p.muted("after     "));
        }
    }

    // 5. Registry Changes
    if !diff.registry.is_empty() || options.show_empty_sections {
        write_section_header(
            &mut out,
            "Registry Changes",
            diff.registry.total_changes(),
            p,
        );
        if diff.registry.is_empty() {
            let _ = writeln!(out, "  {}", p.muted("(no changes)"));
        }
        for key in &diff.registry.added_keys {
            let path = sanitize_untrusted(&key.path);
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                p.added("+ KEY"),
                p.bold(&path),
                p.muted(&format!("({} value(s))", key.values.len()))
            );
            for (name, val) in &key.values {
                let dn = if name.is_empty() {
                    "(Default)".to_string()
                } else {
                    sanitize_untrusted(name)
                };
                let preview = crate::report::sanitized_reg_preview(val);
                let _ = writeln!(
                    out,
                    "      {} {} {} {}",
                    p.added("+"),
                    dn,
                    p.muted(&format!("[{}]", val.type_name())),
                    preview
                );
            }
        }
        for key in &diff.registry.removed_keys {
            let path = sanitize_untrusted(&key.path);
            let _ = writeln!(
                out,
                "  {}  {}  {}",
                p.removed("- KEY"),
                p.bold(&path),
                p.muted(&format!("({} value(s))", key.values.len()))
            );
            for (name, val) in &key.values {
                let dn = if name.is_empty() {
                    "(Default)".to_string()
                } else {
                    sanitize_untrusted(name)
                };
                let preview = crate::report::sanitized_reg_preview(val);
                let _ = writeln!(
                    out,
                    "      {} {} {} {}",
                    p.removed("-"),
                    dn,
                    p.muted(&format!("[{}]", val.type_name())),
                    preview
                );
            }
        }
        for key_mod in &diff.registry.modified_keys {
            let path = sanitize_untrusted(&key_mod.path);
            let _ = writeln!(out, "  {}  {}", p.modified("~ KEY"), p.bold(&path));
            for change in &key_mod.value_changes {
                match change {
                    RegistryValueChange::Added { name, value } => {
                        let dn = if name.is_empty() {
                            "(Default)".to_string()
                        } else {
                            sanitize_untrusted(name)
                        };
                        let preview = crate::report::sanitized_reg_preview(value);
                        let _ = writeln!(
                            out,
                            "      {} {} {} {}",
                            p.added("+"),
                            dn,
                            p.muted(&format!("[{}]", value.type_name())),
                            preview
                        );
                    }
                    RegistryValueChange::Removed { name, value } => {
                        let dn = if name.is_empty() {
                            "(Default)".to_string()
                        } else {
                            sanitize_untrusted(name)
                        };
                        let preview = crate::report::sanitized_reg_preview(value);
                        let _ = writeln!(
                            out,
                            "      {} {} {} {}",
                            p.removed("-"),
                            dn,
                            p.muted(&format!("[{}]", value.type_name())),
                            preview
                        );
                    }
                    RegistryValueChange::Modified {
                        name,
                        before,
                        after,
                    } => {
                        let dn = if name.is_empty() {
                            "(Default)".to_string()
                        } else {
                            sanitize_untrusted(name)
                        };
                        let before_prev = crate::report::sanitized_reg_preview(before);
                        let after_prev = crate::report::sanitized_reg_preview(after);
                        let _ = writeln!(out, "      {} {}", p.modified("~"), dn);
                        let _ = writeln!(
                            out,
                            "          {} {} {}",
                            p.muted("before"),
                            p.muted(&format!("[{}]", before.type_name())),
                            before_prev
                        );
                        let _ = writeln!(
                            out,
                            "          {} {} {}",
                            p.muted("after "),
                            p.muted(&format!("[{}]", after.type_name())),
                            after_prev
                        );
                    }
                }
            }
        }
    }

    // 6. Environment & PATH
    if !diff.env.is_empty() || options.show_empty_sections {
        write_section_header(&mut out, "Environment & PATH", diff.env.total_changes(), p);
        if diff.env.is_empty() {
            let _ = writeln!(out, "  {}", p.muted("(no changes)"));
        } else {
            write_env_scope_text(&mut out, &diff.env.machine, p);
            write_env_scope_text(&mut out, &diff.env.user, p);
        }
    }

    // 7. Hosts File
    if diff.hosts.is_some() || options.show_empty_sections {
        let count = diff
            .hosts
            .as_ref()
            .map_or(0, crate::diff::HostsDiff::total_changes);
        write_section_header(&mut out, "Hosts File", count, p);
        match &diff.hosts {
            None => {
                let _ = writeln!(out, "  {}", p.muted("(no changes)"));
            }
            Some(hosts) => {
                let path = sanitize_untrusted(&hosts.path);
                let _ = writeln!(out, "  {} {path}", p.muted("path"));
                if hosts.existed_before != hosts.exists_after {
                    let _ = writeln!(
                        out,
                        "  {}  file existence changed ({} -> {})",
                        p.modified("~"),
                        hosts.existed_before,
                        hosts.exists_after
                    );
                }
                for m in &hosts.added_mappings {
                    let host = sanitize_untrusted(&m.hostname);
                    let ip = sanitize_untrusted(&m.ip);
                    let _ = writeln!(out, "  {}  {host:<28} {} {ip}", p.added("+"), p.muted("->"));
                }
                for m in &hosts.removed_mappings {
                    let host = sanitize_untrusted(&m.hostname);
                    let ip = sanitize_untrusted(&m.ip);
                    let _ = writeln!(
                        out,
                        "  {}  {host:<28} {} {ip}",
                        p.removed("-"),
                        p.muted("->")
                    );
                }
                for m in &hosts.modified_mappings {
                    let host = sanitize_untrusted(&m.hostname);
                    let before_ip = sanitize_untrusted(&m.before_ip);
                    let after_ip = sanitize_untrusted(&m.after_ip);
                    let _ = writeln!(
                        out,
                        "  {}  {host:<28} {before_ip} {} {after_ip}",
                        p.modified("~"),
                        p.muted("->")
                    );
                }
                if hosts.added_mappings.is_empty()
                    && hosts.removed_mappings.is_empty()
                    && hosts.modified_mappings.is_empty()
                    && hosts.raw_changed
                {
                    let _ = writeln!(
                        out,
                        "  {}  raw content/comments changed (+{} lines, -{} lines)",
                        p.modified("~"),
                        hosts.added_raw_lines.len(),
                        hosts.removed_raw_lines.len()
                    );
                }
            }
        }
    }

    // 8. Top-Level Folders
    if !diff.folders.is_empty() || options.show_empty_sections {
        let count: usize = diff
            .folders
            .iter()
            .map(crate::diff::FolderDiff::total_changes)
            .sum();
        write_section_header(&mut out, "Top-Level Folders", count, p);
        if diff.folders.is_empty() {
            let _ = writeln!(out, "  {}", p.muted("(no changes)"));
        }
        for folder in &diff.folders {
            let label = sanitize_untrusted(&folder.label);
            let root = sanitize_untrusted(&folder.root_path);
            let _ = writeln!(out, "  {}  {}", p.bold(&label), p.muted(&root));
            for entry in &folder.added {
                let name = sanitize_untrusted(&entry.name);
                let _ = writeln!(
                    out,
                    "      {}  {}  {}",
                    p.added("+"),
                    name,
                    p.muted(entry.kind.as_str())
                );
            }
            for entry in &folder.removed {
                let name = sanitize_untrusted(&entry.name);
                let _ = writeln!(
                    out,
                    "      {}  {}  {}",
                    p.removed("-"),
                    name,
                    p.muted(entry.kind.as_str())
                );
            }
            for item in &folder.modified {
                let name = sanitize_untrusted(&item.after.name);
                let kind_delta = format!(
                    "{} -> {}",
                    item.before.kind.as_str(),
                    item.after.kind.as_str()
                );
                let _ = writeln!(
                    out,
                    "      {}  {}  {}",
                    p.modified("~"),
                    name,
                    p.muted(&kind_delta)
                );
                if item.before.size_bytes != item.after.size_bytes {
                    let before_sz = item
                        .before
                        .size_bytes
                        .map_or_else(|| "(none)".to_string(), |v| format!("{v} B"));
                    let after_sz = item
                        .after
                        .size_bytes
                        .map_or_else(|| "(none)".to_string(), |v| format!("{v} B"));
                    let _ = writeln!(
                        out,
                        "         {} {before_sz} {} {after_sz}",
                        p.muted("size"),
                        p.muted("->")
                    );
                }
            }
        }
    }

    write_warnings_text(&mut out, diff, p);
    out
}

/// Renders a concise summary of a single captured snapshot (used by `installdiff inspect`).
pub fn render_snapshot_summary(snapshot: &Snapshot, color: bool) -> String {
    let p = Palette::new(color);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  {}",
        p.bold("InstallDiff Snapshot Summary"),
        p.muted(&format!("v{}", env!("CARGO_PKG_VERSION")))
    );
    let _ = writeln!(out, "{}", p.rule(RULE_WIDTH));
    let _ = writeln!(
        out,
        "  {} {}",
        p.muted("Captured At :"),
        snapshot.metadata.captured_at.to_rfc3339()
    );
    let host = sanitize_untrusted(&snapshot.metadata.hostname);
    let os = sanitize_untrusted(&snapshot.metadata.os);
    let arch = sanitize_untrusted(&snapshot.metadata.arch);
    let _ = writeln!(
        out,
        "  {} {} {}",
        p.muted("Host        :"),
        host,
        p.muted(&format!("({os}/{arch})"))
    );
    if let Some(label) = &snapshot.metadata.label {
        let _ = writeln!(
            out,
            "  {} {}",
            p.muted("Label       :"),
            sanitize_untrusted(label)
        );
    }
    let scopes: Vec<&str> = snapshot
        .metadata
        .scopes
        .iter()
        .map(|s| s.as_str())
        .collect();
    let _ = writeln!(out, "  {} {}", p.muted("Scopes      :"), scopes.join(", "));
    let _ = writeln!(out);
    let _ = writeln!(out, "  {}", p.muted("DOMAIN INVENTORY"));
    let _ = writeln!(out, "  {}", p.rule(62));
    let _ = writeln!(
        out,
        "  {} {}",
        p.muted("Installed Programs :"),
        snapshot.programs.len()
    );
    let _ = writeln!(
        out,
        "  {} {}",
        p.muted("Windows Services   :"),
        snapshot.services.len()
    );
    let _ = writeln!(
        out,
        "  {} {}",
        p.muted("Scheduled Tasks    :"),
        snapshot.scheduled_tasks.len()
    );
    let _ = writeln!(
        out,
        "  {} {}",
        p.muted("Startup Entries    :"),
        snapshot.startup_entries.len()
    );
    let _ = writeln!(
        out,
        "  {} {} {}",
        p.muted("Registry Keys      :"),
        snapshot.registry.keys.len(),
        p.muted(&format!("({} values)", snapshot.registry.total_values()))
    );
    let _ = writeln!(
        out,
        "  {} {} machine, {} user",
        p.muted("Environment Vars   :"),
        snapshot.env.machine.len(),
        snapshot.env.user.len()
    );
    let hosts_info = match &snapshot.hosts {
        Some(h) if h.exists => format!(
            "{} active entries ({})",
            h.entries.len(),
            sanitize_untrusted(&h.path)
        ),
        Some(h) => format!("missing ({})", sanitize_untrusted(&h.path)),
        None => "not captured".to_string(),
    };
    let _ = writeln!(out, "  {} {hosts_info}", p.muted("Hosts File         :"));
    let total_folder_entries: usize = snapshot.folders.iter().map(|f| f.entries.len()).sum();
    let _ = writeln!(
        out,
        "  {} {} roots {}",
        p.muted("Watched Folders    :"),
        snapshot.folders.len(),
        p.muted(&format!("({total_folder_entries} top-level entries)"))
    );
    let warn_str = snapshot.warnings.len().to_string();
    let styled_warn = if snapshot.warnings.is_empty() {
        p.muted(&warn_str)
    } else {
        p.modified(&warn_str)
    };
    let _ = writeln!(out, "  {} {styled_warn}", p.muted("Warnings           :"));
    out
}

fn write_summary_table(out: &mut String, diff: &SnapshotDiff, p: Palette) {
    let s = &diff.summary;

    let env_added = diff.env.machine.added.len()
        + diff.env.user.added.len()
        + diff.env.machine.path.added.len()
        + diff.env.user.path.added.len();
    let env_removed = diff.env.machine.removed.len()
        + diff.env.user.removed.len()
        + diff.env.machine.path.removed.len()
        + diff.env.user.path.removed.len();
    let env_modified = diff.env.machine.modified.len()
        + diff.env.user.modified.len()
        + usize::from(
            diff.env.machine.path.added.is_empty()
                && diff.env.machine.path.removed.is_empty()
                && diff.env.machine.path.reordered_or_reformatted,
        )
        + usize::from(
            diff.env.user.path.added.is_empty()
                && diff.env.user.path.removed.is_empty()
                && diff.env.user.path.reordered_or_reformatted,
        );

    let (hosts_added, hosts_modified, hosts_removed) = match &diff.hosts {
        Some(h) => {
            let semantic =
                h.added_mappings.len() + h.modified_mappings.len() + h.removed_mappings.len();
            if semantic > 0 {
                (
                    h.added_mappings.len(),
                    h.modified_mappings.len(),
                    h.removed_mappings.len(),
                )
            } else {
                (0, h.total_changes(), 0)
            }
        }
        None => (0, 0, 0),
    };

    let folders_added: usize = diff.folders.iter().map(|f| f.added.len()).sum();
    let folders_modified: usize = diff.folders.iter().map(|f| f.modified.len()).sum();
    let folders_removed: usize = diff.folders.iter().map(|f| f.removed.len()).sum();

    let reg_total = s.registry_keys_added + s.registry_keys_removed + s.registry_values_changed;

    let rows: [(&str, usize, usize, usize, usize); 8] = [
        (
            "Installed Programs",
            diff.programs.added.len(),
            diff.programs.modified.len(),
            diff.programs.removed.len(),
            s.programs,
        ),
        (
            "Windows Services",
            diff.services.added.len(),
            diff.services.modified.len(),
            diff.services.removed.len(),
            s.services,
        ),
        (
            "Scheduled Tasks",
            diff.scheduled_tasks.added.len(),
            diff.scheduled_tasks.modified.len(),
            diff.scheduled_tasks.removed.len(),
            s.scheduled_tasks,
        ),
        (
            "Startup Entries",
            diff.startup_entries.added.len(),
            diff.startup_entries.modified.len(),
            diff.startup_entries.removed.len(),
            s.startup_entries,
        ),
        (
            "Registry (keys/vals)",
            s.registry_keys_added,
            s.registry_values_changed,
            s.registry_keys_removed,
            reg_total,
        ),
        (
            "Environment & PATH",
            env_added,
            env_modified,
            env_removed,
            s.env_changes,
        ),
        (
            "Hosts File",
            hosts_added,
            hosts_modified,
            hosts_removed,
            s.hosts_changes,
        ),
        (
            "Top-Level Folders",
            folders_added,
            folders_modified,
            folders_removed,
            s.folder_changes,
        ),
    ];

    let _ = writeln!(out);
    let _ = writeln!(out, "{}", p.section("SUMMARY"));
    let _ = writeln!(out, "{}", p.rule(RULE_WIDTH));
    let _ = writeln!(
        out,
        "  {}",
        p.muted(&format!(
            "{:<24} {:>8} {:>10} {:>9} {:>9}",
            "Domain", "Added", "Modified", "Removed", "Total"
        ))
    );
    let _ = writeln!(out, "  {}", p.rule(64));

    for (label, added, modified, removed, total) in rows {
        let label_col = if total == 0 {
            p.muted(&format!("{label:<24}"))
        } else {
            format!("{label:<24}")
        };
        let add_col = format_metric_cell(added, 8, MetricKind::Added, p);
        let mod_col = format_metric_cell(modified, 10, MetricKind::Modified, p);
        let rem_col = format_metric_cell(removed, 9, MetricKind::Removed, p);
        let tot_col = format_metric_cell(total, 9, MetricKind::Total, p);
        let _ = writeln!(out, "  {label_col} {add_col} {mod_col} {rem_col} {tot_col}");
    }

    let _ = writeln!(out, "  {}", p.rule(64));
    let total_added: usize = rows.iter().map(|r| r.1).sum();
    let total_modified: usize = rows.iter().map(|r| r.2).sum();
    let total_removed: usize = rows.iter().map(|r| r.3).sum();
    let _ = writeln!(
        out,
        "  {} {} {} {} {}",
        p.bold(&format!("{:<24}", "Total Changes")),
        format_metric_cell(total_added, 8, MetricKind::Added, p),
        format_metric_cell(total_modified, 10, MetricKind::Modified, p),
        format_metric_cell(total_removed, 9, MetricKind::Removed, p),
        p.bold(&format!("{:>9}", s.total_changes))
    );
}

#[derive(Clone, Copy)]
enum MetricKind {
    Added,
    Modified,
    Removed,
    Total,
}

fn format_metric_cell(val: usize, width: usize, kind: MetricKind, p: Palette) -> String {
    let raw = format!("{val:>width$}");
    if val == 0 {
        return p.muted(&raw);
    }
    match kind {
        MetricKind::Added => p.added(&raw),
        MetricKind::Modified => p.modified(&raw),
        MetricKind::Removed => p.removed(&raw),
        MetricKind::Total => p.bold(&raw),
    }
}

fn write_section_header(out: &mut String, title: &str, count: usize, p: Palette) {
    let _ = writeln!(out);
    let upper = title.to_ascii_uppercase();
    let _ = writeln!(
        out,
        "{}  {}",
        p.section(&upper),
        p.muted(&format!("({count})"))
    );
    let _ = writeln!(out, "{}", p.rule(RULE_WIDTH));
}

fn write_delta_kv(out: &mut String, key: &str, before: &str, after: &str, p: Palette) {
    let b = sanitize_untrusted(before);
    let a = sanitize_untrusted(after);
    let _ = writeln!(
        out,
        "     {} {b} {} {a}",
        p.muted(&format!("{key:<10}")),
        p.muted("->")
    );
}

fn write_program_entry(out: &mut String, styled_sigil: &str, prog: &InstalledProgram, p: Palette) {
    let label = sanitize_untrusted(&prog.display_label());
    let mut meta_parts = Vec::new();
    if let Some(pub_name) = prog.publisher.as_deref() {
        let clean = sanitize_untrusted(pub_name);
        if !clean.is_empty() {
            meta_parts.push(clean);
        }
    }
    meta_parts.push(prog.scope.as_str().to_string());
    let meta = meta_parts.join(" · ");

    let _ = writeln!(
        out,
        "  {styled_sigil}  {}  {}",
        p.bold(&label),
        p.muted(&meta)
    );
    if let Some(loc) = prog.install_location.as_deref() {
        let clean_loc = sanitize_untrusted(loc);
        if !clean_loc.is_empty() {
            let _ = writeln!(out, "     {} {clean_loc}", p.muted("path      "));
        }
    }
}

fn write_service_entry(out: &mut String, styled_sigil: &str, svc: &WindowsService, p: Palette) {
    let name = sanitize_untrusted(&svc.name);
    let display = svc
        .display_name
        .as_deref()
        .map(sanitize_untrusted)
        .filter(|s| !s.is_empty())
        .map(|d| format!(" ({d})"))
        .unwrap_or_default();
    let meta = format!("{} · {}", svc.start_type.label(), svc.kind.label());

    let _ = writeln!(
        out,
        "  {styled_sigil}  {}{}  {}",
        p.bold(&name),
        p.muted(&display),
        p.muted(&meta)
    );
    if let Some(bin) = svc.binary_path.as_deref() {
        let _ = writeln!(
            out,
            "     {} {}",
            p.muted("binary    "),
            sanitize_untrusted(bin)
        );
    }
    if let Some(dll) = svc.service_dll.as_deref() {
        let _ = writeln!(
            out,
            "     {} {}",
            p.muted("ServiceDll"),
            sanitize_untrusted(dll)
        );
    }
    if let Some(fail) = svc.failure_command.as_deref() {
        let _ = writeln!(
            out,
            "     {} {}",
            p.muted("FailureCmd"),
            sanitize_untrusted(fail)
        );
    }
}

fn write_task_entry(out: &mut String, styled_sigil: &str, task: &ScheduledTask, p: Palette) {
    let path = sanitize_untrusted(&task.path);
    let status = if task.enabled { "enabled" } else { "disabled" };
    let triggers = if task.triggers.is_empty() {
        String::new()
    } else {
        let safe_triggers: Vec<String> = task
            .triggers
            .iter()
            .map(|t| sanitize_untrusted(t))
            .collect();
        format!(" · {}", safe_triggers.join(", "))
    };
    let _ = writeln!(
        out,
        "  {styled_sigil}  {}  {}",
        p.bold(&path),
        p.muted(&format!("{status}{triggers}"))
    );
    let actions = sanitize_untrusted(&task.actions_summary());
    let _ = writeln!(out, "     {} {actions}", p.muted("action    "));
}

fn write_env_scope_text(out: &mut String, scope_diff: &EnvScopeDiff, p: Palette) {
    if scope_diff.is_empty() {
        return;
    }
    let label = scope_diff.scope.as_str();
    let _ = writeln!(out, "  {}", p.bold(&format!("{label} Environment")));
    if !scope_diff.path.is_empty() {
        let _ = writeln!(out, "    {}", p.muted("PATH"));
        for entry in &scope_diff.path.added {
            let _ = writeln!(out, "      {}  {}", p.added("+"), sanitize_untrusted(entry));
        }
        for entry in &scope_diff.path.removed {
            let _ = writeln!(
                out,
                "      {}  {}",
                p.removed("-"),
                sanitize_untrusted(entry)
            );
        }
        if scope_diff.path.reordered_or_reformatted {
            let _ = writeln!(
                out,
                "      {}  PATH entries reordered or reformatted",
                p.modified("~")
            );
        }
    }
    for var in &scope_diff.added {
        let _ = writeln!(
            out,
            "    {}  {} {} {}",
            p.added("+"),
            sanitize_untrusted(&var.name),
            p.muted("="),
            sanitize_untrusted(&var.value)
        );
    }
    for var in &scope_diff.removed {
        let _ = writeln!(
            out,
            "    {}  {} {} {}",
            p.removed("-"),
            sanitize_untrusted(&var.name),
            p.muted("="),
            sanitize_untrusted(&var.value)
        );
    }
    for item in &scope_diff.modified {
        let name = sanitize_untrusted(&item.after.name);
        let before_v = sanitize_untrusted(&item.before.value);
        let after_v = sanitize_untrusted(&item.after.value);
        let _ = writeln!(out, "    {}  {}", p.modified("~"), name);
        let _ = writeln!(out, "       {} {before_v}", p.muted("before"));
        let _ = writeln!(out, "       {} {after_v}", p.muted("after "));
    }
}

fn write_warnings_text(out: &mut String, diff: &SnapshotDiff, p: Palette) {
    let total = diff.before_warnings.len() + diff.after_warnings.len();
    if total == 0 {
        return;
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}  {}",
        p.modified("COLLECTOR WARNINGS"),
        p.muted(&format!("({total} non-fatal notice(s))"))
    );
    let _ = writeln!(out, "{}", p.rule(RULE_WIDTH));
    for w in diff
        .before_warnings
        .iter()
        .chain(diff.after_warnings.iter())
    {
        let target = sanitize_untrusted(&w.target);
        let message = sanitize_untrusted(&w.message);
        let _ = writeln!(
            out,
            "  {}  {} {}: {message}",
            p.modified("!"),
            p.muted(&format!("[{}]", w.scope.as_str())),
            target
        );
    }
}
