use std::fmt::Write as _;

use crate::config::registry_provenance_matches;
use crate::diff::{EnvScopeDiff, RegistryValueChange, SnapshotDiff};
use crate::model::{InstalledProgram, ScheduledTask, Snapshot, WindowsService};
use crate::report::RenderOptions;
use crate::report::style::Palette;

/// Renders a clean, readable terminal diff report (ANSI-colored or plain text).
pub fn render_text_report(diff: &SnapshotDiff, options: RenderOptions) -> String {
    let p = Palette::new(options.color);
    let mut out = String::new();

    let _ = writeln!(
        out,
        "{}",
        p.header("============================================================")
    );
    let _ = writeln!(out, "{}", p.header("  InstallDiff Report"));
    let _ = writeln!(
        out,
        "{}",
        p.header("============================================================")
    );

    if let Some(cmd) = &diff.installer_command {
        let _ = writeln!(out, "  Command  : {cmd}");
    }
    if let Some(code) = diff.installer_exit_code {
        let note = match code {
            0 => " (success)",
            3010 => " (success - reboot required)",
            1641 => " (success - reboot initiated)",
            _ => " (non-zero exit)",
        };
        let _ = writeln!(out, "  Exit Code: {code}{note}");
    }
    if let Some(ms) = diff.installer_duration_ms {
        let secs = ms / 1000;
        let hundredths = (ms % 1000) / 10;
        let _ = writeln!(out, "  Duration : {secs}.{hundredths:02}s");
    }
    let _ = writeln!(
        out,
        "  Host     : {} ({}/{})",
        diff.after_metadata.hostname, diff.after_metadata.os, diff.after_metadata.arch
    );
    let _ = writeln!(
        out,
        "  Before   : {}",
        diff.before_metadata.captured_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "  After    : {}",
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
            "  {}",
            p.yellow(
                "Note     : Registry watch targets/excludes differed; diff intersected mutually covered targets"
            )
        );
    }

    // Summary block
    let s = &diff.summary;
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", p.bold("Summary"));
    let _ = writeln!(out, "  Installed Programs : {}", s.programs);
    let _ = writeln!(out, "  Windows Services   : {}", s.services);
    let _ = writeln!(out, "  Scheduled Tasks    : {}", s.scheduled_tasks);
    let _ = writeln!(out, "  Startup Entries    : {}", s.startup_entries);
    let _ = writeln!(
        out,
        "  Registry           : +{} keys, -{} keys, ~{} value changes",
        s.registry_keys_added, s.registry_keys_removed, s.registry_values_changed
    );
    let _ = writeln!(out, "  Environment / PATH : {}", s.env_changes);
    let _ = writeln!(out, "  Hosts File         : {}", s.hosts_changes);
    let _ = writeln!(out, "  Top-Level Folders  : {}", s.folder_changes);
    let _ = writeln!(
        out,
        "  {}",
        p.bold(&format!("Total Changes      : {}", s.total_changes))
    );

    if !s.has_changes() && !options.show_empty_sections {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", p.dim("No system changes detected."));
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
            let _ = writeln!(out, "  {}", p.dim("(no changes)"));
        }
        for prog in &diff.programs.added {
            let _ = writeln!(out, "  {} {}", p.green("[+]"), format_program_line(prog));
        }
        for prog in &diff.programs.removed {
            let _ = writeln!(out, "  {} {}", p.red("[-]"), format_program_line(prog));
        }
        for item in &diff.programs.modified {
            let _ = writeln!(
                out,
                "  {} {} [{}]",
                p.yellow("[~]"),
                item.after.display_name,
                item.after.scope.as_str()
            );
            if item.before.display_version != item.after.display_version {
                let _ = writeln!(
                    out,
                    "      version: {} -> {}",
                    item.before.display_version.as_deref().unwrap_or("(none)"),
                    item.after.display_version.as_deref().unwrap_or("(none)")
                );
            }
            if item.before.install_location != item.after.install_location {
                let _ = writeln!(
                    out,
                    "      location: {} -> {}",
                    item.before.install_location.as_deref().unwrap_or("(none)"),
                    item.after.install_location.as_deref().unwrap_or("(none)")
                );
            }
            if item.before.publisher != item.after.publisher {
                let _ = writeln!(
                    out,
                    "      publisher: {} -> {}",
                    item.before.publisher.as_deref().unwrap_or("(none)"),
                    item.after.publisher.as_deref().unwrap_or("(none)")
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
            let _ = writeln!(out, "  {}", p.dim("(no changes)"));
        }
        for svc in &diff.services.added {
            let _ = writeln!(out, "  {} {}", p.green("[+]"), format_service_line(svc));
        }
        for svc in &diff.services.removed {
            let _ = writeln!(out, "  {} {}", p.red("[-]"), format_service_line(svc));
        }
        for item in &diff.services.modified {
            let _ = writeln!(out, "  {} {}", p.yellow("[~]"), item.after.name);
            if item.before.start_type != item.after.start_type {
                let _ = writeln!(
                    out,
                    "      start: {} -> {}",
                    item.before.start_type.label(),
                    item.after.start_type.label()
                );
            }
            if item.before.binary_path != item.after.binary_path {
                let _ = writeln!(
                    out,
                    "      binary: {} -> {}",
                    item.before.binary_path.as_deref().unwrap_or("(none)"),
                    item.after.binary_path.as_deref().unwrap_or("(none)")
                );
            }
            if item.before.service_dll != item.after.service_dll {
                let _ = writeln!(
                    out,
                    "      ServiceDll: {} -> {}",
                    item.before.service_dll.as_deref().unwrap_or("(none)"),
                    item.after.service_dll.as_deref().unwrap_or("(none)")
                );
            }
            if item.before.failure_command != item.after.failure_command {
                let _ = writeln!(
                    out,
                    "      FailureCommand: {} -> {}",
                    item.before.failure_command.as_deref().unwrap_or("(none)"),
                    item.after.failure_command.as_deref().unwrap_or("(none)")
                );
            }
            if item.before.account != item.after.account {
                let _ = writeln!(
                    out,
                    "      account: {} -> {}",
                    item.before.account.as_deref().unwrap_or("(none)"),
                    item.after.account.as_deref().unwrap_or("(none)")
                );
            }
            if item.before.state != item.after.state {
                let _ = writeln!(
                    out,
                    "      state: {} -> {}",
                    item.before.state.map_or("Unknown", |st| st.label()),
                    item.after.state.map_or("Unknown", |st| st.label())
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
            let _ = writeln!(out, "  {}", p.dim("(no changes)"));
        }
        for task in &diff.scheduled_tasks.added {
            let _ = writeln!(out, "  {} {}", p.green("[+]"), format_task_line(task));
        }
        for task in &diff.scheduled_tasks.removed {
            let _ = writeln!(out, "  {} {}", p.red("[-]"), format_task_line(task));
        }
        for item in &diff.scheduled_tasks.modified {
            let _ = writeln!(out, "  {} {}", p.yellow("[~]"), item.after.path);
            if item.before.enabled != item.after.enabled {
                let _ = writeln!(
                    out,
                    "      enabled: {} -> {}",
                    item.before.enabled, item.after.enabled
                );
            }
            if item.before.actions != item.after.actions {
                let _ = writeln!(
                    out,
                    "      actions: {} -> {}",
                    item.before.actions_summary(),
                    item.after.actions_summary()
                );
            }
            if item.before.triggers != item.after.triggers {
                let _ = writeln!(
                    out,
                    "      triggers: [{}] -> [{}]",
                    item.before.triggers.join(", "),
                    item.after.triggers.join(", ")
                );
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
            let _ = writeln!(out, "  {}", p.dim("(no changes)"));
        }
        for entry in &diff.startup_entries.added {
            let _ = writeln!(
                out,
                "  {} {} [{} / {}] -> {}",
                p.green("[+]"),
                entry.name,
                entry.scope.as_str(),
                entry.kind.as_str(),
                entry.command
            );
            let _ = writeln!(out, "      location: {}", p.dim(&entry.location));
        }
        for entry in &diff.startup_entries.removed {
            let _ = writeln!(
                out,
                "  {} {} [{} / {}] -> {}",
                p.red("[-]"),
                entry.name,
                entry.scope.as_str(),
                entry.kind.as_str(),
                entry.command
            );
            let _ = writeln!(out, "      location: {}", p.dim(&entry.location));
        }
        for item in &diff.startup_entries.modified {
            let _ = writeln!(
                out,
                "  {} {} [{}]",
                p.yellow("[~]"),
                item.after.name,
                item.after.location
            );
            let _ = writeln!(out, "      before: {}", item.before.command);
            let _ = writeln!(out, "      after : {}", item.after.command);
        }
    }

    // 5. Registry
    if !diff.registry.is_empty() || options.show_empty_sections {
        write_section_header(
            &mut out,
            "Registry Changes",
            diff.registry.total_changes(),
            p,
        );
        if diff.registry.is_empty() {
            let _ = writeln!(out, "  {}", p.dim("(no changes)"));
        }
        for key in &diff.registry.added_keys {
            let _ = writeln!(
                out,
                "  {} {} ({} value(s))",
                p.green("[+ KEY]"),
                key.path,
                key.values.len()
            );
            for (name, val) in &key.values {
                let display_name = if name.is_empty() { "(Default)" } else { name };
                let _ = writeln!(
                    out,
                    "      {} {} [{}] = {}",
                    p.green("+"),
                    display_name,
                    val.type_name(),
                    val.display_preview()
                );
            }
        }
        for key in &diff.registry.removed_keys {
            let _ = writeln!(
                out,
                "  {} {} ({} value(s))",
                p.red("[- KEY]"),
                key.path,
                key.values.len()
            );
            for (name, val) in &key.values {
                let display_name = if name.is_empty() { "(Default)" } else { name };
                let _ = writeln!(
                    out,
                    "      {} {} [{}] = {}",
                    p.red("-"),
                    display_name,
                    val.type_name(),
                    val.display_preview()
                );
            }
        }
        for key_mod in &diff.registry.modified_keys {
            let _ = writeln!(out, "  {} {}", p.yellow("[~ KEY]"), key_mod.path);
            for change in &key_mod.value_changes {
                match change {
                    RegistryValueChange::Added { name, value } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(
                            out,
                            "      {} {} [{}] = {}",
                            p.green("+"),
                            dn,
                            value.type_name(),
                            value.display_preview()
                        );
                    }
                    RegistryValueChange::Removed { name, value } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(
                            out,
                            "      {} {} [{}] = {}",
                            p.red("-"),
                            dn,
                            value.type_name(),
                            value.display_preview()
                        );
                    }
                    RegistryValueChange::Modified {
                        name,
                        before,
                        after,
                    } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(out, "      {} {}", p.yellow("~"), dn);
                        let _ = writeln!(
                            out,
                            "          before [{}]: {}",
                            before.type_name(),
                            before.display_preview()
                        );
                        let _ = writeln!(
                            out,
                            "          after  [{}]: {}",
                            after.type_name(),
                            after.display_preview()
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
            let _ = writeln!(out, "  {}", p.dim("(no changes)"));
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
                let _ = writeln!(out, "  {}", p.dim("(no changes)"));
            }
            Some(hosts) => {
                let _ = writeln!(out, "  Path: {}", hosts.path);
                if hosts.existed_before != hosts.exists_after {
                    let _ = writeln!(
                        out,
                        "  {} file existence changed ({} -> {})",
                        p.yellow("[~]"),
                        hosts.existed_before,
                        hosts.exists_after
                    );
                }
                for m in &hosts.added_mappings {
                    let _ = writeln!(out, "  {} {} -> {}", p.green("[+]"), m.hostname, m.ip);
                }
                for m in &hosts.removed_mappings {
                    let _ = writeln!(out, "  {} {} -> {}", p.red("[-]"), m.hostname, m.ip);
                }
                for m in &hosts.modified_mappings {
                    let _ = writeln!(
                        out,
                        "  {} {} : {} -> {}",
                        p.yellow("[~]"),
                        m.hostname,
                        m.before_ip,
                        m.after_ip
                    );
                }
                if hosts.added_mappings.is_empty()
                    && hosts.removed_mappings.is_empty()
                    && hosts.modified_mappings.is_empty()
                    && hosts.raw_changed
                {
                    let _ = writeln!(
                        out,
                        "  {} raw content/comments changed (+{} lines, -{} lines)",
                        p.yellow("[~]"),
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
            let _ = writeln!(out, "  {}", p.dim("(no changes)"));
        }
        for folder in &diff.folders {
            let _ = writeln!(
                out,
                "  {} ({})",
                p.bold(&folder.label),
                p.dim(&folder.root_path)
            );
            for entry in &folder.added {
                let _ = writeln!(
                    out,
                    "      {} {} [{}]",
                    p.green("[+]"),
                    entry.name,
                    entry.kind.as_str()
                );
            }
            for entry in &folder.removed {
                let _ = writeln!(
                    out,
                    "      {} {} [{}]",
                    p.red("[-]"),
                    entry.name,
                    entry.kind.as_str()
                );
            }
            for item in &folder.modified {
                let _ = writeln!(
                    out,
                    "      {} {} [{} -> {}]",
                    p.yellow("[~]"),
                    item.after.name,
                    item.before.kind.as_str(),
                    item.after.kind.as_str()
                );
                if item.before.size_bytes != item.after.size_bytes {
                    let _ = writeln!(
                        out,
                        "          size: {:?} -> {:?} bytes",
                        item.before.size_bytes, item.after.size_bytes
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
    let _ = writeln!(out, "{}", p.header("InstallDiff Snapshot Summary"));
    let _ = writeln!(
        out,
        "  Captured At : {}",
        snapshot.metadata.captured_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "  Host        : {} ({}/{})",
        snapshot.metadata.hostname, snapshot.metadata.os, snapshot.metadata.arch
    );
    if let Some(label) = &snapshot.metadata.label {
        let _ = writeln!(out, "  Label       : {label}");
    }
    let scopes: Vec<&str> = snapshot
        .metadata
        .scopes
        .iter()
        .map(|s| s.as_str())
        .collect();
    let _ = writeln!(out, "  Scopes      : {}", scopes.join(", "));
    let _ = writeln!(out);
    let _ = writeln!(out, "  Installed Programs : {}", snapshot.programs.len());
    let _ = writeln!(out, "  Windows Services   : {}", snapshot.services.len());
    let _ = writeln!(
        out,
        "  Scheduled Tasks    : {}",
        snapshot.scheduled_tasks.len()
    );
    let _ = writeln!(
        out,
        "  Startup Entries    : {}",
        snapshot.startup_entries.len()
    );
    let _ = writeln!(
        out,
        "  Registry Keys      : {} ({} values)",
        snapshot.registry.keys.len(),
        snapshot.registry.total_values()
    );
    let _ = writeln!(
        out,
        "  Environment Vars   : {} machine, {} user",
        snapshot.env.machine.len(),
        snapshot.env.user.len()
    );
    let hosts_info = match &snapshot.hosts {
        Some(h) if h.exists => format!("{} active entries ({})", h.entries.len(), h.path),
        Some(h) => format!("missing ({})", h.path),
        None => "not captured".to_string(),
    };
    let _ = writeln!(out, "  Hosts File         : {hosts_info}");
    let total_folder_entries: usize = snapshot.folders.iter().map(|f| f.entries.len()).sum();
    let _ = writeln!(
        out,
        "  Watched Folders    : {} roots ({} top-level entries)",
        snapshot.folders.len(),
        total_folder_entries
    );
    let _ = writeln!(out, "  Warnings           : {}", snapshot.warnings.len());
    out
}

fn write_section_header(out: &mut String, title: &str, count: usize, p: Palette) {
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", p.cyan(&format!("--- {title} ({count}) ---")));
}

fn write_env_scope_text(out: &mut String, scope_diff: &EnvScopeDiff, p: Palette) {
    if scope_diff.is_empty() {
        return;
    }
    let label = scope_diff.scope.as_str();
    let _ = writeln!(out, "  {} Environment:", p.bold(label));
    if !scope_diff.path.is_empty() {
        let _ = writeln!(out, "    PATH:");
        for entry in &scope_diff.path.added {
            let _ = writeln!(out, "      {} {entry}", p.green("[+]"));
        }
        for entry in &scope_diff.path.removed {
            let _ = writeln!(out, "      {} {entry}", p.red("[-]"));
        }
        if scope_diff.path.reordered_or_reformatted {
            let _ = writeln!(
                out,
                "      {} PATH entries reordered or reformatted",
                p.yellow("[~]")
            );
        }
    }
    for var in &scope_diff.added {
        let _ = writeln!(out, "    {} {} = {}", p.green("[+]"), var.name, var.value);
    }
    for var in &scope_diff.removed {
        let _ = writeln!(out, "    {} {} = {}", p.red("[-]"), var.name, var.value);
    }
    for item in &scope_diff.modified {
        let _ = writeln!(out, "    {} {}", p.yellow("[~]"), item.after.name);
        let _ = writeln!(out, "        before: {}", item.before.value);
        let _ = writeln!(out, "        after : {}", item.after.value);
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
        "{}",
        p.yellow(&format!("Warnings ({total} non-fatal collector notice(s))"))
    );
    for w in diff
        .before_warnings
        .iter()
        .chain(diff.after_warnings.iter())
    {
        let _ = writeln!(
            out,
            "  [!] [{}] {}: {}",
            w.scope.as_str(),
            w.target,
            w.message
        );
    }
}

fn format_program_line(prog: &InstalledProgram) -> String {
    let publisher = prog
        .publisher
        .as_deref()
        .map(|s| format!(" — {s}"))
        .unwrap_or_default();
    let loc = prog
        .install_location
        .as_deref()
        .map(|s| format!(" @ {s}"))
        .unwrap_or_default();
    format!(
        "{}{} [{}]{}",
        prog.display_label(),
        publisher,
        prog.scope.as_str(),
        loc
    )
}

fn format_service_line(svc: &WindowsService) -> String {
    let display = svc
        .display_name
        .as_deref()
        .map(|d| format!(" ({d})"))
        .unwrap_or_default();
    let bin = svc
        .binary_path
        .as_deref()
        .map(|b| format!(" -> {b}"))
        .unwrap_or_default();
    let dll = svc
        .service_dll
        .as_deref()
        .map(|d| format!(" [ServiceDll: {d}]"))
        .unwrap_or_default();
    let fail = svc
        .failure_command
        .as_deref()
        .map(|c| format!(" [FailureCommand: {c}]"))
        .unwrap_or_default();
    format!(
        "{}{} [{}, {}]{}{}{}",
        svc.name,
        display,
        svc.start_type.label(),
        svc.kind.label(),
        bin,
        dll,
        fail
    )
}

fn format_task_line(task: &ScheduledTask) -> String {
    let status = if task.enabled { "enabled" } else { "disabled" };
    let triggers = if task.triggers.is_empty() {
        String::new()
    } else {
        format!(" triggers=[{}]", task.triggers.join(", "))
    };
    format!(
        "{} ({status}){triggers} -> {}",
        task.path,
        task.actions_summary()
    )
}
