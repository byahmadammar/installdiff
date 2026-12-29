use std::fmt::Write as _;

use crate::config::registry_provenance_matches;
use crate::diff::{EnvScopeDiff, RegistryValueChange, SnapshotDiff};
use crate::report::RenderOptions;
use crate::sanitize::sanitize_untrusted;

/// Renders a polished, injection-safe GitHub-Flavored Markdown diff report.
pub fn render_markdown_report(diff: &SnapshotDiff, options: RenderOptions) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# InstallDiff Report\n");

    // Metadata table
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "| --- | --- |");
    if let Some(cmd) = &diff.installer_command {
        let _ = writeln!(out, "| Installer Command | {} |", md_table_code(cmd));
    }
    if let Some(code) = diff.installer_exit_code {
        let note = match code {
            0 => "success",
            3010 => "success — reboot required",
            1641 => "success — reboot initiated",
            _ => "non-zero exit",
        };
        let _ = writeln!(out, "| Exit Code | `{code}` ({note}) |");
    }
    if let Some(ms) = diff.installer_duration_ms {
        let secs = ms / 1000;
        let hundredths = (ms % 1000) / 10;
        let _ = writeln!(out, "| Duration | `{secs}.{hundredths:02}s` |");
    }
    let _ = writeln!(
        out,
        "| Host | {} ({}/{}) |",
        md_table_code(&diff.after_metadata.hostname),
        md_table_code(&diff.after_metadata.os),
        md_table_code(&diff.after_metadata.arch)
    );
    let _ = writeln!(
        out,
        "| Before Snapshot | `{}` |",
        diff.before_metadata.captured_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "| After Snapshot | `{}` |\n",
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
            "> **Note:** Registry watch targets or exclusions differed between snapshots; registry diff was intersected across mutually covered targets.\n"
        );
    }

    // Summary table (preserves `| Domain | Changes |` header prefix)
    let s = &diff.summary;
    let reg_total = s.registry_keys_added + s.registry_keys_removed + s.registry_values_changed;
    let _ = writeln!(out, "## Summary\n");
    let _ = writeln!(out, "| Domain | Changes | Breakdown |");
    let _ = writeln!(out, "| --- | ---: | --- |");
    let _ = writeln!(
        out,
        "| Installed Programs | {} | +{} added · ~{} modified · -{} removed |",
        s.programs,
        diff.programs.added.len(),
        diff.programs.modified.len(),
        diff.programs.removed.len()
    );
    let _ = writeln!(
        out,
        "| Windows Services | {} | +{} added · ~{} modified · -{} removed |",
        s.services,
        diff.services.added.len(),
        diff.services.modified.len(),
        diff.services.removed.len()
    );
    let _ = writeln!(
        out,
        "| Scheduled Tasks | {} | +{} added · ~{} modified · -{} removed |",
        s.scheduled_tasks,
        diff.scheduled_tasks.added.len(),
        diff.scheduled_tasks.modified.len(),
        diff.scheduled_tasks.removed.len()
    );
    let _ = writeln!(
        out,
        "| Startup Entries | {} | +{} added · ~{} modified · -{} removed |",
        s.startup_entries,
        diff.startup_entries.added.len(),
        diff.startup_entries.modified.len(),
        diff.startup_entries.removed.len()
    );
    let _ = writeln!(
        out,
        "| Registry | {} | +{} keys · -{} keys · ~{} values |",
        reg_total, s.registry_keys_added, s.registry_keys_removed, s.registry_values_changed
    );
    let _ = writeln!(
        out,
        "| Environment & PATH | {} | {} machine · {} user |",
        s.env_changes,
        diff.env.machine.total_changes(),
        diff.env.user.total_changes()
    );
    let hosts_breakdown = match &diff.hosts {
        Some(h) => format!(
            "+{} added · ~{} modified · -{} removed",
            h.added_mappings.len(),
            h.modified_mappings.len(),
            h.removed_mappings.len()
        ),
        None => "no changes".to_string(),
    };
    let _ = writeln!(
        out,
        "| Hosts File | {} | {hosts_breakdown} |",
        s.hosts_changes
    );
    let folders_added: usize = diff.folders.iter().map(|f| f.added.len()).sum();
    let folders_modified: usize = diff.folders.iter().map(|f| f.modified.len()).sum();
    let folders_removed: usize = diff.folders.iter().map(|f| f.removed.len()).sum();
    let _ = writeln!(
        out,
        "| Top-Level Folders | {} | +{} added · ~{} modified · -{} removed |",
        s.folder_changes, folders_added, folders_modified, folders_removed
    );
    let _ = writeln!(
        out,
        "| **Total Changes** | **{}** | {} non-fatal warning(s) |\n",
        s.total_changes,
        diff.before_warnings.len() + diff.after_warnings.len()
    );

    if !s.has_changes() && !options.show_empty_sections {
        let _ = writeln!(out, "_No system changes detected._\n");
        write_warnings_md(&mut out, diff);
        return out;
    }

    // 1. Installed Programs
    if !diff.programs.is_empty() || options.show_empty_sections {
        let _ = writeln!(
            out,
            "## Installed Programs ({})\n",
            diff.programs.total_changes()
        );
        if diff.programs.is_empty() {
            let _ = writeln!(out, "_No changes._\n");
        } else {
            let _ = writeln!(out, "| Change | Program | Scope | Details |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for prog in &diff.programs.added {
                let mut details = Vec::new();
                if let Some(pub_name) = prog.publisher.as_deref() {
                    details.push(format!("Publisher: {}", md_escape_text(pub_name)));
                }
                if let Some(loc) = prog.install_location.as_deref() {
                    details.push(format!("Path: {}", md_table_code(loc)));
                }
                let detail_str = if details.is_empty() {
                    "—".to_string()
                } else {
                    details.join(" · ")
                };
                let _ = writeln!(
                    out,
                    "| **Added** | {} | `{}` | {detail_str} |",
                    md_table_code(&prog.display_label()),
                    prog.scope.as_str()
                );
            }
            for prog in &diff.programs.removed {
                let mut details = Vec::new();
                if let Some(pub_name) = prog.publisher.as_deref() {
                    details.push(format!("Publisher: {}", md_escape_text(pub_name)));
                }
                if let Some(loc) = prog.install_location.as_deref() {
                    details.push(format!("Path: {}", md_table_code(loc)));
                }
                let detail_str = if details.is_empty() {
                    "—".to_string()
                } else {
                    details.join(" · ")
                };
                let _ = writeln!(
                    out,
                    "| **Removed** | {} | `{}` | {detail_str} |",
                    md_table_code(&prog.display_label()),
                    prog.scope.as_str()
                );
            }
            for item in &diff.programs.modified {
                let mut details = Vec::new();
                if item.before.display_version != item.after.display_version {
                    details.push(format!(
                        "version {} -> {}",
                        md_table_code(item.before.display_version.as_deref().unwrap_or("none")),
                        md_table_code(item.after.display_version.as_deref().unwrap_or("none"))
                    ));
                }
                if item.before.install_location != item.after.install_location {
                    details.push(format!(
                        "location {} -> {}",
                        md_table_code(item.before.install_location.as_deref().unwrap_or("none")),
                        md_table_code(item.after.install_location.as_deref().unwrap_or("none"))
                    ));
                }
                if item.before.publisher != item.after.publisher {
                    details.push(format!(
                        "publisher {} -> {}",
                        md_table_code(item.before.publisher.as_deref().unwrap_or("none")),
                        md_table_code(item.after.publisher.as_deref().unwrap_or("none"))
                    ));
                }
                if details.is_empty() {
                    details.push("metadata changed".to_string());
                }
                let _ = writeln!(
                    out,
                    "| **Modified** | {} | `{}` | {} |",
                    md_table_code(&item.after.display_name),
                    item.after.scope.as_str(),
                    details.join(" · ")
                );
            }
            let _ = writeln!(out);
        }
    }

    // 2. Windows Services
    if !diff.services.is_empty() || options.show_empty_sections {
        let _ = writeln!(
            out,
            "## Windows Services ({})\n",
            diff.services.total_changes()
        );
        if diff.services.is_empty() {
            let _ = writeln!(out, "_No changes._\n");
        } else {
            let _ = writeln!(out, "| Change | Service | Type / Start | Details |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for svc in &diff.services.added {
                let mut details = Vec::new();
                if let Some(bin) = svc.binary_path.as_deref() {
                    details.push(md_table_code(bin));
                }
                if let Some(dll) = svc.service_dll.as_deref() {
                    details.push(format!("ServiceDll: {}", md_table_code(dll)));
                }
                if let Some(fail) = svc.failure_command.as_deref() {
                    details.push(format!("FailureCommand: {}", md_table_code(fail)));
                }
                let detail_str = if details.is_empty() {
                    "—".to_string()
                } else {
                    details.join(" · ")
                };
                let _ = writeln!(
                    out,
                    "| **Added** | {} | {} / {} | {detail_str} |",
                    md_table_code(&svc.name),
                    md_table_code(&svc.start_type.label()),
                    md_table_code(&svc.kind.label())
                );
            }
            for svc in &diff.services.removed {
                let bin = svc
                    .binary_path
                    .as_deref()
                    .map_or_else(|| "—".to_string(), md_table_code);
                let _ = writeln!(
                    out,
                    "| **Removed** | {} | {} / {} | {bin} |",
                    md_table_code(&svc.name),
                    md_table_code(&svc.start_type.label()),
                    md_table_code(&svc.kind.label())
                );
            }
            for item in &diff.services.modified {
                let mut details = Vec::new();
                if item.before.start_type != item.after.start_type {
                    details.push(format!(
                        "start {} -> {}",
                        md_table_code(&item.before.start_type.label()),
                        md_table_code(&item.after.start_type.label())
                    ));
                }
                if item.before.binary_path != item.after.binary_path {
                    details.push(format!(
                        "binary {} -> {}",
                        md_table_code(item.before.binary_path.as_deref().unwrap_or("none")),
                        md_table_code(item.after.binary_path.as_deref().unwrap_or("none"))
                    ));
                }
                if item.before.service_dll != item.after.service_dll {
                    details.push(format!(
                        "ServiceDll {} -> {}",
                        md_table_code(item.before.service_dll.as_deref().unwrap_or("none")),
                        md_table_code(item.after.service_dll.as_deref().unwrap_or("none"))
                    ));
                }
                if item.before.failure_command != item.after.failure_command {
                    details.push(format!(
                        "FailureCommand {} -> {}",
                        md_table_code(item.before.failure_command.as_deref().unwrap_or("none")),
                        md_table_code(item.after.failure_command.as_deref().unwrap_or("none"))
                    ));
                }
                if item.before.account != item.after.account {
                    details.push(format!(
                        "account {} -> {}",
                        md_table_code(item.before.account.as_deref().unwrap_or("none")),
                        md_table_code(item.after.account.as_deref().unwrap_or("none"))
                    ));
                }
                if item.before.state != item.after.state {
                    details.push(format!(
                        "state `{}` -> `{}`",
                        item.before.state.map_or("Unknown", |st| st.label()),
                        item.after.state.map_or("Unknown", |st| st.label())
                    ));
                }
                if details.is_empty() {
                    details.push(format!(
                        "start {} -> {}",
                        md_table_code(&item.before.start_type.label()),
                        md_table_code(&item.after.start_type.label())
                    ));
                }
                let _ = writeln!(
                    out,
                    "| **Modified** | {} | {} / {} | {} |",
                    md_table_code(&item.after.name),
                    md_table_code(&item.after.start_type.label()),
                    md_table_code(&item.after.kind.label()),
                    details.join(" · ")
                );
            }
            let _ = writeln!(out);
        }
    }

    // 3. Scheduled Tasks
    if !diff.scheduled_tasks.is_empty() || options.show_empty_sections {
        let _ = writeln!(
            out,
            "## Scheduled Tasks ({})\n",
            diff.scheduled_tasks.total_changes()
        );
        if diff.scheduled_tasks.is_empty() {
            let _ = writeln!(out, "_No changes._\n");
        } else {
            let _ = writeln!(
                out,
                "| Change | Task Path | Status / Triggers | Actions / Details |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for task in &diff.scheduled_tasks.added {
                let triggers = if task.triggers.is_empty() {
                    "—".to_string()
                } else {
                    task.triggers
                        .iter()
                        .map(|t| md_table_code(t))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let _ = writeln!(
                    out,
                    "| **Added** | {} | enabled: `{}` · {} | {} |",
                    md_table_code(&task.path),
                    task.enabled,
                    triggers,
                    md_table_code(&task.actions_summary())
                );
            }
            for task in &diff.scheduled_tasks.removed {
                let _ = writeln!(
                    out,
                    "| **Removed** | {} | enabled: `{}` | {} |",
                    md_table_code(&task.path),
                    task.enabled,
                    md_table_code(&task.actions_summary())
                );
            }
            for item in &diff.scheduled_tasks.modified {
                let mut details = Vec::new();
                if item.before.enabled != item.after.enabled {
                    details.push(format!(
                        "enabled `{}` -> `{}`",
                        item.before.enabled, item.after.enabled
                    ));
                }
                if item.before.actions != item.after.actions {
                    details.push(format!(
                        "actions {} -> {}",
                        md_table_code(&item.before.actions_summary()),
                        md_table_code(&item.after.actions_summary())
                    ));
                }
                if item.before.triggers != item.after.triggers {
                    let b = item.before.triggers.join(", ");
                    let a = item.after.triggers.join(", ");
                    details.push(format!(
                        "triggers {} -> {}",
                        md_table_code(&b),
                        md_table_code(&a)
                    ));
                }
                if details.is_empty() {
                    details.push(format!(
                        "actions: {}",
                        md_table_code(&item.after.actions_summary())
                    ));
                }
                let _ = writeln!(
                    out,
                    "| **Modified** | {} | enabled: `{}` | {} |",
                    md_table_code(&item.after.path),
                    item.after.enabled,
                    details.join(" · ")
                );
            }
            let _ = writeln!(out);
        }
    }

    // 4. Startup Entries
    if !diff.startup_entries.is_empty() || options.show_empty_sections {
        let _ = writeln!(
            out,
            "## Startup Entries ({})\n",
            diff.startup_entries.total_changes()
        );
        if diff.startup_entries.is_empty() {
            let _ = writeln!(out, "_No changes._\n");
        } else {
            let _ = writeln!(out, "| Change | Name | Scope / Kind | Command & Location |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for entry in &diff.startup_entries.added {
                let _ = writeln!(
                    out,
                    "| **Added** | {} | `{}` / `{}` | {} ({}) |",
                    md_table_code(&entry.name),
                    entry.scope.as_str(),
                    entry.kind.as_str(),
                    md_table_code(&entry.command),
                    md_table_code(&entry.location)
                );
            }
            for entry in &diff.startup_entries.removed {
                let _ = writeln!(
                    out,
                    "| **Removed** | {} | `{}` / `{}` | {} ({}) |",
                    md_table_code(&entry.name),
                    entry.scope.as_str(),
                    entry.kind.as_str(),
                    md_table_code(&entry.command),
                    md_table_code(&entry.location)
                );
            }
            for item in &diff.startup_entries.modified {
                let _ = writeln!(
                    out,
                    "| **Modified** | {} | `{}` / `{}` | {} -> {} ({}) |",
                    md_table_code(&item.after.name),
                    item.after.scope.as_str(),
                    item.after.kind.as_str(),
                    md_table_code(&item.before.command),
                    md_table_code(&item.after.command),
                    md_table_code(&item.after.location)
                );
            }
            let _ = writeln!(out);
        }
    }

    // 5. Registry Changes
    if !diff.registry.is_empty() || options.show_empty_sections {
        let _ = writeln!(
            out,
            "## Registry Changes ({})\n",
            diff.registry.total_changes()
        );
        if diff.registry.is_empty() {
            let _ = writeln!(out, "_No changes._\n");
        }
        for key in &diff.registry.added_keys {
            let _ = writeln!(out, "### `+` {}\n", md_code(&key.path));
            if key.values.is_empty() {
                let _ = writeln!(out, "_Empty key created._\n");
            } else {
                let _ = writeln!(out, "| Op | Value | Type | Data |");
                let _ = writeln!(out, "| --- | --- | --- | --- |");
                for (name, val) in &key.values {
                    let dn = if name.is_empty() { "(Default)" } else { name };
                    let _ = writeln!(
                        out,
                        "| `+` | {} | {} | {} |",
                        md_table_code(dn),
                        md_table_code(&val.type_name()),
                        md_table_code(&crate::report::sanitized_reg_preview(val))
                    );
                }
                let _ = writeln!(out);
            }
        }
        for key in &diff.registry.removed_keys {
            let _ = writeln!(out, "### `-` {}\n", md_code(&key.path));
            if key.values.is_empty() {
                let _ = writeln!(out, "_Empty key removed._\n");
            } else {
                let _ = writeln!(out, "| Op | Value | Type | Data |");
                let _ = writeln!(out, "| --- | --- | --- | --- |");
                for (name, val) in &key.values {
                    let dn = if name.is_empty() { "(Default)" } else { name };
                    let _ = writeln!(
                        out,
                        "| `-` | {} | {} | {} |",
                        md_table_code(dn),
                        md_table_code(&val.type_name()),
                        md_table_code(&crate::report::sanitized_reg_preview(val))
                    );
                }
                let _ = writeln!(out);
            }
        }
        for key_mod in &diff.registry.modified_keys {
            let _ = writeln!(out, "### `~` {}\n", md_code(&key_mod.path));
            let _ = writeln!(out, "| Op | Value | Type | Data |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for change in &key_mod.value_changes {
                match change {
                    RegistryValueChange::Added { name, value } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(
                            out,
                            "| `+` | {} | {} | {} |",
                            md_table_code(dn),
                            md_table_code(&value.type_name()),
                            md_table_code(&crate::report::sanitized_reg_preview(value))
                        );
                    }
                    RegistryValueChange::Removed { name, value } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(
                            out,
                            "| `-` | {} | {} | {} |",
                            md_table_code(dn),
                            md_table_code(&value.type_name()),
                            md_table_code(&crate::report::sanitized_reg_preview(value))
                        );
                    }
                    RegistryValueChange::Modified {
                        name,
                        before,
                        after,
                    } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let type_col = if before.type_name() == after.type_name() {
                            md_table_code(&after.type_name())
                        } else {
                            format!(
                                "{} -> {}",
                                md_table_code(&before.type_name()),
                                md_table_code(&after.type_name())
                            )
                        };
                        let _ = writeln!(
                            out,
                            "| `~` | {} | {type_col} | {} -> {} |",
                            md_table_code(dn),
                            md_table_code(&crate::report::sanitized_reg_preview(before)),
                            md_table_code(&crate::report::sanitized_reg_preview(after))
                        );
                    }
                }
            }
            let _ = writeln!(out);
        }
    }

    // 6. Environment & PATH
    if !diff.env.is_empty() || options.show_empty_sections {
        let _ = writeln!(
            out,
            "## Environment & PATH ({})\n",
            diff.env.total_changes()
        );
        if diff.env.is_empty() {
            let _ = writeln!(out, "_No changes._\n");
        } else {
            let _ = writeln!(out, "| Scope | Change | Target | Value |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            write_env_scope_md(&mut out, &diff.env.machine);
            write_env_scope_md(&mut out, &diff.env.user);
            let _ = writeln!(out);
        }
    }

    // 7. Hosts File
    if diff.hosts.is_some() || options.show_empty_sections {
        let count = diff
            .hosts
            .as_ref()
            .map_or(0, crate::diff::HostsDiff::total_changes);
        let _ = writeln!(out, "## Hosts File ({count})\n");
        match &diff.hosts {
            None => {
                let _ = writeln!(out, "_No changes._\n");
            }
            Some(hosts) => {
                let _ = writeln!(out, "Path: {}\n", md_code(&hosts.path));
                let _ = writeln!(out, "| Change | Hostname | Mapping |");
                let _ = writeln!(out, "| --- | --- | --- |");
                if hosts.existed_before != hosts.exists_after {
                    let _ = writeln!(
                        out,
                        "| **Modified** | _File existence_ | `{}` -> `{}` |",
                        hosts.existed_before, hosts.exists_after
                    );
                }
                for m in &hosts.added_mappings {
                    let _ = writeln!(
                        out,
                        "| **Added** | {} | {} |",
                        md_table_code(&m.hostname),
                        md_table_code(&m.ip)
                    );
                }
                for m in &hosts.removed_mappings {
                    let _ = writeln!(
                        out,
                        "| **Removed** | {} | {} |",
                        md_table_code(&m.hostname),
                        md_table_code(&m.ip)
                    );
                }
                for m in &hosts.modified_mappings {
                    let _ = writeln!(
                        out,
                        "| **Modified** | {} | {} -> {} |",
                        md_table_code(&m.hostname),
                        md_table_code(&m.before_ip),
                        md_table_code(&m.after_ip)
                    );
                }
                if hosts.added_mappings.is_empty()
                    && hosts.removed_mappings.is_empty()
                    && hosts.modified_mappings.is_empty()
                    && hosts.raw_changed
                {
                    let _ = writeln!(
                        out,
                        "| **Modified** | _Raw content / comments_ | +{} / -{} lines |",
                        hosts.added_raw_lines.len(),
                        hosts.removed_raw_lines.len()
                    );
                }
                let _ = writeln!(out);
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
        let _ = writeln!(out, "## Top-Level Folders ({count})\n");
        if diff.folders.is_empty() {
            let _ = writeln!(out, "_No changes._\n");
        } else {
            let _ = writeln!(out, "| Folder | Change | Entry | Kind |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for folder in &diff.folders {
                let folder_cell = format!(
                    "{} ({})",
                    md_escape_text(&folder.label),
                    md_table_code(&folder.root_path)
                );
                for entry in &folder.added {
                    let _ = writeln!(
                        out,
                        "| {folder_cell} | **Added** | {} | `{}` |",
                        md_table_code(&entry.name),
                        entry.kind.as_str()
                    );
                }
                for entry in &folder.removed {
                    let _ = writeln!(
                        out,
                        "| {folder_cell} | **Removed** | {} | `{}` |",
                        md_table_code(&entry.name),
                        entry.kind.as_str()
                    );
                }
                for item in &folder.modified {
                    let _ = writeln!(
                        out,
                        "| {folder_cell} | **Modified** | {} | `{}` -> `{}` |",
                        md_table_code(&item.after.name),
                        item.before.kind.as_str(),
                        item.after.kind.as_str()
                    );
                }
            }
            let _ = writeln!(out);
        }
    }

    write_warnings_md(&mut out, diff);

    out
}

fn write_warnings_md(out: &mut String, diff: &SnapshotDiff) {
    let total_warnings = diff.before_warnings.len() + diff.after_warnings.len();
    if total_warnings > 0 {
        let _ = writeln!(out, "## Collector Warnings ({total_warnings})\n");
        let _ = writeln!(out, "| Scope | Target | Notice |");
        let _ = writeln!(out, "| --- | --- | --- |");
        for w in diff
            .before_warnings
            .iter()
            .chain(diff.after_warnings.iter())
        {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} |",
                w.scope.as_str(),
                md_table_code(&w.target),
                md_escape_text(&w.message)
            );
        }
        let _ = writeln!(out);
    }
}

fn write_env_scope_md(out: &mut String, scope_diff: &EnvScopeDiff) {
    if scope_diff.is_empty() {
        return;
    }
    let scope = scope_diff.scope.as_str();
    if !scope_diff.path.is_empty() {
        for entry in &scope_diff.path.added {
            let _ = writeln!(
                out,
                "| `{scope}` | **PATH +** | `PATH` | {} |",
                md_table_code(entry)
            );
        }
        for entry in &scope_diff.path.removed {
            let _ = writeln!(
                out,
                "| `{scope}` | **PATH -** | `PATH` | {} |",
                md_table_code(entry)
            );
        }
        if scope_diff.path.reordered_or_reformatted {
            let _ = writeln!(
                out,
                "| `{scope}` | **PATH ~** | `PATH` | _entries reordered or reformatted_ |"
            );
        }
    }
    for var in &scope_diff.added {
        let _ = writeln!(
            out,
            "| `{scope}` | **Added** | {} | {} |",
            md_table_code(&var.name),
            md_table_code(&var.value)
        );
    }
    for var in &scope_diff.removed {
        let _ = writeln!(
            out,
            "| `{scope}` | **Removed** | {} | {} |",
            md_table_code(&var.name),
            md_table_code(&var.value)
        );
    }
    for item in &scope_diff.modified {
        let _ = writeln!(
            out,
            "| `{scope}` | **Modified** | {} | {} -> {} |",
            md_table_code(&item.after.name),
            md_table_code(&item.before.value),
            md_table_code(&item.after.value)
        );
    }
}

/// Sanitizes untrusted text and escapes Markdown/HTML metacharacters for safe prose or table cells.
pub fn md_escape_text(input: &str) -> String {
    let clean = sanitize_untrusted(input);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '!' | '|' | '~' => {
                out.push('\\');
                out.push(ch);
            }
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// Formats arbitrary untrusted text as a GFM-safe inline code span by stripping ANSI/`BiDi`/control
/// sequences, flattening newlines, and selecting a backtick fence strictly longer than any
/// contiguous backtick run in `input`. Empty results render as `_(empty)_` so an unclosed ` `` `
/// `CommonMark` fence is never emitted.
pub fn md_code(input: &str) -> String {
    wrap_code_span(&sanitize_untrusted(input))
}

/// Formats arbitrary untrusted text as a GFM-table-safe inline code span.
///
/// Per GFM spec section 4.10 (Tables), unescaped `|` characters split table cells even inside
/// inline code spans; this helper guarantees every `|` is preceded by an odd run of backslashes
/// (`2k + 1` for `k` preceding backslashes) prior to backtick fencing so inputs such as
/// `C:\dir\|forged`, `\\|`, and `\\\|` can never break out of a table cell.
pub fn md_table_code(input: &str) -> String {
    let clean = sanitize_untrusted(input);
    let pipe_escaped = escape_gfm_table_pipes(&clean);
    wrap_code_span(&pipe_escaped)
}

fn escape_gfm_table_pipes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pending_backslashes = 0usize;
    for ch in s.chars() {
        if ch == '\\' {
            pending_backslashes += 1;
        } else if ch == '|' {
            for _ in 0..=(pending_backslashes * 2) {
                out.push('\\');
            }
            out.push('|');
            pending_backslashes = 0;
        } else {
            for _ in 0..pending_backslashes {
                out.push('\\');
            }
            pending_backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..pending_backslashes {
        out.push('\\');
    }
    out
}

fn wrap_code_span(sanitized: &str) -> String {
    if sanitized.is_empty() {
        // CommonMark §6.1 parses ` `` ` as an unclosed 2-backtick opener, not an empty code span;
        // emit a non-backtick placeholder so subsequent backtick spans on the same line cannot break out.
        return "_(empty)_".to_string();
    }
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in sanitized.chars() {
        if ch == '`' {
            cur_run += 1;
            max_run = max_run.max(cur_run);
        } else {
            cur_run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if sanitized.starts_with('`')
        || sanitized.ends_with('`')
        || (sanitized.starts_with(' ') && sanitized.ends_with(' '))
    {
        format!("{fence} {sanitized} {fence}")
    } else {
        format!("{fence}{sanitized}{fence}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{DiffOptions, compute_diff};
    use crate::model::{EntryScope, EnvVar, Snapshot};

    #[test]
    fn escapes_backticks_and_newlines_in_markdown_code_spans() {
        assert_eq!(md_code(""), "_(empty)_");
        assert_eq!(md_code("\u{202E}\x1b[31m"), "_(empty)_");
        assert_eq!(md_code("plain"), "`plain`");
        assert_eq!(md_code("a`b"), "``a`b``");
        assert_eq!(md_code("`leading`"), "`` `leading` ``");
        assert_eq!(md_code("a```b\r\n## Fake"), "````a```b ## Fake````");
        assert_eq!(md_table_code("a|b"), r"`a\|b`");
        assert_eq!(md_table_code(r"C:\dir\|forged"), r"`C:\dir\\\|forged`");
        assert_eq!(md_table_code(r"C:\dir\\|forged"), r"`C:\dir\\\\\|forged`");
        assert_eq!(
            md_table_code(r"C:\dir\\\|forged"),
            r"`C:\dir\\\\\\\|forged`"
        );
        assert_eq!(
            md_table_code(r"C:\Program Files\App"),
            r"`C:\Program Files\App`"
        );

        let before = Snapshot::default();
        let mut after = Snapshot::default();
        after.env.user.insert(
            "EVIL".to_string(),
            EnvVar {
                name: "EVIL".to_string(),
                value: "ok`\n## Injected Heading\n[link](https://evil.example)".to_string(),
                expandable: false,
                scope: EntryScope::User,
            },
        );

        let mut diff = compute_diff(&before, &after, DiffOptions::default());
        diff.installer_command = Some("setup.exe --arg=\"`\n# Hack\"".to_string());
        let md = render_markdown_report(&diff, RenderOptions::default());
        assert!(!md.contains("\n## Injected Heading"));
        assert!(!md.contains("\n# Hack"));
        assert!(md.contains("``ok` ## Injected Heading [link](https://evil.example)``"));
    }
}
