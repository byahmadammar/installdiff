use std::fmt::Write as _;

use crate::diff::{EnvScopeDiff, RegistryValueChange, SnapshotDiff};
use crate::report::RenderOptions;

/// Renders a polished GitHub-Flavored Markdown diff report.
pub fn render_markdown_report(diff: &SnapshotDiff, options: RenderOptions) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# InstallDiff Report\n");

    if let Some(cmd) = &diff.installer_command {
        let _ = writeln!(out, "- **Installer Command:** `{cmd}`");
    }
    if let Some(code) = diff.installer_exit_code {
        let _ = writeln!(out, "- **Exit Code:** `{code}`");
    }
    if let Some(ms) = diff.installer_duration_ms {
        let secs = ms / 1000;
        let hundredths = (ms % 1000) / 10;
        let _ = writeln!(out, "- **Duration:** `{secs}.{hundredths:02}s`");
    }
    let _ = writeln!(
        out,
        "- **Host:** `{}` (`{}/{}`)",
        diff.after_metadata.hostname, diff.after_metadata.os, diff.after_metadata.arch
    );
    let _ = writeln!(
        out,
        "- **Before Snapshot:** `{}`",
        diff.before_metadata.captured_at.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "- **After Snapshot:** `{}`\n",
        diff.after_metadata.captured_at.to_rfc3339()
    );

    let s = &diff.summary;
    let _ = writeln!(out, "## Summary\n");
    let _ = writeln!(out, "| Domain | Changes |");
    let _ = writeln!(out, "| --- | ---: |");
    let _ = writeln!(out, "| Installed Programs | {} |", s.programs);
    let _ = writeln!(out, "| Windows Services | {} |", s.services);
    let _ = writeln!(out, "| Scheduled Tasks | {} |", s.scheduled_tasks);
    let _ = writeln!(out, "| Startup Entries | {} |", s.startup_entries);
    let _ = writeln!(
        out,
        "| Registry | +{} keys / -{} keys / ~{} values |",
        s.registry_keys_added, s.registry_keys_removed, s.registry_values_changed
    );
    let _ = writeln!(out, "| Environment & PATH | {} |", s.env_changes);
    let _ = writeln!(out, "| Hosts File | {} |", s.hosts_changes);
    let _ = writeln!(out, "| Top-Level Folders | {} |", s.folder_changes);
    let _ = writeln!(out, "| **Total Changes** | **{}** |\n", s.total_changes);

    if !s.has_changes() && !options.show_empty_sections {
        let _ = writeln!(out, "_No system changes detected._\n");
        return out;
    }

    // 1. Programs
    if !diff.programs.is_empty() || options.show_empty_sections {
        let _ = writeln!(
            out,
            "## Installed Programs ({})\n",
            diff.programs.total_changes()
        );
        if diff.programs.is_empty() {
            let _ = writeln!(out, "_No changes._\n");
        }
        for prog in &diff.programs.added {
            let _ = writeln!(
                out,
                "- **Added:** `{}` (`{}`){}",
                prog.display_label(),
                prog.scope.as_str(),
                prog.install_location
                    .as_deref()
                    .map(|l| format!(" — `{l}`"))
                    .unwrap_or_default()
            );
        }
        for prog in &diff.programs.removed {
            let _ = writeln!(
                out,
                "- **Removed:** `{}` (`{}`)",
                prog.display_label(),
                prog.scope.as_str()
            );
        }
        for item in &diff.programs.modified {
            let _ = writeln!(
                out,
                "- **Modified:** `{}` (`{}`): version `{}` -> `{}`",
                item.after.display_name,
                item.after.scope.as_str(),
                item.before.display_version.as_deref().unwrap_or("none"),
                item.after.display_version.as_deref().unwrap_or("none")
            );
        }
        let _ = writeln!(out);
    }

    // 2. Services
    if !diff.services.is_empty() || options.show_empty_sections {
        let _ = writeln!(
            out,
            "## Windows Services ({})\n",
            diff.services.total_changes()
        );
        if diff.services.is_empty() {
            let _ = writeln!(out, "_No changes._\n");
        }
        for svc in &diff.services.added {
            let _ = writeln!(
                out,
                "- **Added:** `{}` (`{}`, `{}`){}",
                svc.name,
                svc.start_type.label(),
                svc.kind.label(),
                svc.binary_path
                    .as_deref()
                    .map(|b| format!(" — `{b}`"))
                    .unwrap_or_default()
            );
        }
        for svc in &diff.services.removed {
            let _ = writeln!(out, "- **Removed:** `{}`", svc.name);
        }
        for item in &diff.services.modified {
            let _ = writeln!(
                out,
                "- **Modified:** `{}` (start `{}` -> `{}`)",
                item.after.name,
                item.before.start_type.label(),
                item.after.start_type.label()
            );
        }
        let _ = writeln!(out);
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
        }
        for task in &diff.scheduled_tasks.added {
            let _ = writeln!(
                out,
                "- **Added:** `{}` (enabled: `{}`) -> `{}`",
                task.path,
                task.enabled,
                task.actions_summary()
            );
        }
        for task in &diff.scheduled_tasks.removed {
            let _ = writeln!(out, "- **Removed:** `{}`", task.path);
        }
        for item in &diff.scheduled_tasks.modified {
            let _ = writeln!(
                out,
                "- **Modified:** `{}` (enabled `{}` -> `{}`, actions: `{}`)",
                item.after.path,
                item.before.enabled,
                item.after.enabled,
                item.after.actions_summary()
            );
        }
        let _ = writeln!(out);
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
        }
        for entry in &diff.startup_entries.added {
            let _ = writeln!(
                out,
                "- **Added:** `{}` (`{}` / `{}`) -> `{}`",
                entry.name,
                entry.scope.as_str(),
                entry.kind.as_str(),
                entry.command
            );
        }
        for entry in &diff.startup_entries.removed {
            let _ = writeln!(
                out,
                "- **Removed:** `{}` (`{}`) -> `{}`",
                entry.name, entry.location, entry.command
            );
        }
        for item in &diff.startup_entries.modified {
            let _ = writeln!(
                out,
                "- **Modified:** `{}`: `{}` -> `{}`",
                item.after.name, item.before.command, item.after.command
            );
        }
        let _ = writeln!(out);
    }

    // 5. Registry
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
            let _ = writeln!(out, "### `+` `{}`\n", key.path);
            for (name, val) in &key.values {
                let dn = if name.is_empty() { "(Default)" } else { name };
                let _ = writeln!(
                    out,
                    "- `+` `{dn}` (`{}`) = `{}`",
                    val.type_name(),
                    val.display_preview()
                );
            }
            let _ = writeln!(out);
        }
        for key in &diff.registry.removed_keys {
            let _ = writeln!(out, "### `-` `{}`\n", key.path);
            for (name, val) in &key.values {
                let dn = if name.is_empty() { "(Default)" } else { name };
                let _ = writeln!(
                    out,
                    "- `-` `{dn}` (`{}`) = `{}`",
                    val.type_name(),
                    val.display_preview()
                );
            }
            let _ = writeln!(out);
        }
        for key_mod in &diff.registry.modified_keys {
            let _ = writeln!(out, "### `~` `{}`\n", key_mod.path);
            for change in &key_mod.value_changes {
                match change {
                    RegistryValueChange::Added { name, value } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(
                            out,
                            "- `+` `{dn}` (`{}`) = `{}`",
                            value.type_name(),
                            value.display_preview()
                        );
                    }
                    RegistryValueChange::Removed { name, value } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(
                            out,
                            "- `-` `{dn}` (`{}`) = `{}`",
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
                        let _ = writeln!(
                            out,
                            "- `~` `{dn}`: `{}` (`{}`) -> `{}` (`{}`)",
                            before.display_preview(),
                            before.type_name(),
                            after.display_preview(),
                            after.type_name()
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
            write_env_scope_md(&mut out, &diff.env.machine);
            write_env_scope_md(&mut out, &diff.env.user);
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
                let _ = writeln!(out, "Path: `{}`\n", hosts.path);
                for m in &hosts.added_mappings {
                    let _ = writeln!(out, "- **Added:** `{}` -> `{}`", m.hostname, m.ip);
                }
                for m in &hosts.removed_mappings {
                    let _ = writeln!(out, "- **Removed:** `{}` -> `{}`", m.hostname, m.ip);
                }
                for m in &hosts.modified_mappings {
                    let _ = writeln!(
                        out,
                        "- **Modified:** `{}`: `{}` -> `{}`",
                        m.hostname, m.before_ip, m.after_ip
                    );
                }
                if hosts.added_mappings.is_empty()
                    && hosts.removed_mappings.is_empty()
                    && hosts.modified_mappings.is_empty()
                    && hosts.raw_changed
                {
                    let _ = writeln!(
                        out,
                        "- **Raw content changed:** +{} / -{} lines",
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
        }
        for folder in &diff.folders {
            let _ = writeln!(out, "### {} (`{}`)\n", folder.label, folder.root_path);
            for entry in &folder.added {
                let _ = writeln!(out, "- `+` `{}` (`{}`)", entry.name, entry.kind.as_str());
            }
            for entry in &folder.removed {
                let _ = writeln!(out, "- `-` `{}` (`{}`)", entry.name, entry.kind.as_str());
            }
            for item in &folder.modified {
                let _ = writeln!(
                    out,
                    "- `~` `{}` (`{}` -> `{}`)",
                    item.after.name,
                    item.before.kind.as_str(),
                    item.after.kind.as_str()
                );
            }
            let _ = writeln!(out);
        }
    }

    let total_warnings = diff.before_warnings.len() + diff.after_warnings.len();
    if total_warnings > 0 {
        let _ = writeln!(out, "## Collector Warnings ({total_warnings})\n");
        for w in diff
            .before_warnings
            .iter()
            .chain(diff.after_warnings.iter())
        {
            let _ = writeln!(
                out,
                "- `[{}]` `{}`: {}",
                w.scope.as_str(),
                w.target,
                w.message
            );
        }
        let _ = writeln!(out);
    }

    out
}

fn write_env_scope_md(out: &mut String, scope_diff: &EnvScopeDiff) {
    if scope_diff.is_empty() {
        return;
    }
    let _ = writeln!(out, "### {} Environment\n", scope_diff.scope.as_str());
    if !scope_diff.path.is_empty() {
        for entry in &scope_diff.path.added {
            let _ = writeln!(out, "- **PATH +** `{entry}`");
        }
        for entry in &scope_diff.path.removed {
            let _ = writeln!(out, "- **PATH -** `{entry}`");
        }
        if scope_diff.path.reordered_or_reformatted {
            let _ = writeln!(out, "- **PATH ~** entries reordered or reformatted");
        }
    }
    for var in &scope_diff.added {
        let _ = writeln!(out, "- **Added:** `{}` = `{}`", var.name, var.value);
    }
    for var in &scope_diff.removed {
        let _ = writeln!(out, "- **Removed:** `{}` = `{}`", var.name, var.value);
    }
    for item in &scope_diff.modified {
        let _ = writeln!(
            out,
            "- **Modified:** `{}`: `{}` -> `{}`",
            item.after.name, item.before.value, item.after.value
        );
    }
    let _ = writeln!(out);
}
