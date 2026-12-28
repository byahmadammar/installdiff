use std::fmt::Write as _;

use crate::config::registry_provenance_matches;
use crate::diff::{EnvScopeDiff, RegistryValueChange, SnapshotDiff};
use crate::report::RenderOptions;

/// Renders a polished GitHub-Flavored Markdown diff report.
pub fn render_markdown_report(diff: &SnapshotDiff, options: RenderOptions) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# InstallDiff Report\n");

    if let Some(cmd) = &diff.installer_command {
        let _ = writeln!(out, "- **Installer Command:** {}", md_code(cmd));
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
        "- **Host:** {} ({}/{})",
        md_code(&diff.after_metadata.hostname),
        md_code(&diff.after_metadata.os),
        md_code(&diff.after_metadata.arch)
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
        write_warnings_md(&mut out, diff);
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
                "- **Added:** {} (`{}`){}",
                md_code(&prog.display_label()),
                prog.scope.as_str(),
                prog.install_location
                    .as_deref()
                    .map(|l| format!(" — {}", md_code(l)))
                    .unwrap_or_default()
            );
        }
        for prog in &diff.programs.removed {
            let _ = writeln!(
                out,
                "- **Removed:** {} (`{}`)",
                md_code(&prog.display_label()),
                prog.scope.as_str()
            );
        }
        for item in &diff.programs.modified {
            let _ = writeln!(
                out,
                "- **Modified:** {} (`{}`): version {} -> {}",
                md_code(&item.after.display_name),
                item.after.scope.as_str(),
                md_code(item.before.display_version.as_deref().unwrap_or("none")),
                md_code(item.after.display_version.as_deref().unwrap_or("none"))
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
            let dll = svc
                .service_dll
                .as_deref()
                .map(|d| format!(" (ServiceDll: {})", md_code(d)))
                .unwrap_or_default();
            let fail_cmd = svc
                .failure_command
                .as_deref()
                .map(|c| format!(" (FailureCommand: {})", md_code(c)))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "- **Added:** {} ({}, {}){}{}{}",
                md_code(&svc.name),
                md_code(&svc.start_type.label()),
                md_code(&svc.kind.label()),
                svc.binary_path
                    .as_deref()
                    .map(|b| format!(" — {}", md_code(b)))
                    .unwrap_or_default(),
                dll,
                fail_cmd
            );
        }
        for svc in &diff.services.removed {
            let _ = writeln!(out, "- **Removed:** {}", md_code(&svc.name));
        }
        for item in &diff.services.modified {
            let mut details = Vec::new();
            if item.before.start_type != item.after.start_type {
                details.push(format!(
                    "start {} -> {}",
                    md_code(&item.before.start_type.label()),
                    md_code(&item.after.start_type.label())
                ));
            }
            if item.before.binary_path != item.after.binary_path {
                details.push(format!(
                    "binary {} -> {}",
                    md_code(item.before.binary_path.as_deref().unwrap_or("none")),
                    md_code(item.after.binary_path.as_deref().unwrap_or("none"))
                ));
            }
            if item.before.service_dll != item.after.service_dll {
                details.push(format!(
                    "ServiceDll {} -> {}",
                    md_code(item.before.service_dll.as_deref().unwrap_or("none")),
                    md_code(item.after.service_dll.as_deref().unwrap_or("none"))
                ));
            }
            if item.before.failure_command != item.after.failure_command {
                details.push(format!(
                    "FailureCommand {} -> {}",
                    md_code(item.before.failure_command.as_deref().unwrap_or("none")),
                    md_code(item.after.failure_command.as_deref().unwrap_or("none"))
                ));
            }
            if details.is_empty() {
                details.push(format!(
                    "start {} -> {}",
                    md_code(&item.before.start_type.label()),
                    md_code(&item.after.start_type.label())
                ));
            }
            let _ = writeln!(
                out,
                "- **Modified:** {} ({})",
                md_code(&item.after.name),
                details.join(", ")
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
                "- **Added:** {} (enabled: `{}`) -> {}",
                md_code(&task.path),
                task.enabled,
                md_code(&task.actions_summary())
            );
        }
        for task in &diff.scheduled_tasks.removed {
            let _ = writeln!(out, "- **Removed:** {}", md_code(&task.path));
        }
        for item in &diff.scheduled_tasks.modified {
            let _ = writeln!(
                out,
                "- **Modified:** {} (enabled `{}` -> `{}`, actions: {})",
                md_code(&item.after.path),
                item.before.enabled,
                item.after.enabled,
                md_code(&item.after.actions_summary())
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
                "- **Added:** {} (`{}` / `{}`) -> {}",
                md_code(&entry.name),
                entry.scope.as_str(),
                entry.kind.as_str(),
                md_code(&entry.command)
            );
        }
        for entry in &diff.startup_entries.removed {
            let _ = writeln!(
                out,
                "- **Removed:** {} ({}) -> {}",
                md_code(&entry.name),
                md_code(&entry.location),
                md_code(&entry.command)
            );
        }
        for item in &diff.startup_entries.modified {
            let _ = writeln!(
                out,
                "- **Modified:** {}: {} -> {}",
                md_code(&item.after.name),
                md_code(&item.before.command),
                md_code(&item.after.command)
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
            let _ = writeln!(out, "### `+` {}\n", md_code(&key.path));
            for (name, val) in &key.values {
                let dn = if name.is_empty() { "(Default)" } else { name };
                let _ = writeln!(
                    out,
                    "- `+` {} ({}) = {}",
                    md_code(dn),
                    md_code(&val.type_name()),
                    md_code(&val.display_preview())
                );
            }
            let _ = writeln!(out);
        }
        for key in &diff.registry.removed_keys {
            let _ = writeln!(out, "### `-` {}\n", md_code(&key.path));
            for (name, val) in &key.values {
                let dn = if name.is_empty() { "(Default)" } else { name };
                let _ = writeln!(
                    out,
                    "- `-` {} ({}) = {}",
                    md_code(dn),
                    md_code(&val.type_name()),
                    md_code(&val.display_preview())
                );
            }
            let _ = writeln!(out);
        }
        for key_mod in &diff.registry.modified_keys {
            let _ = writeln!(out, "### `~` {}\n", md_code(&key_mod.path));
            for change in &key_mod.value_changes {
                match change {
                    RegistryValueChange::Added { name, value } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(
                            out,
                            "- `+` {} ({}) = {}",
                            md_code(dn),
                            md_code(&value.type_name()),
                            md_code(&value.display_preview())
                        );
                    }
                    RegistryValueChange::Removed { name, value } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(
                            out,
                            "- `-` {} ({}) = {}",
                            md_code(dn),
                            md_code(&value.type_name()),
                            md_code(&value.display_preview())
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
                            "- `~` {}: {} ({}) -> {} ({})",
                            md_code(dn),
                            md_code(&before.display_preview()),
                            md_code(&before.type_name()),
                            md_code(&after.display_preview()),
                            md_code(&after.type_name())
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
                let _ = writeln!(out, "Path: {}\n", md_code(&hosts.path));
                for m in &hosts.added_mappings {
                    let _ = writeln!(
                        out,
                        "- **Added:** {} -> {}",
                        md_code(&m.hostname),
                        md_code(&m.ip)
                    );
                }
                for m in &hosts.removed_mappings {
                    let _ = writeln!(
                        out,
                        "- **Removed:** {} -> {}",
                        md_code(&m.hostname),
                        md_code(&m.ip)
                    );
                }
                for m in &hosts.modified_mappings {
                    let _ = writeln!(
                        out,
                        "- **Modified:** {}: {} -> {}",
                        md_code(&m.hostname),
                        md_code(&m.before_ip),
                        md_code(&m.after_ip)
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
            let _ = writeln!(
                out,
                "### {} ({})\n",
                md_plain(&folder.label),
                md_code(&folder.root_path)
            );
            for entry in &folder.added {
                let _ = writeln!(
                    out,
                    "- `+` {} (`{}`)",
                    md_code(&entry.name),
                    entry.kind.as_str()
                );
            }
            for entry in &folder.removed {
                let _ = writeln!(
                    out,
                    "- `-` {} (`{}`)",
                    md_code(&entry.name),
                    entry.kind.as_str()
                );
            }
            for item in &folder.modified {
                let _ = writeln!(
                    out,
                    "- `~` {} (`{}` -> `{}`)",
                    md_code(&item.after.name),
                    item.before.kind.as_str(),
                    item.after.kind.as_str()
                );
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
        for w in diff
            .before_warnings
            .iter()
            .chain(diff.after_warnings.iter())
        {
            let _ = writeln!(
                out,
                "- `[{}]` {}: {}",
                w.scope.as_str(),
                md_code(&w.target),
                md_plain(&w.message)
            );
        }
        let _ = writeln!(out);
    }
}

fn write_env_scope_md(out: &mut String, scope_diff: &EnvScopeDiff) {
    if scope_diff.is_empty() {
        return;
    }
    let _ = writeln!(out, "### {} Environment\n", scope_diff.scope.as_str());
    if !scope_diff.path.is_empty() {
        for entry in &scope_diff.path.added {
            let _ = writeln!(out, "- **PATH +** {}", md_code(entry));
        }
        for entry in &scope_diff.path.removed {
            let _ = writeln!(out, "- **PATH -** {}", md_code(entry));
        }
        if scope_diff.path.reordered_or_reformatted {
            let _ = writeln!(out, "- **PATH ~** entries reordered or reformatted");
        }
    }
    for var in &scope_diff.added {
        let _ = writeln!(
            out,
            "- **Added:** {} = {}",
            md_code(&var.name),
            md_code(&var.value)
        );
    }
    for var in &scope_diff.removed {
        let _ = writeln!(
            out,
            "- **Removed:** {} = {}",
            md_code(&var.name),
            md_code(&var.value)
        );
    }
    for item in &scope_diff.modified {
        let _ = writeln!(
            out,
            "- **Modified:** {}: {} -> {}",
            md_code(&item.after.name),
            md_code(&item.before.value),
            md_code(&item.after.value)
        );
    }
    let _ = writeln!(out);
}

fn md_plain(input: &str) -> String {
    input.replace("\r\n", " ").replace(['\r', '\n', '\0'], " ")
}

/// Formats arbitrary untrusted text as a GFM-safe inline code span by flattening newlines and
/// selecting a backtick fence strictly longer than any contiguous backtick run in `input`.
pub fn md_code(input: &str) -> String {
    let sanitized = md_plain(input);
    if sanitized.is_empty() {
        return "``".to_string();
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
        assert_eq!(md_code("plain"), "`plain`");
        assert_eq!(md_code("a`b"), "``a`b``");
        assert_eq!(md_code("`leading`"), "`` `leading` ``");
        assert_eq!(md_code("a```b\r\n## Fake"), "````a```b ## Fake````");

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
