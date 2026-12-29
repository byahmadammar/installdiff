//! Offline zero-JavaScript Aegis Native Light/Dark HTML diff report renderer.
//!
//! Guarantees:
//! - Strict CSP (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`)
//! - Zero `<script>`, zero inline `on*` handlers, zero external CDNs or network fonts
//! - Pure-CSS `Auto | Light | Dark` theme switcher and `All | Added | Modified | Removed` filter
//! - `@media print` clean white print stylesheet and `tabular-nums` alignment
//! - Full BiDi/ANSI/C0/C1 sanitization + strict HTML entity escaping on every untrusted field

use std::fmt::Write as _;

use crate::config::registry_provenance_matches;
use crate::diff::{EnvScopeDiff, RegistryValueChange, SnapshotDiff};
use crate::report::RenderOptions;
use crate::sanitize::sanitize_untrusted;

/// Strict Content-Security-Policy embedded in every generated HTML report.
pub const HTML_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:;";

/// Renders a standalone, offline, zero-JS Aegis Native HTML diff report.
pub fn render_html_report(diff: &SnapshotDiff, options: RenderOptions) -> String {
    let mut out = String::with_capacity(24 * 1024);

    let host = esc(&diff.after_metadata.hostname);
    let os = esc(&diff.after_metadata.os);
    let arch = esc(&diff.after_metadata.arch);
    let before_ts = esc(&diff.before_metadata.captured_at.to_rfc3339());
    let after_ts = esc(&diff.after_metadata.captured_at.to_rfc3339());
    let version = env!("CARGO_PKG_VERSION");

    let counts = compute_op_totals(diff);
    let total_warnings = diff.before_warnings.len() + diff.after_warnings.len();

    let _ = writeln!(out, "<!doctype html>");
    let _ = writeln!(out, "<html lang=\"en\">");
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        out,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        out,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"{HTML_CSP}\">"
    );
    let _ = writeln!(out, "<title>InstallDiff Report — {host}</title>");
    let _ = writeln!(out, "<style>{AEGIS_CSS}</style>");
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body>");

    // Pure-CSS theme radio inputs (must precede `.app` for `~` sibling combinator)
    let _ = writeln!(
        out,
        "<input class=\"sr-radio\" type=\"radio\" name=\"theme\" id=\"theme-auto\" checked>"
    );
    let _ = writeln!(
        out,
        "<input class=\"sr-radio\" type=\"radio\" name=\"theme\" id=\"theme-light\">"
    );
    let _ = writeln!(
        out,
        "<input class=\"sr-radio\" type=\"radio\" name=\"theme\" id=\"theme-dark\">"
    );

    // Pure-CSS operation filter radio inputs
    let _ = writeln!(
        out,
        "<input class=\"sr-radio\" type=\"radio\" name=\"opfilter\" id=\"filter-all\" checked>"
    );
    let _ = writeln!(
        out,
        "<input class=\"sr-radio\" type=\"radio\" name=\"opfilter\" id=\"filter-added\">"
    );
    let _ = writeln!(
        out,
        "<input class=\"sr-radio\" type=\"radio\" name=\"opfilter\" id=\"filter-modified\">"
    );
    let _ = writeln!(
        out,
        "<input class=\"sr-radio\" type=\"radio\" name=\"opfilter\" id=\"filter-removed\">"
    );

    let _ = writeln!(out, "<div class=\"app\">");
    let _ = writeln!(out, "<div class=\"container\">");

    // Top Header Bar
    let _ = writeln!(out, "<header class=\"topbar\">");
    let _ = writeln!(out, "  <div class=\"brand\">");
    let _ = writeln!(
        out,
        "    <div class=\"brand-mark\" aria-hidden=\"true\">{BRAND_SVG}</div>"
    );
    let _ = writeln!(out, "    <div>");
    let _ = writeln!(
        out,
        "      <div class=\"brand-title\"><h1>InstallDiff</h1><span class=\"ver-pill\">v{version}</span></div>"
    );
    let _ = writeln!(
        out,
        "      <p class=\"brand-sub\">Windows Installer Footprint &amp; Registry Audit Report</p>"
    );
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </div>");

    let _ = writeln!(
        out,
        "  <div class=\"theme-switch\" role=\"group\" aria-label=\"Theme\">"
    );
    let _ = writeln!(out, "    <label for=\"theme-auto\">Auto</label>");
    let _ = writeln!(out, "    <label for=\"theme-light\">Light</label>");
    let _ = writeln!(out, "    <label for=\"theme-dark\">Dark</label>");
    let _ = writeln!(out, "  </div>");

    let _ = writeln!(out, "  <div class=\"topbar-meta\">");
    let _ = writeln!(
        out,
        "    <div class=\"meta-line\"><span class=\"muted\">Generated</span> <span class=\"mono num\">{after_ts}</span></div>"
    );
    let _ = writeln!(
        out,
        "    <div class=\"readonly-pill\"><span class=\"dot\"></span>OFFLINE · ZERO-JS REPORT</div>"
    );
    let _ = writeln!(out, "  </div>");
    let _ = writeln!(out, "</header>");

    // Provenance / Metadata Card
    let _ = writeln!(out, "<section class=\"card meta-card\">");
    let _ = writeln!(out, "  <div class=\"meta-grid\">");
    let _ = writeln!(
        out,
        "    <div class=\"meta-item\"><span class=\"meta-k\">Host</span><span class=\"meta-v mono\"><bdi>{host}</bdi></span></div>"
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta-item\"><span class=\"meta-k\">Platform</span><span class=\"meta-v mono\"><bdi>{os} ({arch})</bdi></span></div>"
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta-item\"><span class=\"meta-k\">Before</span><span class=\"meta-v mono num\">{before_ts}</span></div>"
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta-item\"><span class=\"meta-k\">After</span><span class=\"meta-v mono num\">{after_ts}</span></div>"
    );
    if let Some(code) = diff.installer_exit_code {
        let (cls, note) = match code {
            0 => ("badge-added", "success"),
            3010 => ("badge-modified", "reboot required"),
            1641 => ("badge-modified", "reboot initiated"),
            _ => ("badge-removed", "non-zero"),
        };
        let _ = writeln!(
            out,
            "    <div class=\"meta-item\"><span class=\"meta-k\">Exit Code</span><span class=\"meta-v\"><span class=\"badge {cls} num\">{code} · {note}</span></span></div>"
        );
    }
    if let Some(ms) = diff.installer_duration_ms {
        let secs = ms / 1000;
        let hundredths = (ms % 1000) / 10;
        let _ = writeln!(
            out,
            "    <div class=\"meta-item\"><span class=\"meta-k\">Duration</span><span class=\"meta-v mono num\">{secs}.{hundredths:02}s</span></div>"
        );
    }
    let _ = writeln!(out, "  </div>");

    if let Some(cmd) = &diff.installer_command {
        let safe_cmd = esc(cmd);
        let _ = writeln!(
            out,
            "  <div class=\"cmd-row\"><span class=\"meta-k\">Installer Command</span><code class=\"code-chip\"><bdi>{safe_cmd}</bdi></code></div>"
        );
    }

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
            "  <div class=\"notice-banner\">Registry watch targets or exclusions differed between snapshots; registry diff was intersected across mutually covered targets.</div>"
        );
    }
    let _ = writeln!(out, "</section>");

    // KPI Summary Grid
    let _ = writeln!(
        out,
        "<section class=\"kpi-grid\" aria-label=\"Summary Metrics\">"
    );
    write_kpi(
        &mut out,
        "Total Changes",
        &diff.summary.total_changes.to_string(),
        "kpi-accent",
        "Across 8 audited domains",
    );
    write_kpi(
        &mut out,
        "Added (+)",
        &counts.added.to_string(),
        if counts.added > 0 {
            "kpi-added"
        } else {
            "kpi-muted"
        },
        "New entries &amp; keys",
    );
    write_kpi(
        &mut out,
        "Modified (~)",
        &counts.modified.to_string(),
        if counts.modified > 0 {
            "kpi-modified"
        } else {
            "kpi-muted"
        },
        "Updated values &amp; config",
    );
    write_kpi(
        &mut out,
        "Removed (-)",
        &counts.removed.to_string(),
        if counts.removed > 0 {
            "kpi-removed"
        } else {
            "kpi-muted"
        },
        "Deleted entries &amp; keys",
    );
    let reg_summary = format!(
        "+{} / -{} / ~{}",
        diff.summary.registry_keys_added,
        diff.summary.registry_keys_removed,
        diff.summary.registry_values_changed
    );
    write_kpi(
        &mut out,
        "Registry Deltas",
        &reg_summary,
        "kpi-neutral",
        "Added keys · Removed keys · Values",
    );
    write_kpi(
        &mut out,
        "Warnings",
        &total_warnings.to_string(),
        if total_warnings > 0 {
            "kpi-modified"
        } else {
            "kpi-muted"
        },
        "Non-fatal collector notices",
    );
    let _ = writeln!(out, "</section>");

    // Domain Breakdown & Quick-Jump Card + Pure-CSS Filter Bar
    write_domain_overview(&mut out, diff, counts);

    if !diff.summary.has_changes() && !options.show_empty_sections {
        let _ = writeln!(
            out,
            "<section class=\"card empty-state\"><p>No system changes detected between the before and after snapshots.</p></section>"
        );
        write_warnings_section(&mut out, diff);
    } else {
        write_programs_section(&mut out, diff, options.show_empty_sections);
        write_services_section(&mut out, diff, options.show_empty_sections);
        write_tasks_section(&mut out, diff, options.show_empty_sections);
        write_startup_section(&mut out, diff, options.show_empty_sections);
        write_registry_section(&mut out, diff, options.show_empty_sections);
        write_env_section(&mut out, diff, options.show_empty_sections);
        write_hosts_section(&mut out, diff, options.show_empty_sections);
        write_folders_section(&mut out, diff, options.show_empty_sections);
        write_warnings_section(&mut out, diff);
    }

    let _ = writeln!(
        out,
        "<footer class=\"footer\">Generated offline by <strong>InstallDiff v{version}</strong> · Self-contained HTML · Strict CSP · Zero JavaScript</footer>"
    );
    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "</div>");
    let _ = writeln!(out, "</body>");
    let _ = writeln!(out, "</html>");

    out
}

#[derive(Clone, Copy)]
struct OpTotals {
    added: usize,
    modified: usize,
    removed: usize,
}

fn compute_op_totals(diff: &SnapshotDiff) -> OpTotals {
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

    OpTotals {
        added: diff.programs.added.len()
            + diff.services.added.len()
            + diff.scheduled_tasks.added.len()
            + diff.startup_entries.added.len()
            + diff.summary.registry_keys_added
            + env_added
            + hosts_added
            + folders_added,
        modified: diff.programs.modified.len()
            + diff.services.modified.len()
            + diff.scheduled_tasks.modified.len()
            + diff.startup_entries.modified.len()
            + diff.summary.registry_values_changed
            + env_modified
            + hosts_modified
            + folders_modified,
        removed: diff.programs.removed.len()
            + diff.services.removed.len()
            + diff.scheduled_tasks.removed.len()
            + diff.startup_entries.removed.len()
            + diff.summary.registry_keys_removed
            + env_removed
            + hosts_removed
            + folders_removed,
    }
}

fn write_kpi(out: &mut String, label: &str, value: &str, value_class: &str, caption: &str) {
    let _ = writeln!(out, "  <div class=\"kpi-card\">");
    let _ = writeln!(out, "    <div class=\"kpi-label\">{label}</div>");
    let _ = writeln!(
        out,
        "    <div class=\"kpi-value {value_class} num\">{value}</div>"
    );
    let _ = writeln!(out, "    <div class=\"kpi-cap\">{caption}</div>");
    let _ = writeln!(out, "  </div>");
}

fn write_domain_overview(out: &mut String, diff: &SnapshotDiff, counts: OpTotals) {
    let s = &diff.summary;
    let reg_total = s.registry_keys_added + s.registry_keys_removed + s.registry_values_changed;
    let domains: [(&str, &str, usize); 8] = [
        ("sec-programs", "Programs", s.programs),
        ("sec-services", "Services", s.services),
        ("sec-tasks", "Scheduled Tasks", s.scheduled_tasks),
        ("sec-startup", "Startup", s.startup_entries),
        ("sec-registry", "Registry", reg_total),
        ("sec-env", "Env & PATH", s.env_changes),
        ("sec-hosts", "Hosts", s.hosts_changes),
        ("sec-folders", "Folders", s.folder_changes),
    ];

    let _ = writeln!(out, "<section class=\"card toolbar-card\">");
    let _ = writeln!(out, "  <div class=\"toolbar-head\">");
    let _ = writeln!(
        out,
        "    <span class=\"section-kicker\">Domain Breakdown</span>"
    );
    let _ = writeln!(
        out,
        "    <div class=\"filter-bar\" role=\"group\" aria-label=\"Filter by change type\">"
    );
    let _ = writeln!(
        out,
        "      <label for=\"filter-all\">All <span class=\"num\">{}</span></label>",
        s.total_changes
    );
    let _ = writeln!(
        out,
        "      <label for=\"filter-added\"><span class=\"dot dot-added\"></span>Added <span class=\"num\">{}</span></label>",
        counts.added
    );
    let _ = writeln!(
        out,
        "      <label for=\"filter-modified\"><span class=\"dot dot-modified\"></span>Modified <span class=\"num\">{}</span></label>",
        counts.modified
    );
    let _ = writeln!(
        out,
        "      <label for=\"filter-removed\"><span class=\"dot dot-removed\"></span>Removed <span class=\"num\">{}</span></label>",
        counts.removed
    );
    let _ = writeln!(out, "    </div>");
    let _ = writeln!(out, "  </div>");
    let _ = writeln!(
        out,
        "  <nav class=\"jump-bar\" aria-label=\"Jump to domain\">"
    );
    for (id, label, count) in domains {
        if count > 0 {
            let _ = writeln!(
                out,
                "    <a class=\"jump-pill\" href=\"#{id}\"><span>{}</span><span class=\"pill-count num\">{count}</span></a>",
                esc(label)
            );
        } else {
            let _ = writeln!(
                out,
                "    <span class=\"jump-pill jump-empty\"><span>{}</span><span class=\"pill-count num\">0</span></span>",
                esc(label)
            );
        }
    }
    let _ = writeln!(out, "  </nav>");
    let _ = writeln!(out, "</section>");
}

fn write_programs_section(out: &mut String, diff: &SnapshotDiff, show_empty: bool) {
    if diff.programs.is_empty() && !show_empty {
        return;
    }
    write_section_open(
        out,
        "sec-programs",
        "Installed Programs",
        diff.programs.total_changes(),
    );
    if diff.programs.is_empty() {
        let _ = writeln!(out, "  <p class=\"empty-inline\">No changes detected.</p>");
    } else {
        let _ = writeln!(out, "  <div class=\"table-wrap\"><table>");
        let _ = writeln!(
            out,
            "    <thead><tr><th>Change</th><th>Program</th><th>Scope</th><th>Details</th></tr></thead><tbody>"
        );
        for prog in &diff.programs.added {
            let mut details = String::new();
            if let Some(p) = prog.publisher.as_deref() {
                let _ = write!(
                    details,
                    "<div class=\"sub-line\"><span class=\"k\">Publisher</span> <bdi>{}</bdi></div>",
                    esc(p)
                );
            }
            if let Some(loc) = prog.install_location.as_deref() {
                let _ = write!(
                    details,
                    "<div class=\"sub-line\"><span class=\"k\">Path</span> <code class=\"code-inline\"><bdi>{}</bdi></code></div>",
                    esc(loc)
                );
            }
            if details.is_empty() {
                details.push_str("<span class=\"muted\">—</span>");
            }
            let _ = writeln!(
                out,
                "    <tr class=\"diff-row op-added\"><td><span class=\"badge badge-added\">+ ADDED</span></td><td class=\"primary-cell\"><bdi>{}</bdi></td><td><span class=\"scope-pill\">{}</span></td><td>{details}</td></tr>",
                esc(&prog.display_label()),
                prog.scope.as_str()
            );
        }
        for prog in &diff.programs.removed {
            let mut details = String::new();
            if let Some(p) = prog.publisher.as_deref() {
                let _ = write!(
                    details,
                    "<div class=\"sub-line\"><span class=\"k\">Publisher</span> <bdi>{}</bdi></div>",
                    esc(p)
                );
            }
            if let Some(loc) = prog.install_location.as_deref() {
                let _ = write!(
                    details,
                    "<div class=\"sub-line\"><span class=\"k\">Path</span> <code class=\"code-inline\"><bdi>{}</bdi></code></div>",
                    esc(loc)
                );
            }
            if details.is_empty() {
                details.push_str("<span class=\"muted\">—</span>");
            }
            let _ = writeln!(
                out,
                "    <tr class=\"diff-row op-removed\"><td><span class=\"badge badge-removed\">- REMOVED</span></td><td class=\"primary-cell\"><bdi>{}</bdi></td><td><span class=\"scope-pill\">{}</span></td><td>{details}</td></tr>",
                esc(&prog.display_label()),
                prog.scope.as_str()
            );
        }
        for item in &diff.programs.modified {
            let mut details = String::new();
            if item.before.display_version != item.after.display_version {
                write_html_delta(
                    &mut details,
                    "version",
                    item.before.display_version.as_deref().unwrap_or("(none)"),
                    item.after.display_version.as_deref().unwrap_or("(none)"),
                );
            }
            if item.before.install_location != item.after.install_location {
                write_html_delta(
                    &mut details,
                    "location",
                    item.before.install_location.as_deref().unwrap_or("(none)"),
                    item.after.install_location.as_deref().unwrap_or("(none)"),
                );
            }
            if item.before.publisher != item.after.publisher {
                write_html_delta(
                    &mut details,
                    "publisher",
                    item.before.publisher.as_deref().unwrap_or("(none)"),
                    item.after.publisher.as_deref().unwrap_or("(none)"),
                );
            }
            if details.is_empty() {
                details.push_str("<span class=\"muted\">metadata updated</span>");
            }
            let _ = writeln!(
                out,
                "    <tr class=\"diff-row op-modified\"><td><span class=\"badge badge-modified\">~ MODIFIED</span></td><td class=\"primary-cell\"><bdi>{}</bdi></td><td><span class=\"scope-pill\">{}</span></td><td>{details}</td></tr>",
                esc(&item.after.display_name),
                item.after.scope.as_str()
            );
        }
        let _ = writeln!(out, "    </tbody></table></div>");
    }
    let _ = writeln!(out, "</section>");
}

fn write_services_section(out: &mut String, diff: &SnapshotDiff, show_empty: bool) {
    if diff.services.is_empty() && !show_empty {
        return;
    }
    write_section_open(
        out,
        "sec-services",
        "Windows Services",
        diff.services.total_changes(),
    );
    if diff.services.is_empty() {
        let _ = writeln!(out, "  <p class=\"empty-inline\">No changes detected.</p>");
    } else {
        let _ = writeln!(out, "  <div class=\"table-wrap\"><table>");
        let _ = writeln!(
            out,
            "    <thead><tr><th>Change</th><th>Service</th><th>Start / Type</th><th>Binary &amp; Configuration</th></tr></thead><tbody>"
        );
        for svc in &diff.services.added {
            write_service_row(out, "op-added", "badge-added", "+ ADDED", svc);
        }
        for svc in &diff.services.removed {
            write_service_row(out, "op-removed", "badge-removed", "- REMOVED", svc);
        }
        for item in &diff.services.modified {
            let mut details = String::new();
            if item.before.start_type != item.after.start_type {
                write_html_delta(
                    &mut details,
                    "start",
                    &item.before.start_type.label(),
                    &item.after.start_type.label(),
                );
            }
            if item.before.binary_path != item.after.binary_path {
                write_html_delta(
                    &mut details,
                    "binary",
                    item.before.binary_path.as_deref().unwrap_or("(none)"),
                    item.after.binary_path.as_deref().unwrap_or("(none)"),
                );
            }
            if item.before.service_dll != item.after.service_dll {
                write_html_delta(
                    &mut details,
                    "ServiceDll",
                    item.before.service_dll.as_deref().unwrap_or("(none)"),
                    item.after.service_dll.as_deref().unwrap_or("(none)"),
                );
            }
            if item.before.failure_command != item.after.failure_command {
                write_html_delta(
                    &mut details,
                    "FailureCmd",
                    item.before.failure_command.as_deref().unwrap_or("(none)"),
                    item.after.failure_command.as_deref().unwrap_or("(none)"),
                );
            }
            if item.before.account != item.after.account {
                write_html_delta(
                    &mut details,
                    "account",
                    item.before.account.as_deref().unwrap_or("(none)"),
                    item.after.account.as_deref().unwrap_or("(none)"),
                );
            }
            if item.before.state != item.after.state {
                write_html_delta(
                    &mut details,
                    "state",
                    item.before.state.map_or("Unknown", |st| st.label()),
                    item.after.state.map_or("Unknown", |st| st.label()),
                );
            }
            let display = item
                .after
                .display_name
                .as_deref()
                .map(|d| format!("<div class=\"sub-muted\"><bdi>{}</bdi></div>", esc(d)))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "    <tr class=\"diff-row op-modified\"><td><span class=\"badge badge-modified\">~ MODIFIED</span></td><td class=\"primary-cell\"><bdi>{}</bdi>{display}</td><td><span class=\"scope-pill\">{}</span><div class=\"sub-muted\">{}</div></td><td>{details}</td></tr>",
                esc(&item.after.name),
                esc(&item.after.start_type.label()),
                esc(&item.after.kind.label())
            );
        }
        let _ = writeln!(out, "    </tbody></table></div>");
    }
    let _ = writeln!(out, "</section>");
}

fn write_service_row(
    out: &mut String,
    op_cls: &str,
    badge_cls: &str,
    badge_txt: &str,
    svc: &crate::model::WindowsService,
) {
    let display = svc
        .display_name
        .as_deref()
        .map(|d| format!("<div class=\"sub-muted\"><bdi>{}</bdi></div>", esc(d)))
        .unwrap_or_default();
    let mut details = String::new();
    if let Some(bin) = svc.binary_path.as_deref() {
        let _ = write!(
            details,
            "<div class=\"sub-line\"><code class=\"code-chip\"><bdi>{}</bdi></code></div>",
            esc(bin)
        );
    }
    if let Some(dll) = svc.service_dll.as_deref() {
        let _ = write!(
            details,
            "<div class=\"sub-line\"><span class=\"k\">ServiceDll</span> <code class=\"code-inline\"><bdi>{}</bdi></code></div>",
            esc(dll)
        );
    }
    if let Some(fail) = svc.failure_command.as_deref() {
        let _ = write!(
            details,
            "<div class=\"sub-line\"><span class=\"k\">FailureCmd</span> <code class=\"code-inline\"><bdi>{}</bdi></code></div>",
            esc(fail)
        );
    }
    if details.is_empty() {
        details.push_str("<span class=\"muted\">—</span>");
    }
    let _ = writeln!(
        out,
        "    <tr class=\"diff-row {op_cls}\"><td><span class=\"badge {badge_cls}\">{badge_txt}</span></td><td class=\"primary-cell\"><bdi>{}</bdi>{display}</td><td><span class=\"scope-pill\">{}</span><div class=\"sub-muted\">{}</div></td><td>{details}</td></tr>",
        esc(&svc.name),
        esc(&svc.start_type.label()),
        esc(&svc.kind.label())
    );
}

fn write_tasks_section(out: &mut String, diff: &SnapshotDiff, show_empty: bool) {
    if diff.scheduled_tasks.is_empty() && !show_empty {
        return;
    }
    write_section_open(
        out,
        "sec-tasks",
        "Scheduled Tasks",
        diff.scheduled_tasks.total_changes(),
    );
    if diff.scheduled_tasks.is_empty() {
        let _ = writeln!(out, "  <p class=\"empty-inline\">No changes detected.</p>");
    } else {
        let _ = writeln!(out, "  <div class=\"table-wrap\"><table>");
        let _ = writeln!(
            out,
            "    <thead><tr><th>Change</th><th>Task Path</th><th>State / Triggers</th><th>Actions &amp; Changes</th></tr></thead><tbody>"
        );
        for task in &diff.scheduled_tasks.added {
            let triggers = if task.triggers.is_empty() {
                "—".to_string()
            } else {
                task.triggers
                    .iter()
                    .map(|t| esc(t))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let state = if task.enabled { "enabled" } else { "disabled" };
            let _ = writeln!(
                out,
                "    <tr class=\"diff-row op-added\"><td><span class=\"badge badge-added\">+ ADDED</span></td><td class=\"primary-cell mono\"><bdi>{}</bdi></td><td><span class=\"scope-pill\">{state}</span><div class=\"sub-muted\"><bdi>{triggers}</bdi></div></td><td><code class=\"code-chip\"><bdi>{}</bdi></code></td></tr>",
                esc(&task.path),
                esc(&task.actions_summary())
            );
        }
        for task in &diff.scheduled_tasks.removed {
            let state = if task.enabled { "enabled" } else { "disabled" };
            let _ = writeln!(
                out,
                "    <tr class=\"diff-row op-removed\"><td><span class=\"badge badge-removed\">- REMOVED</span></td><td class=\"primary-cell mono\"><bdi>{}</bdi></td><td><span class=\"scope-pill\">{state}</span></td><td><code class=\"code-chip\"><bdi>{}</bdi></code></td></tr>",
                esc(&task.path),
                esc(&task.actions_summary())
            );
        }
        for item in &diff.scheduled_tasks.modified {
            let mut details = String::new();
            if item.before.enabled != item.after.enabled {
                write_html_delta(
                    &mut details,
                    "enabled",
                    if item.before.enabled { "true" } else { "false" },
                    if item.after.enabled { "true" } else { "false" },
                );
            }
            if item.before.actions != item.after.actions {
                write_html_delta(
                    &mut details,
                    "actions",
                    &item.before.actions_summary(),
                    &item.after.actions_summary(),
                );
            }
            if item.before.triggers != item.after.triggers {
                write_html_delta(
                    &mut details,
                    "triggers",
                    &item.before.triggers.join(", "),
                    &item.after.triggers.join(", "),
                );
            }
            let state = if item.after.enabled {
                "enabled"
            } else {
                "disabled"
            };
            let _ = writeln!(
                out,
                "    <tr class=\"diff-row op-modified\"><td><span class=\"badge badge-modified\">~ MODIFIED</span></td><td class=\"primary-cell mono\"><bdi>{}</bdi></td><td><span class=\"scope-pill\">{state}</span></td><td>{details}</td></tr>",
                esc(&item.after.path)
            );
        }
        let _ = writeln!(out, "    </tbody></table></div>");
    }
    let _ = writeln!(out, "</section>");
}

fn write_startup_section(out: &mut String, diff: &SnapshotDiff, show_empty: bool) {
    if diff.startup_entries.is_empty() && !show_empty {
        return;
    }
    write_section_open(
        out,
        "sec-startup",
        "Startup Entries",
        diff.startup_entries.total_changes(),
    );
    if diff.startup_entries.is_empty() {
        let _ = writeln!(out, "  <p class=\"empty-inline\">No changes detected.</p>");
    } else {
        let _ = writeln!(out, "  <div class=\"table-wrap\"><table>");
        let _ = writeln!(
            out,
            "    <thead><tr><th>Change</th><th>Entry &amp; Location</th><th>Scope / Kind</th><th>Command</th></tr></thead><tbody>"
        );
        for entry in &diff.startup_entries.added {
            let _ = writeln!(
                out,
                "    <tr class=\"diff-row op-added\"><td><span class=\"badge badge-added\">+ ADDED</span></td><td><div class=\"primary-cell\"><bdi>{}</bdi></div><div class=\"sub-muted mono\"><bdi>{}</bdi></div></td><td><span class=\"scope-pill\">{} · {}</span></td><td><code class=\"code-chip\"><bdi>{}</bdi></code></td></tr>",
                esc(&entry.name),
                esc(&entry.location),
                entry.scope.as_str(),
                entry.kind.as_str(),
                esc(&entry.command)
            );
        }
        for entry in &diff.startup_entries.removed {
            let _ = writeln!(
                out,
                "    <tr class=\"diff-row op-removed\"><td><span class=\"badge badge-removed\">- REMOVED</span></td><td><div class=\"primary-cell\"><bdi>{}</bdi></div><div class=\"sub-muted mono\"><bdi>{}</bdi></div></td><td><span class=\"scope-pill\">{} · {}</span></td><td><code class=\"code-chip\"><bdi>{}</bdi></code></td></tr>",
                esc(&entry.name),
                esc(&entry.location),
                entry.scope.as_str(),
                entry.kind.as_str(),
                esc(&entry.command)
            );
        }
        for item in &diff.startup_entries.modified {
            let mut delta = String::new();
            write_html_delta(&mut delta, "cmd", &item.before.command, &item.after.command);
            let _ = writeln!(
                out,
                "    <tr class=\"diff-row op-modified\"><td><span class=\"badge badge-modified\">~ MODIFIED</span></td><td><div class=\"primary-cell\"><bdi>{}</bdi></div><div class=\"sub-muted mono\"><bdi>{}</bdi></div></td><td><span class=\"scope-pill\">{} · {}</span></td><td>{delta}</td></tr>",
                esc(&item.after.name),
                esc(&item.after.location),
                item.after.scope.as_str(),
                item.after.kind.as_str()
            );
        }
        let _ = writeln!(out, "    </tbody></table></div>");
    }
    let _ = writeln!(out, "</section>");
}

fn write_registry_section(out: &mut String, diff: &SnapshotDiff, show_empty: bool) {
    if diff.registry.is_empty() && !show_empty {
        return;
    }
    write_section_open(
        out,
        "sec-registry",
        "Registry Changes",
        diff.registry.total_changes(),
    );
    if diff.registry.is_empty() {
        let _ = writeln!(out, "  <p class=\"empty-inline\">No changes detected.</p>");
    } else {
        for key in &diff.registry.added_keys {
            let _ = writeln!(out, "  <div class=\"reg-key diff-row op-added\">");
            let _ = writeln!(
                out,
                "    <div class=\"reg-key-head\"><span class=\"badge badge-added\">+ KEY</span><code class=\"reg-path\"><bdi>{}</bdi></code><span class=\"muted num\">{} value(s)</span></div>",
                esc(&key.path),
                key.values.len()
            );
            if !key.values.is_empty() {
                let _ = writeln!(out, "    <div class=\"table-wrap\"><table>");
                let _ = writeln!(
                    out,
                    "      <thead><tr><th>Op</th><th>Value Name</th><th>Type</th><th>Data</th></tr></thead><tbody>"
                );
                for (name, val) in &key.values {
                    let dn = if name.is_empty() { "(Default)" } else { name };
                    let _ = writeln!(
                        out,
                        "      <tr><td><span class=\"sigil sigil-added\">+</span></td><td class=\"mono\"><bdi>{}</bdi></td><td><span class=\"scope-pill mono\">{}</span></td><td><code class=\"code-inline\"><bdi>{}</bdi></code></td></tr>",
                        esc(dn),
                        esc(&val.type_name()),
                        esc(&crate::report::sanitized_reg_preview(val))
                    );
                }
                let _ = writeln!(out, "      </tbody></table></div>");
            }
            let _ = writeln!(out, "  </div>");
        }
        for key in &diff.registry.removed_keys {
            let _ = writeln!(out, "  <div class=\"reg-key diff-row op-removed\">");
            let _ = writeln!(
                out,
                "    <div class=\"reg-key-head\"><span class=\"badge badge-removed\">- KEY</span><code class=\"reg-path\"><bdi>{}</bdi></code><span class=\"muted num\">{} value(s)</span></div>",
                esc(&key.path),
                key.values.len()
            );
            if !key.values.is_empty() {
                let _ = writeln!(out, "    <div class=\"table-wrap\"><table>");
                let _ = writeln!(
                    out,
                    "      <thead><tr><th>Op</th><th>Value Name</th><th>Type</th><th>Data</th></tr></thead><tbody>"
                );
                for (name, val) in &key.values {
                    let dn = if name.is_empty() { "(Default)" } else { name };
                    let _ = writeln!(
                        out,
                        "      <tr><td><span class=\"sigil sigil-removed\">-</span></td><td class=\"mono\"><bdi>{}</bdi></td><td><span class=\"scope-pill mono\">{}</span></td><td><code class=\"code-inline\"><bdi>{}</bdi></code></td></tr>",
                        esc(dn),
                        esc(&val.type_name()),
                        esc(&crate::report::sanitized_reg_preview(val))
                    );
                }
                let _ = writeln!(out, "      </tbody></table></div>");
            }
            let _ = writeln!(out, "  </div>");
        }
        for key_mod in &diff.registry.modified_keys {
            let _ = writeln!(out, "  <div class=\"reg-key diff-row op-modified\">");
            let _ = writeln!(
                out,
                "    <div class=\"reg-key-head\"><span class=\"badge badge-modified\">~ KEY</span><code class=\"reg-path\"><bdi>{}</bdi></code><span class=\"muted num\">{} value change(s)</span></div>",
                esc(&key_mod.path),
                key_mod.value_changes.len()
            );
            let _ = writeln!(out, "    <div class=\"table-wrap\"><table>");
            let _ = writeln!(
                out,
                "      <thead><tr><th>Op</th><th>Value Name</th><th>Type</th><th>Data / Delta</th></tr></thead><tbody>"
            );
            for change in &key_mod.value_changes {
                match change {
                    RegistryValueChange::Added { name, value } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(
                            out,
                            "      <tr><td><span class=\"sigil sigil-added\">+</span></td><td class=\"mono\"><bdi>{}</bdi></td><td><span class=\"scope-pill mono\">{}</span></td><td><code class=\"code-inline\"><bdi>{}</bdi></code></td></tr>",
                            esc(dn),
                            esc(&value.type_name()),
                            esc(&crate::report::sanitized_reg_preview(value))
                        );
                    }
                    RegistryValueChange::Removed { name, value } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let _ = writeln!(
                            out,
                            "      <tr><td><span class=\"sigil sigil-removed\">-</span></td><td class=\"mono\"><bdi>{}</bdi></td><td><span class=\"scope-pill mono\">{}</span></td><td><code class=\"code-inline\"><bdi>{}</bdi></code></td></tr>",
                            esc(dn),
                            esc(&value.type_name()),
                            esc(&crate::report::sanitized_reg_preview(value))
                        );
                    }
                    RegistryValueChange::Modified {
                        name,
                        before,
                        after,
                    } => {
                        let dn = if name.is_empty() { "(Default)" } else { name };
                        let mut delta = String::new();
                        write_html_delta(
                            &mut delta,
                            "val",
                            &crate::report::sanitized_reg_preview(before),
                            &crate::report::sanitized_reg_preview(after),
                        );
                        let type_label = if before.type_name() == after.type_name() {
                            format!(
                                "<span class=\"scope-pill mono\">{}</span>",
                                esc(&after.type_name())
                            )
                        } else {
                            format!(
                                "<span class=\"scope-pill mono\">{} -&gt; {}</span>",
                                esc(&before.type_name()),
                                esc(&after.type_name())
                            )
                        };
                        let _ = writeln!(
                            out,
                            "      <tr><td><span class=\"sigil sigil-modified\">~</span></td><td class=\"mono\"><bdi>{}</bdi></td><td>{type_label}</td><td>{delta}</td></tr>",
                            esc(dn)
                        );
                    }
                }
            }
            let _ = writeln!(out, "      </tbody></table></div>");
            let _ = writeln!(out, "  </div>");
        }
    }
    let _ = writeln!(out, "</section>");
}

fn write_env_section(out: &mut String, diff: &SnapshotDiff, show_empty: bool) {
    if diff.env.is_empty() && !show_empty {
        return;
    }
    write_section_open(
        out,
        "sec-env",
        "Environment & PATH",
        diff.env.total_changes(),
    );
    if diff.env.is_empty() {
        let _ = writeln!(out, "  <p class=\"empty-inline\">No changes detected.</p>");
    } else {
        let _ = writeln!(out, "  <div class=\"table-wrap\"><table>");
        let _ = writeln!(
            out,
            "    <thead><tr><th>Change</th><th>Scope</th><th>Variable</th><th>Value / Delta</th></tr></thead><tbody>"
        );
        write_env_scope_rows(out, &diff.env.machine);
        write_env_scope_rows(out, &diff.env.user);
        let _ = writeln!(out, "    </tbody></table></div>");
    }
    let _ = writeln!(out, "</section>");
}

fn write_env_scope_rows(out: &mut String, scope_diff: &EnvScopeDiff) {
    if scope_diff.is_empty() {
        return;
    }
    let scope = scope_diff.scope.as_str();
    for entry in &scope_diff.path.added {
        let _ = writeln!(
            out,
            "    <tr class=\"diff-row op-added\"><td><span class=\"badge badge-added\">+ PATH</span></td><td><span class=\"scope-pill\">{scope}</span></td><td class=\"mono\">PATH</td><td><code class=\"code-inline\"><bdi>{}</bdi></code></td></tr>",
            esc(entry)
        );
    }
    for entry in &scope_diff.path.removed {
        let _ = writeln!(
            out,
            "    <tr class=\"diff-row op-removed\"><td><span class=\"badge badge-removed\">- PATH</span></td><td><span class=\"scope-pill\">{scope}</span></td><td class=\"mono\">PATH</td><td><code class=\"code-inline\"><bdi>{}</bdi></code></td></tr>",
            esc(entry)
        );
    }
    if scope_diff.path.reordered_or_reformatted {
        let _ = writeln!(
            out,
            "    <tr class=\"diff-row op-modified\"><td><span class=\"badge badge-modified\">~ PATH</span></td><td><span class=\"scope-pill\">{scope}</span></td><td class=\"mono\">PATH</td><td class=\"muted\">PATH entries reordered or reformatted</td></tr>"
        );
    }
    for var in &scope_diff.added {
        let _ = writeln!(
            out,
            "    <tr class=\"diff-row op-added\"><td><span class=\"badge badge-added\">+ ADDED</span></td><td><span class=\"scope-pill\">{scope}</span></td><td class=\"mono\"><bdi>{}</bdi></td><td><code class=\"code-inline\"><bdi>{}</bdi></code></td></tr>",
            esc(&var.name),
            esc(&var.value)
        );
    }
    for var in &scope_diff.removed {
        let _ = writeln!(
            out,
            "    <tr class=\"diff-row op-removed\"><td><span class=\"badge badge-removed\">- REMOVED</span></td><td><span class=\"scope-pill\">{scope}</span></td><td class=\"mono\"><bdi>{}</bdi></td><td><code class=\"code-inline\"><bdi>{}</bdi></code></td></tr>",
            esc(&var.name),
            esc(&var.value)
        );
    }
    for item in &scope_diff.modified {
        let mut delta = String::new();
        write_html_delta(&mut delta, "val", &item.before.value, &item.after.value);
        let _ = writeln!(
            out,
            "    <tr class=\"diff-row op-modified\"><td><span class=\"badge badge-modified\">~ MODIFIED</span></td><td><span class=\"scope-pill\">{scope}</span></td><td class=\"mono\"><bdi>{}</bdi></td><td>{delta}</td></tr>",
            esc(&item.after.name)
        );
    }
}

fn write_hosts_section(out: &mut String, diff: &SnapshotDiff, show_empty: bool) {
    if diff.hosts.is_none() && !show_empty {
        return;
    }
    let count = diff
        .hosts
        .as_ref()
        .map_or(0, crate::diff::HostsDiff::total_changes);
    write_section_open(out, "sec-hosts", "Hosts File", count);
    match &diff.hosts {
        None => {
            let _ = writeln!(out, "  <p class=\"empty-inline\">No changes detected.</p>");
        }
        Some(hosts) => {
            let _ = writeln!(
                out,
                "  <div class=\"section-subpath\"><span class=\"k\">Path</span> <code class=\"code-inline\"><bdi>{}</bdi></code></div>",
                esc(&hosts.path)
            );
            let _ = writeln!(out, "  <div class=\"table-wrap\"><table>");
            let _ = writeln!(
                out,
                "    <thead><tr><th>Change</th><th>Hostname</th><th>IP Mapping</th></tr></thead><tbody>"
            );
            if hosts.existed_before != hosts.exists_after {
                let _ = writeln!(
                    out,
                    "    <tr class=\"diff-row op-modified\"><td><span class=\"badge badge-modified\">~ MODIFIED</span></td><td>File existence</td><td class=\"mono\">{} -&gt; {}</td></tr>",
                    hosts.existed_before, hosts.exists_after
                );
            }
            for m in &hosts.added_mappings {
                let _ = writeln!(
                    out,
                    "    <tr class=\"diff-row op-added\"><td><span class=\"badge badge-added\">+ ADDED</span></td><td class=\"primary-cell mono\"><bdi>{}</bdi></td><td class=\"mono\"><bdi>{}</bdi></td></tr>",
                    esc(&m.hostname),
                    esc(&m.ip)
                );
            }
            for m in &hosts.removed_mappings {
                let _ = writeln!(
                    out,
                    "    <tr class=\"diff-row op-removed\"><td><span class=\"badge badge-removed\">- REMOVED</span></td><td class=\"primary-cell mono\"><bdi>{}</bdi></td><td class=\"mono\"><bdi>{}</bdi></td></tr>",
                    esc(&m.hostname),
                    esc(&m.ip)
                );
            }
            for m in &hosts.modified_mappings {
                let mut delta = String::new();
                write_html_delta(&mut delta, "ip", &m.before_ip, &m.after_ip);
                let _ = writeln!(
                    out,
                    "    <tr class=\"diff-row op-modified\"><td><span class=\"badge badge-modified\">~ MODIFIED</span></td><td class=\"primary-cell mono\"><bdi>{}</bdi></td><td>{delta}</td></tr>",
                    esc(&m.hostname)
                );
            }
            if hosts.added_mappings.is_empty()
                && hosts.removed_mappings.is_empty()
                && hosts.modified_mappings.is_empty()
                && hosts.raw_changed
            {
                let _ = writeln!(
                    out,
                    "    <tr class=\"diff-row op-modified\"><td><span class=\"badge badge-modified\">~ MODIFIED</span></td><td>Raw content / comments</td><td class=\"mono num\">+{} / -{} lines</td></tr>",
                    hosts.added_raw_lines.len(),
                    hosts.removed_raw_lines.len()
                );
            }
            let _ = writeln!(out, "    </tbody></table></div>");
        }
    }
    let _ = writeln!(out, "</section>");
}

fn write_folders_section(out: &mut String, diff: &SnapshotDiff, show_empty: bool) {
    if diff.folders.is_empty() && !show_empty {
        return;
    }
    let count: usize = diff
        .folders
        .iter()
        .map(crate::diff::FolderDiff::total_changes)
        .sum();
    write_section_open(out, "sec-folders", "Top-Level Folders", count);
    if diff.folders.is_empty() {
        let _ = writeln!(out, "  <p class=\"empty-inline\">No changes detected.</p>");
    } else {
        let _ = writeln!(out, "  <div class=\"table-wrap\"><table>");
        let _ = writeln!(
            out,
            "    <thead><tr><th>Change</th><th>Watched Folder</th><th>Entry</th><th>Kind / Size</th></tr></thead><tbody>"
        );
        for folder in &diff.folders {
            let folder_html = format!(
                "<div class=\"primary-cell\"><bdi>{}</bdi></div><div class=\"sub-muted mono\"><bdi>{}</bdi></div>",
                esc(&folder.label),
                esc(&folder.root_path)
            );
            for entry in &folder.added {
                let sz = entry
                    .size_bytes
                    .map(|b| format!(" · <span class=\"num\">{b} B</span>"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "    <tr class=\"diff-row op-added\"><td><span class=\"badge badge-added\">+ ADDED</span></td><td>{folder_html}</td><td class=\"primary-cell mono\"><bdi>{}</bdi></td><td><span class=\"scope-pill\">{}</span>{sz}</td></tr>",
                    esc(&entry.name),
                    entry.kind.as_str()
                );
            }
            for entry in &folder.removed {
                let sz = entry
                    .size_bytes
                    .map(|b| format!(" · <span class=\"num\">{b} B</span>"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "    <tr class=\"diff-row op-removed\"><td><span class=\"badge badge-removed\">- REMOVED</span></td><td>{folder_html}</td><td class=\"primary-cell mono\"><bdi>{}</bdi></td><td><span class=\"scope-pill\">{}</span>{sz}</td></tr>",
                    esc(&entry.name),
                    entry.kind.as_str()
                );
            }
            for item in &folder.modified {
                let mut kind_html = format!(
                    "<span class=\"scope-pill\">{} -&gt; {}</span>",
                    item.before.kind.as_str(),
                    item.after.kind.as_str()
                );
                if item.before.size_bytes != item.after.size_bytes {
                    let b = item
                        .before
                        .size_bytes
                        .map_or_else(|| "—".to_string(), |v| format!("{v} B"));
                    let a = item
                        .after
                        .size_bytes
                        .map_or_else(|| "—".to_string(), |v| format!("{v} B"));
                    let _ = write!(
                        kind_html,
                        "<div class=\"sub-muted num\">{b} -&gt; {a}</div>"
                    );
                }
                let _ = writeln!(
                    out,
                    "    <tr class=\"diff-row op-modified\"><td><span class=\"badge badge-modified\">~ MODIFIED</span></td><td>{folder_html}</td><td class=\"primary-cell mono\"><bdi>{}</bdi></td><td>{kind_html}</td></tr>",
                    esc(&item.after.name)
                );
            }
        }
        let _ = writeln!(out, "    </tbody></table></div>");
    }
    let _ = writeln!(out, "</section>");
}

fn write_warnings_section(out: &mut String, diff: &SnapshotDiff) {
    let total = diff.before_warnings.len() + diff.after_warnings.len();
    if total == 0 {
        return;
    }
    write_section_open(out, "sec-warnings", "Collector Warnings", total);
    let _ = writeln!(out, "  <div class=\"table-wrap\"><table>");
    let _ = writeln!(
        out,
        "    <thead><tr><th>Scope</th><th>Target</th><th>Notice</th></tr></thead><tbody>"
    );
    for w in diff
        .before_warnings
        .iter()
        .chain(diff.after_warnings.iter())
    {
        let _ = writeln!(
            out,
            "    <tr><td><span class=\"badge badge-modified\">{}</span></td><td class=\"mono\"><bdi>{}</bdi></td><td><bdi>{}</bdi></td></tr>",
            w.scope.as_str(),
            esc(&w.target),
            esc(&w.message)
        );
    }
    let _ = writeln!(out, "    </tbody></table></div>");
    let _ = writeln!(out, "</section>");
}

fn write_section_open(out: &mut String, id: &str, title: &str, count: usize) {
    let _ = writeln!(out, "<section class=\"card domain-card\" id=\"{id}\">");
    let _ = writeln!(
        out,
        "  <div class=\"section-head\"><h2>{}</h2><span class=\"count-pill num\">{count} change(s)</span></div>",
        esc(title)
    );
}

fn write_html_delta(out: &mut String, key: &str, before: &str, after: &str) {
    let _ = write!(
        out,
        "<div class=\"delta-row\"><span class=\"k\">{}</span><code class=\"delta-before\"><bdi>{}</bdi></code><span class=\"arrow\">&rarr;</span><code class=\"delta-after\"><bdi>{}</bdi></code></div>",
        esc(key),
        esc(before),
        esc(after)
    );
}

/// Sanitizes untrusted text (stripping BiDi/ANSI/C0/C1) and escapes HTML special characters.
pub fn esc(input: &str) -> String {
    let clean = sanitize_untrusted(input);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

const BRAND_SVG: &str = r##"<svg viewBox="0 0 32 32" width="24" height="24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M9 3h14l6 6v14l-6 6H9l-6-6V9l6-6z" stroke="currentColor" stroke-width="1.75"/><path d="M16 7v18" stroke="currentColor" stroke-width="1.5" stroke-opacity="0.45"/><path d="M8.5 16h5" stroke="#dc2626" stroke-width="2" stroke-linecap="round"/><path d="M18.5 16h5M21 13.5v5" stroke="#059669" stroke-width="2" stroke-linecap="round"/></svg>"##;

const AEGIS_CSS: &str = r#"
:root {
  --bg: #f4f6f9;
  --surface: #ffffff;
  --surface-2: #f8fafc;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;
  --text: #0f172a;
  --text-secondary: #334155;
  --muted: #64748b;
  --accent: #2563eb;
  --accent-bg: #eff6ff;
  --accent-border: #bfdbfe;
  --added: #059669;
  --added-bg: #ecfdf5;
  --added-border: #a7f3d0;
  --modified: #b45309;
  --modified-bg: #fffbeb;
  --modified-border: #fde68a;
  --removed: #dc2626;
  --removed-bg: #fef2f2;
  --removed-border: #fecaca;
  --code-bg: #f1f5f9;
  --code-border: #e2e8f0;
  --shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
}
@media (prefers-color-scheme: dark) {
  #theme-auto:checked ~ .app {
    --bg: #0b0f17;
    --surface: #111722;
    --surface-2: #161e2e;
    --border: #232d40;
    --border-strong: #334155;
    --text: #e6edf3;
    --text-secondary: #cbd5e1;
    --muted: #8b949e;
    --accent: #60a5fa;
    --accent-bg: rgba(37, 99, 235, 0.16);
    --accent-border: rgba(96, 165, 250, 0.35);
    --added: #34d399;
    --added-bg: rgba(16, 185, 129, 0.12);
    --added-border: rgba(52, 211, 153, 0.3);
    --modified: #fbbf24;
    --modified-bg: rgba(245, 158, 11, 0.12);
    --modified-border: rgba(251, 191, 36, 0.3);
    --removed: #f87171;
    --removed-bg: rgba(239, 68, 68, 0.12);
    --removed-border: rgba(248, 113, 113, 0.3);
    --code-bg: #0d131f;
    --code-border: #222d40;
    --shadow: none;
  }
}
#theme-dark:checked ~ .app {
  --bg: #0b0f17;
  --surface: #111722;
  --surface-2: #161e2e;
  --border: #232d40;
  --border-strong: #334155;
  --text: #e6edf3;
  --text-secondary: #cbd5e1;
  --muted: #8b949e;
  --accent: #60a5fa;
  --accent-bg: rgba(37, 99, 235, 0.16);
  --accent-border: rgba(96, 165, 250, 0.35);
  --added: #34d399;
  --added-bg: rgba(16, 185, 129, 0.12);
  --added-border: rgba(52, 211, 153, 0.3);
  --modified: #fbbf24;
  --modified-bg: rgba(245, 158, 11, 0.12);
  --modified-border: rgba(251, 191, 36, 0.3);
  --removed: #f87171;
  --removed-bg: rgba(239, 68, 68, 0.12);
  --removed-border: rgba(248, 113, 113, 0.3);
  --code-bg: #0d131f;
  --code-border: #222d40;
  --shadow: none;
}
#theme-light:checked ~ .app {
  --bg: #f4f6f9;
  --surface: #ffffff;
  --surface-2: #f8fafc;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;
  --text: #0f172a;
  --text-secondary: #334155;
  --muted: #64748b;
  --accent: #2563eb;
  --accent-bg: #eff6ff;
  --accent-border: #bfdbfe;
  --added: #059669;
  --added-bg: #ecfdf5;
  --added-border: #a7f3d0;
  --modified: #b45309;
  --modified-bg: #fffbeb;
  --modified-border: #fde68a;
  --removed: #dc2626;
  --removed-bg: #fef2f2;
  --removed-border: #fecaca;
  --code-bg: #f1f5f9;
  --code-border: #e2e8f0;
  --shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
}
*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, "Helvetica Neue", Arial, sans-serif;
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.sr-radio {
  position: absolute;
  opacity: 0;
  pointer-events: none;
  width: 0;
  height: 0;
}
.app {
  min-height: 100vh;
  background: var(--bg);
  color: var(--text);
  padding: 24px 20px 44px;
}
.container {
  max-width: 1180px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.num { font-variant-numeric: tabular-nums; }
.mono {
  font-family: ui-monospace, "Cascadia Code", "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace;
  font-size: 12.5px;
}
.muted { color: var(--muted); }
bdi { unicode-bidi: isolate; }

/* Header */
.topbar {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  box-shadow: var(--shadow);
}
.brand { display: flex; align-items: center; gap: 14px; }
.brand-mark {
  width: 40px;
  height: 40px;
  border-radius: 9px;
  background: var(--accent-bg);
  border: 1px solid var(--accent-border);
  color: var(--accent);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.brand-title { display: flex; align-items: center; gap: 8px; }
.brand-title h1 { margin: 0; font-size: 18px; font-weight: 700; letter-spacing: -0.015em; }
.ver-pill {
  font-size: 11px;
  font-weight: 600;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--muted);
}
.brand-sub { margin: 2px 0 0; font-size: 12.5px; color: var(--muted); }

/* Pure-CSS Theme Switcher */
.theme-switch {
  display: inline-flex;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 3px;
  gap: 2px;
}
.theme-switch label {
  cursor: pointer;
  padding: 4px 12px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 600;
  color: var(--muted);
  user-select: none;
}
#theme-auto:checked ~ .app label[for="theme-auto"],
#theme-light:checked ~ .app label[for="theme-light"],
#theme-dark:checked ~ .app label[for="theme-dark"] {
  background: var(--surface);
  color: var(--text);
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.12);
}
.topbar-meta { text-align: right; display: flex; flex-direction: column; align-items: flex-end; gap: 6px; }
.meta-line { font-size: 12px; }
.readonly-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.04em;
  padding: 3px 9px;
  border-radius: 999px;
  background: var(--added-bg);
  border: 1px solid var(--added-border);
  color: var(--added);
}
.readonly-pill .dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
}

/* Cards */
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  box-shadow: var(--shadow);
  overflow: hidden;
}
.meta-card { padding: 14px 20px; display: flex; flex-direction: column; gap: 10px; }
.meta-grid { display: flex; flex-wrap: wrap; gap: 12px 28px; }
.meta-item { display: flex; align-items: baseline; gap: 8px; }
.meta-k { font-size: 11.5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
.meta-v { font-weight: 600; color: var(--text); }
.cmd-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding-top: 8px;
  border-top: 1px solid var(--border);
  flex-wrap: wrap;
}
.notice-banner {
  padding: 9px 12px;
  border-radius: 7px;
  background: var(--modified-bg);
  border: 1px solid var(--modified-border);
  color: var(--modified);
  font-size: 12.5px;
  font-weight: 500;
}

/* KPI Grid */
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 12px;
}
@media (max-width: 960px) { .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 600px) { .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
  box-shadow: var(--shadow);
}
.kpi-label { font-size: 12px; font-weight: 600; color: var(--muted); }
.kpi-value { margin-top: 6px; font-size: 24px; font-weight: 700; letter-spacing: -0.02em; line-height: 1.15; }
.kpi-cap { margin-top: 5px; font-size: 11.5px; color: var(--muted); }
.kpi-accent { color: var(--accent); }
.kpi-added { color: var(--added); }
.kpi-modified { color: var(--modified); }
.kpi-removed { color: var(--removed); }
.kpi-neutral { color: var(--text); font-size: 18px; padding-top: 4px; }
.kpi-muted { color: var(--muted); }

/* Toolbar / Jump bar / Filter pills */
.toolbar-card { padding: 14px 20px; display: flex; flex-direction: column; gap: 12px; }
.toolbar-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.section-kicker { font-size: 12.5px; font-weight: 700; color: var(--text); }
.filter-bar { display: flex; flex-wrap: wrap; gap: 6px; }
.filter-bar label {
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  color: var(--muted);
  background: var(--surface-2);
  border: 1px solid var(--border);
  user-select: none;
}
#filter-all:checked ~ .app label[for="filter-all"],
#filter-added:checked ~ .app label[for="filter-added"],
#filter-modified:checked ~ .app label[for="filter-modified"],
#filter-removed:checked ~ .app label[for="filter-removed"] {
  background: var(--accent-bg);
  border-color: var(--accent-border);
  color: var(--accent);
}
#filter-added:checked ~ .app .diff-row:not(.op-added) { display: none; }
#filter-modified:checked ~ .app .diff-row:not(.op-modified) { display: none; }
#filter-removed:checked ~ .app .diff-row:not(.op-removed) { display: none; }

.dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
.dot-added { background: var(--added); }
.dot-modified { background: var(--modified); }
.dot-removed { background: var(--removed); }

.jump-bar { display: flex; flex-wrap: wrap; gap: 8px; }
.jump-pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 5px 11px;
  border-radius: 7px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text);
  text-decoration: none;
  font-size: 12.5px;
  font-weight: 500;
}
.jump-pill:hover { border-color: var(--accent-border); background: var(--accent-bg); }
.jump-empty { opacity: 0.52; }
.pill-count { font-weight: 700; color: var(--accent); }
.jump-empty .pill-count { color: var(--muted); }

/* Domain Sections */
.section-head {
  padding: 13px 20px;
  background: var(--surface-2);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.section-head h2 { margin: 0; font-size: 14.5px; font-weight: 700; letter-spacing: -0.01em; }
.count-pill { font-size: 12px; font-weight: 600; color: var(--muted); }
.section-subpath {
  padding: 10px 20px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  gap: 8px;
}
.empty-inline { margin: 0; padding: 16px 20px; color: var(--muted); font-size: 13px; }
.empty-state { padding: 32px 24px; text-align: center; color: var(--muted); }

/* Tables */
.table-wrap { width: 100%; overflow-x: auto; }
table { width: 100%; border-collapse: collapse; table-layout: auto; }
th {
  text-align: left;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  padding: 10px 16px;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
  white-space: nowrap;
}
td {
  padding: 11px 16px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  color: var(--text-secondary);
  overflow-wrap: anywhere;
}
.domain-card > .table-wrap > table th:nth-child(1),
.domain-card > .table-wrap > table td:nth-child(1) { width: 116px; white-space: nowrap; }
.domain-card > .table-wrap > table th:nth-child(2):not(:last-child),
.domain-card > .table-wrap > table td:nth-child(2):not(:last-child) { width: 25%; min-width: 195px; }
.domain-card > .table-wrap > table th:nth-child(3):not(:last-child),
.domain-card > .table-wrap > table td:nth-child(3):not(:last-child) { width: 18%; min-width: 140px; }
.reg-key table th:nth-child(1),
.reg-key table td:nth-child(1) { width: 52px; white-space: nowrap; }
.reg-key table th:nth-child(2),
.reg-key table td:nth-child(2) { width: 23%; min-width: 170px; }
.reg-key table th:nth-child(3),
.reg-key table td:nth-child(3) { width: 150px; white-space: nowrap; }
tbody tr:last-child td { border-bottom: none; }
.primary-cell { font-weight: 600; color: var(--text); }
.sub-muted { margin-top: 3px; font-size: 12px; color: var(--muted); }
.sub-line { margin-bottom: 4px; }
.sub-line:last-child { margin-bottom: 0; }
.k {
  display: inline-block;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.03em;
  color: var(--muted);
  margin-right: 6px;
}

/* Badges & Code */
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 5px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.03em;
  white-space: nowrap;
}
.badge-added { background: var(--added-bg); color: var(--added); border: 1px solid var(--added-border); }
.badge-modified { background: var(--modified-bg); color: var(--modified); border: 1px solid var(--modified-border); }
.badge-removed { background: var(--removed-bg); color: var(--removed); border: 1px solid var(--removed-border); }
.scope-pill {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 5px;
  font-size: 11.5px;
  font-weight: 600;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text-secondary);
  white-space: nowrap;
}
.code-chip, .code-inline {
  font-family: ui-monospace, "Cascadia Code", "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace;
  font-size: 12px;
  background: var(--code-bg);
  border: 1px solid var(--code-border);
  border-radius: 5px;
  padding: 2px 6px;
  color: var(--text);
  overflow-wrap: anywhere;
  display: inline-block;
  max-width: 100%;
}
.delta-row {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 5px;
}
.delta-row:last-child { margin-bottom: 0; }
.delta-before, .delta-after {
  font-family: ui-monospace, "Cascadia Code", "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace;
  font-size: 12px;
  padding: 1px 6px;
  border-radius: 4px;
  overflow-wrap: anywhere;
}
.delta-before { background: var(--removed-bg); color: var(--removed); border: 1px solid var(--removed-border); }
.delta-after { background: var(--added-bg); color: var(--added); border: 1px solid var(--added-border); }
.arrow { color: var(--muted); font-weight: 700; }

/* Registry Key Subcards */
.reg-key { border-bottom: 1px solid var(--border); }
.reg-key:last-child { border-bottom: none; }
.reg-key-head {
  padding: 10px 16px;
  background: var(--surface-2);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.reg-path {
  font-family: ui-monospace, "Cascadia Code", "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--text);
  overflow-wrap: anywhere;
  flex: 1;
}
.sigil { font-family: ui-monospace, monospace; font-weight: 800; font-size: 13px; }
.sigil-added { color: var(--added); }
.sigil-modified { color: var(--modified); }
.sigil-removed { color: var(--removed); }

.footer {
  text-align: center;
  font-size: 12px;
  color: var(--muted);
  padding: 8px 0 4px;
}

@media print {
  .app {
    --bg: #ffffff !important;
    --surface: #ffffff !important;
    --surface-2: #f8fafc !important;
    --border: #cbd5e1 !important;
    --text: #0f172a !important;
    --text-secondary: #1e293b !important;
    --muted: #475569 !important;
    --code-bg: #f8fafc !important;
    --code-border: #cbd5e1 !important;
    background: #ffffff !important;
    color: #0f172a !important;
    padding: 0;
  }
  .theme-switch, .filter-bar, .jump-bar, .toolbar-card { display: none !important; }
  .card, .kpi-card, .reg-key, tr { break-inside: avoid; box-shadow: none !important; }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{DiffOptions, compute_diff};
    use crate::model::Snapshot;

    #[test]
    fn html_esc_strips_bidi_ansi_and_escapes_entities() {
        let raw = "\x1b[31m<a href=\"x\" onclick='y'>&ok\u{202E}</a>\x1b[0m";
        assert_eq!(
            esc(raw),
            "&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;ok&lt;/a&gt;"
        );
    }

    #[test]
    fn empty_diff_html_report_renders_clean_zero_js_csp_page() {
        let snap = Snapshot::default();
        let diff = compute_diff(&snap, &snap, DiffOptions::default());
        let html = render_html_report(&diff, RenderOptions::default());
        assert!(html.contains(HTML_CSP));
        assert!(html.contains("No system changes detected"));
        assert!(!html.contains("<script"));
        assert!(html.contains("id=\"theme-auto\""));
        assert!(html.contains("@media print"));
    }
}
