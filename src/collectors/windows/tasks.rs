use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::collectors::tasks_xml::{
    decode_task_xml_bytes, parse_schtasks_xml_one, parse_single_task_xml,
};
use crate::config::Scope;
use crate::model::{CollectionWarning, ScheduledTask};

/// Collects Windows Scheduled Tasks via locale-independent `schtasks /Query /XML ONE`,
/// falling back to scanning `%SystemRoot%\System32\Tasks` XML files if `schtasks` fails.
pub fn collect_scheduled_tasks(warnings: &mut Vec<CollectionWarning>) -> Vec<ScheduledTask> {
    match Command::new("schtasks.exe")
        .args(["/Query", "/XML", "ONE"])
        .output()
    {
        Ok(output) if output.status.success() || !output.stdout.is_empty() => {
            let xml = decode_task_xml_bytes(&output.stdout);
            let tasks = parse_schtasks_xml_one(&xml);
            if !tasks.is_empty() {
                return tasks;
            }
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                warnings.push(CollectionWarning {
                    scope: Scope::ScheduledTasks,
                    target: "schtasks.exe".to_string(),
                    message: format!(
                        "schtasks exited with {}; falling back to System32\\Tasks scan ({})",
                        output.status,
                        stderr.trim()
                    ),
                });
            }
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            warnings.push(CollectionWarning {
                scope: Scope::ScheduledTasks,
                target: "schtasks.exe".to_string(),
                message: format!(
                    "schtasks failed ({}): {}; falling back to System32\\Tasks",
                    output.status,
                    stderr.trim()
                ),
            });
        }
        Err(err) => {
            warnings.push(CollectionWarning {
                scope: Scope::ScheduledTasks,
                target: "schtasks.exe".to_string(),
                message: format!(
                    "failed to spawn schtasks.exe ({err}); falling back to System32\\Tasks"
                ),
            });
        }
    }

    collect_tasks_from_filesystem(warnings)
}

fn collect_tasks_from_filesystem(warnings: &mut Vec<CollectionWarning>) -> Vec<ScheduledTask> {
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let tasks_dir = sys_root.join("System32").join("Tasks");

    if !tasks_dir.exists() {
        return Vec::new();
    }

    let mut tasks = Vec::new();
    walk_tasks_dir(&tasks_dir, &tasks_dir, &mut tasks, warnings);
    tasks.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });
    tasks
}

fn walk_tasks_dir(
    root: &Path,
    current: &Path,
    out: &mut Vec<ScheduledTask>,
    warnings: &mut Vec<CollectionWarning>,
) {
    let entries = match fs::read_dir(current) {
        Ok(rd) => rd,
        Err(err) => {
            warnings.push(CollectionWarning {
                scope: Scope::ScheduledTasks,
                target: current.to_string_lossy().into_owned(),
                message: format!("unable to scan tasks folder: {err}"),
            });
            return;
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_tasks_dir(root, &path, out, warnings);
        } else if path.is_file()
            && let Ok(bytes) = fs::read(&path)
        {
            let xml = decode_task_xml_bytes(&bytes);
            let rel = path.strip_prefix(root).map_or_else(
                |_| path.to_string_lossy().into_owned(),
                |p| format!("\\{}", p.to_string_lossy().replace('/', "\\")),
            );
            if let Some(task) = parse_single_task_xml(&xml, &rel) {
                out.push(task);
            }
        }
    }
}
