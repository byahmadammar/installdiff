use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::process::Command;

use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::collectors::tasks_xml::{
    collect_tasks_from_dir, decode_task_xml_bytes, parse_schtasks_xml_one_with_warnings,
};
use crate::config::Scope;
use crate::model::{CollectionWarning, ScheduledTask};

/// Resolves the canonical Windows System32 directory via `GetSystemDirectoryW` without trusting
/// mutable environment variables (`PATH`, `SystemRoot`, `WINDIR`).
fn resolve_system32_dir() -> Option<PathBuf> {
    let mut buf = vec![0u16; 260];
    // SAFETY: `buf` is valid for `buf.len()` UTF-16 code units.
    let len = unsafe {
        GetSystemDirectoryW(
            buf.as_mut_ptr(),
            u32::try_from(buf.len()).unwrap_or(u32::MAX),
        )
    };
    if len == 0 {
        return None;
    }
    if (len as usize) >= buf.len() {
        buf.resize(len as usize, 0);
        // SAFETY: `buf` has the exact capacity requested by `GetSystemDirectoryW`.
        let len2 = unsafe {
            GetSystemDirectoryW(
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(u32::MAX),
            )
        };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return None;
        }
        let n = (len2 as usize).min(buf.len());
        return Some(PathBuf::from(OsString::from_wide(&buf[..n])));
    }
    let n = (len as usize).min(buf.len());
    Some(PathBuf::from(OsString::from_wide(&buf[..n])))
}

/// Collects Windows Scheduled Tasks via locale-independent `%SystemRoot%\System32\schtasks.exe /Query /XML ONE`,
/// falling back to scanning `%SystemRoot%\System32\Tasks` XML files if `schtasks` fails.
pub fn collect_scheduled_tasks(warnings: &mut Vec<CollectionWarning>) -> Vec<ScheduledTask> {
    let sys_dir = resolve_system32_dir();

    if let Some(ref dir) = sys_dir {
        let schtasks_path = dir.join("schtasks.exe");
        match std::fs::symlink_metadata(&schtasks_path) {
            Ok(meta) if meta.file_type().is_file() => match Command::new(&schtasks_path)
                .args(["/Query", "/XML", "ONE"])
                .output()
            {
                Ok(output) if output.status.success() || !output.stdout.is_empty() => {
                    let xml = decode_task_xml_bytes(&output.stdout);
                    let (tasks, parse_warnings) = parse_schtasks_xml_one_with_warnings(&xml);
                    warnings.extend(parse_warnings);
                    if !tasks.is_empty() {
                        return tasks;
                    }
                    if !output.status.success() {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        warnings.push(CollectionWarning {
                            scope: Scope::ScheduledTasks,
                            target: schtasks_path.to_string_lossy().into_owned(),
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
                        target: schtasks_path.to_string_lossy().into_owned(),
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
                        target: schtasks_path.to_string_lossy().into_owned(),
                        message: format!(
                            "failed to spawn {}: {err}; falling back to System32\\Tasks",
                            schtasks_path.display()
                        ),
                    });
                }
            },
            Ok(_) | Err(_) => {
                warnings.push(CollectionWarning {
                    scope: Scope::ScheduledTasks,
                    target: schtasks_path.to_string_lossy().into_owned(),
                    message: "System32\\schtasks.exe not found as regular file; falling back to System32\\Tasks".to_string(),
                });
            }
        }
    } else {
        warnings.push(CollectionWarning {
            scope: Scope::ScheduledTasks,
            target: "GetSystemDirectoryW".to_string(),
            message:
                "unable to resolve Windows System32 directory via GetSystemDirectoryW; falling back to System32\\Tasks"
                    .to_string(),
        });
    }

    collect_tasks_from_filesystem(sys_dir, warnings)
}

fn collect_tasks_from_filesystem(
    sys_dir: Option<PathBuf>,
    warnings: &mut Vec<CollectionWarning>,
) -> Vec<ScheduledTask> {
    let tasks_dir = sys_dir.map_or_else(
        || {
            std::env::var_os("SystemRoot")
                .or_else(|| std::env::var_os("WINDIR"))
                .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
                .join("System32")
                .join("Tasks")
        },
        |dir| dir.join("Tasks"),
    );

    collect_tasks_from_dir(&tasks_dir, warnings)
}
