use std::collections::{BTreeMap, HashMap};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, GetLastError};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_DRIVER,
    SERVICE_STATE_ALL, SERVICE_WIN32,
};

use crate::collectors::windows::registry_api::{
    OpenKeyOutcome, OwnedRegKey, RegView, format_win32_reg_error,
};
use crate::config::Scope;
use crate::model::{
    CollectionWarning, RegValue, RegistryHive, ServiceKind, ServiceStartType, ServiceState,
    WindowsService,
};

const SERVICES_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services";
const MAX_SCM_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCM_PAGES: usize = 1024;

struct OwnedScHandle(SC_HANDLE);

impl Drop for OwnedScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Handle came from `OpenSCManagerW` and is closed once.
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

/// Collects Windows services and drivers from `HKLM\SYSTEM\CurrentControlSet\Services`,
/// enriched with live runtime states from Service Control Manager when accessible.
pub fn collect_windows_services(warnings: &mut Vec<CollectionWarning>) -> Vec<WindowsService> {
    let live_states = query_scm_runtime_states(warnings);

    let root = OwnedRegKey::root(RegistryHive::HkeyLocalMachine);
    let services_key = match root.open_subkey(SERVICES_SUBKEY, RegView::View64) {
        OpenKeyOutcome::Opened(k) => k,
        OpenKeyOutcome::NotFound => return Vec::new(),
        OpenKeyOutcome::AccessDenied => {
            warnings.push(CollectionWarning {
                scope: Scope::Services,
                target: format!("HKEY_LOCAL_MACHINE\\{SERVICES_SUBKEY}"),
                message: "access denied reading Services registry hive".to_string(),
            });
            return Vec::new();
        }
        OpenKeyOutcome::OtherError(code) => {
            warnings.push(CollectionWarning {
                scope: Scope::Services,
                target: format!("HKEY_LOCAL_MACHINE\\{SERVICES_SUBKEY}"),
                message: format!("Win32 error {code} opening Services registry key"),
            });
            return Vec::new();
        }
    };

    let subkeys = match services_key.enum_subkeys() {
        Ok(list) => list,
        Err(code) => {
            warnings.push(CollectionWarning {
                scope: Scope::Services,
                target: format!("HKEY_LOCAL_MACHINE\\{SERVICES_SUBKEY}"),
                message: format!("Win32 error {code} enumerating Services subkeys"),
            });
            return Vec::new();
        }
    };

    let mut services = Vec::new();

    for svc_name in subkeys {
        let svc_reg_path = format!("HKEY_LOCAL_MACHINE\\{SERVICES_SUBKEY}\\{svc_name}");
        let svc_key = match services_key.open_subkey(&svc_name, RegView::View64) {
            OpenKeyOutcome::Opened(k) => k,
            OpenKeyOutcome::NotFound => continue,
            OpenKeyOutcome::AccessDenied => {
                warnings.push(CollectionWarning {
                    scope: Scope::Services,
                    target: svc_reg_path,
                    message: "access denied opening service registry key".to_string(),
                });
                continue;
            }
            OpenKeyOutcome::OtherError(code) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Services,
                    target: svc_reg_path,
                    message: format!("Win32 error {code} opening service registry key"),
                });
                continue;
            }
        };

        let values = match svc_key.enum_values() {
            Ok(v) => v,
            Err(code) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Services,
                    target: svc_reg_path,
                    message: format_win32_reg_error(code, "enumerating service values"),
                });
                continue;
            }
        };

        // Only treat subkeys that declare a Windows service `Type` and `Start` as services/drivers
        // (skips pure EventLog/Parameter helper subkeys).
        let Some(service_type) = get_dword(&values, "Type") else {
            continue;
        };
        let Some(start_raw) = get_dword(&values, "Start") else {
            continue;
        };

        let service_dll = match svc_key.open_subkey("Parameters", RegView::View64) {
            OpenKeyOutcome::Opened(param_key) => match param_key.enum_values() {
                Ok(param_vals) => get_string(&param_vals, "ServiceDll"),
                Err(code) => {
                    warnings.push(CollectionWarning {
                        scope: Scope::Services,
                        target: format!("{svc_reg_path}\\Parameters"),
                        message: format_win32_reg_error(
                            code,
                            "enumerating service Parameters values",
                        ),
                    });
                    None
                }
            },
            OpenKeyOutcome::NotFound => None,
            OpenKeyOutcome::AccessDenied => {
                warnings.push(CollectionWarning {
                    scope: Scope::Services,
                    target: format!("{svc_reg_path}\\Parameters"),
                    message: "access denied reading service Parameters subkey".to_string(),
                });
                None
            }
            OpenKeyOutcome::OtherError(code) => {
                warnings.push(CollectionWarning {
                    scope: Scope::Services,
                    target: format!("{svc_reg_path}\\Parameters"),
                    message: format!("Win32 error {code} opening service Parameters subkey"),
                });
                None
            }
        };

        let delayed = get_dword(&values, "DelayedAutostart") == Some(1);
        let state = live_states.get(&svc_name.to_ascii_lowercase()).copied();

        services.push(WindowsService {
            name: svc_name,
            display_name: get_string(&values, "DisplayName"),
            binary_path: get_string(&values, "ImagePath"),
            service_dll,
            failure_command: get_string(&values, "FailureCommand"),
            start_type: ServiceStartType::from_win32(start_raw, delayed),
            kind: ServiceKind::from_win32(service_type),
            account: get_string(&values, "ObjectName"),
            description: get_string(&values, "Description"),
            state,
        });
    }

    services.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });

    services
}

/// Best-effort SCM enumeration to attach live `ServiceState` to each service.
fn query_scm_runtime_states(
    warnings: &mut Vec<CollectionWarning>,
) -> HashMap<String, ServiceState> {
    let mut map = HashMap::new();

    // SAFETY: Standard Win32 call with null machine/database for local SCM.
    let raw_handle =
        unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if raw_handle.is_null() {
        warnings.push(CollectionWarning {
            scope: Scope::Services,
            target: "Service Control Manager".to_string(),
            message: "unable to open SCM for runtime status enrichment; using registry data only"
                .to_string(),
        });
        return map;
    }
    let scm = OwnedScHandle(raw_handle);

    let mut bytes_needed: u32 = 0;
    let mut services_returned: u32 = 0;
    let mut resume_handle: u32 = 0;

    // First call probes required buffer size.
    // SAFETY: Passing null buffer with `cbBufSize = 0` queries `bytes_needed`.
    let _ = unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32 | SERVICE_DRIVER,
            SERVICE_STATE_ALL,
            ptr::null_mut(),
            0,
            &raw mut bytes_needed,
            &raw mut services_returned,
            &raw mut resume_handle,
            ptr::null(),
        )
    };

    // SAFETY: `GetLastError` is always safe to call.
    let probe_err = unsafe { GetLastError() };
    if bytes_needed == 0 || probe_err != ERROR_MORE_DATA {
        return map;
    }

    let initial_bytes = (bytes_needed as usize)
        .saturating_add(4096)
        .clamp(4096, MAX_SCM_BUFFER_BYTES);
    // 8-byte aligned backing storage for `ENUM_SERVICE_STATUS_PROCESSW` + UTF-16 strings.
    let mut buffer: Vec<u64> = vec![0u64; initial_bytes.div_ceil(8)];
    resume_handle = 0;

    let struct_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
    let mut completed = false;

    for _page in 0..MAX_SCM_PAGES {
        bytes_needed = 0;
        services_returned = 0;
        let byte_cap = buffer.len().saturating_mul(std::mem::size_of::<u64>());

        // SAFETY: `buffer` is 8-byte aligned and valid for `byte_cap` bytes.
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32 | SERVICE_DRIVER,
                SERVICE_STATE_ALL,
                buffer.as_mut_ptr().cast::<u8>(),
                u32::try_from(byte_cap).unwrap_or(u32::MAX),
                &raw mut bytes_needed,
                &raw mut services_returned,
                &raw mut resume_handle,
                ptr::null(),
            )
        };

        let err = if ok == 0 {
            // SAFETY: `GetLastError` is always safe to call.
            unsafe { GetLastError() }
        } else {
            ERROR_SUCCESS
        };

        if ok == 0 && err != ERROR_MORE_DATA {
            warnings.push(CollectionWarning {
                scope: Scope::Services,
                target: "Service Control Manager".to_string(),
                message: format!(
                    "EnumServicesStatusExW failed with Win32 error {err}; runtime service states may be incomplete"
                ),
            });
            break;
        }

        let count = services_returned as usize;
        if count > 0 {
            let Some(entries_bytes) = count.checked_mul(struct_size) else {
                warnings.push(CollectionWarning {
                    scope: Scope::Services,
                    target: "Service Control Manager".to_string(),
                    message: "EnumServicesStatusExW returned overflowing entry count".to_string(),
                });
                break;
            };
            if entries_bytes > byte_cap {
                warnings.push(CollectionWarning {
                    scope: Scope::Services,
                    target: "Service Control Manager".to_string(),
                    message: "EnumServicesStatusExW entry array exceeded buffer capacity"
                        .to_string(),
                });
                break;
            }

            let base_ptr = buffer.as_ptr().cast::<u8>();
            let buf_start = base_ptr as usize;
            let buf_end = buf_start.saturating_add(byte_cap);

            for i in 0..count {
                // SAFETY: `i * struct_size` lies strictly within `buffer` (`entries_bytes <= byte_cap`).
                let entry = unsafe {
                    base_ptr
                        .add(i * struct_size)
                        .cast::<ENUM_SERVICE_STATUS_PROCESSW>()
                        .read_unaligned()
                };
                if let Some(name) =
                    wide_ptr_to_string_bounded(entry.lpServiceName, buf_start, buf_end)
                {
                    let state = ServiceState::from_win32(entry.ServiceStatusProcess.dwCurrentState);
                    map.insert(name.to_ascii_lowercase(), state);
                }
            }
        }

        if ok != 0 {
            completed = true;
            break;
        }

        // `err == ERROR_MORE_DATA`: if no entries fit in the buffer, expand up to MAX_SCM_BUFFER_BYTES.
        if count == 0 {
            let needed = (bytes_needed as usize)
                .saturating_add(4096)
                .max(byte_cap.saturating_mul(2))
                .min(MAX_SCM_BUFFER_BYTES);
            if needed <= byte_cap {
                warnings.push(CollectionWarning {
                    scope: Scope::Services,
                    target: "Service Control Manager".to_string(),
                    message: "EnumServicesStatusExW exceeded 16 MiB buffer cap".to_string(),
                });
                break;
            }
            buffer.resize(needed.div_ceil(8), 0);
        }
    }

    if !completed {
        warnings.push(CollectionWarning {
            scope: Scope::Services,
            target: "Service Control Manager".to_string(),
            message: "SCM runtime service state enumeration did not finish all pages".to_string(),
        });
    }

    map
}

/// Safely reads a NUL-terminated UTF-16 string only if `ptr` is non-null, 2-byte aligned,
/// and lies strictly within `[buf_start, buf_end)` without reading past `buf_end`.
fn wide_ptr_to_string_bounded(ptr: *const u16, buf_start: usize, buf_end: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let addr = ptr as usize;
    if addr < buf_start || addr >= buf_end || addr % std::mem::align_of::<u16>() != 0 {
        return None;
    }
    let max_u16s = (buf_end - addr) / std::mem::size_of::<u16>();
    if max_u16s == 0 {
        return None;
    }
    // SAFETY: `addr` is 2-byte aligned, inside `[buf_start, buf_end)`, and `max_u16s * 2 <= buf_end - addr`.
    let bounded = unsafe { std::slice::from_raw_parts(ptr, max_u16s) };
    let nul_pos = bounded.iter().position(|&unit| unit == 0)?;
    Some(String::from_utf16_lossy(&bounded[..nul_pos]))
}

fn get_string(values: &BTreeMap<String, RegValue>, key: &str) -> Option<String> {
    values.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case(key) {
            v.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        } else {
            None
        }
    })
}

fn get_dword(values: &BTreeMap<String, RegValue>, key: &str) -> Option<u32> {
    values.iter().find_map(|(k, v)| {
        if k.eq_ignore_ascii_case(key) {
            match v {
                RegValue::Dword(n) => Some(*n),
                _ => None,
            }
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_ptr_to_string_bounded_validates_alignment_bounds_and_nul() {
        let mut backing: Vec<u64> = vec![0u64; 4];
        let base_ptr = backing.as_ptr().cast::<u8>();
        let buf_start = base_ptr as usize;
        let buf_end = buf_start + backing.len() * std::mem::size_of::<u64>();

        // Write "SvcA\0" at byte offset 8 inside `backing`.
        let text: Vec<u16> = "SvcA\0".encode_utf16().collect();
        // SAFETY: byte offset 8 is 2-byte aligned and fits inside 32-byte `backing`.
        unsafe {
            let dst = backing.as_mut_ptr().add(1).cast::<u16>();
            std::ptr::copy_nonoverlapping(text.as_ptr(), dst, text.len());
            assert_eq!(
                wide_ptr_to_string_bounded(dst, buf_start, buf_end).as_deref(),
                Some("SvcA")
            );
        }

        // Null pointer rejected.
        assert_eq!(
            wide_ptr_to_string_bounded(ptr::null(), buf_start, buf_end),
            None
        );
        // Unaligned pointer rejected.
        let unaligned = (buf_start + 1) as *const u16;
        assert_eq!(
            wide_ptr_to_string_bounded(unaligned, buf_start, buf_end),
            None
        );
        // Out-of-bounds pointer rejected.
        let oob = buf_end as *const u16;
        assert_eq!(wide_ptr_to_string_bounded(oob, buf_start, buf_end), None);
        // Non-NUL-terminated string reaching buf_end rejected.
        let mut non_nul: Vec<u16> = vec![u16::from(b'A'); 4];
        let s = non_nul.as_ptr() as usize;
        let e = s + non_nul.len() * 2;
        assert_eq!(wide_ptr_to_string_bounded(non_nul.as_mut_ptr(), s, e), None);
    }
}
