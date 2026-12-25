use std::collections::{BTreeMap, HashMap};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, GetLastError};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_DRIVER,
    SERVICE_STATE_ALL, SERVICE_WIN32,
};

use crate::collectors::windows::registry_api::{OpenKeyOutcome, OwnedRegKey, RegView};
use crate::config::Scope;
use crate::model::{
    CollectionWarning, RegValue, RegistryHive, ServiceKind, ServiceStartType, ServiceState,
    WindowsService,
};

const SERVICES_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services";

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
        let OpenKeyOutcome::Opened(svc_key) = services_key.open_subkey(&svc_name, RegView::View64)
        else {
            continue;
        };
        let Ok(values) = svc_key.enum_values() else {
            continue;
        };

        // Only treat subkeys that declare a Windows service `Type` and `Start` as services/drivers
        // (skips pure EventLog/Parameter helper subkeys).
        let Some(service_type) = get_dword(&values, "Type") else {
            continue;
        };
        let Some(start_raw) = get_dword(&values, "Start") else {
            continue;
        };

        let delayed = get_dword(&values, "DelayedAutostart") == Some(1);
        let state = live_states.get(&svc_name.to_ascii_lowercase()).copied();

        services.push(WindowsService {
            name: svc_name,
            display_name: get_string(&values, "DisplayName"),
            binary_path: get_string(&values, "ImagePath"),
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

    let mut buffer = vec![0u8; (bytes_needed as usize).saturating_add(4096)];
    resume_handle = 0;
    services_returned = 0;

    // SAFETY: `buffer` is properly sized for `EnumServicesStatusExW` output.
    let ok = unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32 | SERVICE_DRIVER,
            SERVICE_STATE_ALL,
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap_or(u32::MAX),
            &raw mut bytes_needed,
            &raw mut services_returned,
            &raw mut resume_handle,
            ptr::null(),
        )
    };

    if ok == 0 || services_returned == 0 {
        return map;
    }

    let count = services_returned as usize;
    let struct_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
    if count.saturating_mul(struct_size) > buffer.len() {
        return map;
    }

    for i in 0..count {
        // SAFETY: `i * struct_size` lies within `buffer` populated by `EnumServicesStatusExW`.
        let entry = unsafe {
            buffer
                .as_ptr()
                .add(i * struct_size)
                .cast::<ENUM_SERVICE_STATUS_PROCESSW>()
                .read_unaligned()
        };
        if !entry.lpServiceName.is_null() {
            // SAFETY: `lpServiceName` points to a NUL-terminated UTF-16 string inside `buffer`.
            let name = unsafe { wide_ptr_to_string(entry.lpServiceName) };
            let state = ServiceState::from_win32(entry.ServiceStatusProcess.dwCurrentState);
            map.insert(name.to_ascii_lowercase(), state);
        }
    }

    map
}

/// # Safety
/// `ptr` must point to a valid NUL-terminated UTF-16 string.
unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    let mut len = 0usize;
    // SAFETY: Caller guarantees `ptr` is NUL-terminated.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: Slice of `len` valid UTF-16 code units.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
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
