use std::collections::BTreeMap;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_SAM_FLAGS, RegCloseKey,
    RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW,
};

use crate::model::{RegValue, RegistryHive};

/// Registry architecture view selector for `WoW64` redirection control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegView {
    Default,
    View64,
    View32,
}

impl RegView {
    const fn sam_flags(self) -> REG_SAM_FLAGS {
        match self {
            Self::Default => KEY_READ,
            Self::View64 => KEY_READ | KEY_WOW64_64KEY,
            Self::View32 => KEY_READ | KEY_WOW64_32KEY,
        }
    }
}

/// Result of attempting to open a Windows registry key.
pub enum OpenKeyOutcome {
    Opened(OwnedRegKey),
    NotFound,
    AccessDenied,
    OtherError(u32),
}

/// Safe RAII wrapper around a Win32 `HKEY` that closes the handle on drop.
pub struct OwnedRegKey {
    handle: HKEY,
    owned: bool,
}

impl OwnedRegKey {
    /// Returns a non-owning handle to a predefined Windows root hive.
    pub const fn root(hive: RegistryHive) -> Self {
        let handle = match hive {
            RegistryHive::HkeyLocalMachine => HKEY_LOCAL_MACHINE,
            RegistryHive::HkeyCurrentUser => HKEY_CURRENT_USER,
            RegistryHive::HkeyClassesRoot => HKEY_CLASSES_ROOT,
            RegistryHive::HkeyUsers => HKEY_USERS,
            RegistryHive::HkeyCurrentConfig => HKEY_CURRENT_CONFIG,
        };
        Self {
            handle,
            owned: false,
        }
    }

    /// Opens a subkey under this handle with read-only access.
    pub fn open_subkey(&self, subkey: &str, view: RegView) -> OpenKeyOutcome {
        if subkey.is_empty() && !self.owned && view == RegView::Default {
            return OpenKeyOutcome::Opened(Self {
                handle: self.handle,
                owned: false,
            });
        }

        let wide = to_wide_nul(subkey);
        let mut out_handle: HKEY = ptr::null_mut();
        // SAFETY: `self.handle` is a valid predefined or opened HKEY, `wide` is NUL-terminated,
        // and `out_handle` is a valid writable out-pointer.
        let status = unsafe {
            RegOpenKeyExW(
                self.handle,
                wide.as_ptr(),
                0,
                view.sam_flags(),
                &raw mut out_handle,
            )
        };

        match status {
            ERROR_SUCCESS => OpenKeyOutcome::Opened(Self {
                handle: out_handle,
                owned: true,
            }),
            ERROR_FILE_NOT_FOUND => OpenKeyOutcome::NotFound,
            ERROR_ACCESS_DENIED => OpenKeyOutcome::AccessDenied,
            code => OpenKeyOutcome::OtherError(code),
        }
    }

    /// Enumerates direct child subkey names under this registry key.
    pub fn enum_subkeys(&self) -> Result<Vec<String>, u32> {
        let mut max_subkey_len: u32 = 0;
        // SAFETY: Querying metadata on a valid HKEY with valid nullable/non-null pointers.
        let info_status = unsafe {
            RegQueryInfoKeyW(
                self.handle,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut max_subkey_len,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if info_status != ERROR_SUCCESS {
            return Err(info_status);
        }

        let buf_len = (max_subkey_len as usize).saturating_add(16).max(256);
        let mut name_buf = vec![0u16; buf_len];
        let mut subkeys = Vec::new();
        let mut index: u32 = 0;

        loop {
            let mut written_len = u32::try_from(name_buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `name_buf` is valid for `written_len` UTF-16 code units.
            let status = unsafe {
                RegEnumKeyExW(
                    self.handle,
                    index,
                    name_buf.as_mut_ptr(),
                    &raw mut written_len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };

            match status {
                ERROR_SUCCESS => {
                    let name = String::from_utf16_lossy(&name_buf[..written_len as usize]);
                    subkeys.push(name);
                    index = index.saturating_add(1);
                }
                ERROR_MORE_DATA => {
                    name_buf.resize(name_buf.len().saturating_mul(2), 0);
                }
                ERROR_NO_MORE_ITEMS => break,
                code => return Err(code),
            }
        }

        Ok(subkeys)
    }

    /// Enumerates all values on this registry key losslessly as `BTreeMap<String, RegValue>`.
    pub fn enum_values(&self) -> Result<BTreeMap<String, RegValue>, u32> {
        let mut max_name_len: u32 = 0;
        let mut max_data_len: u32 = 0;
        // SAFETY: Valid HKEY and valid output pointers.
        let info_status = unsafe {
            RegQueryInfoKeyW(
                self.handle,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut max_name_len,
                &raw mut max_data_len,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if info_status != ERROR_SUCCESS {
            return Err(info_status);
        }

        let mut name_buf = vec![0u16; (max_name_len as usize).saturating_add(16).max(256)];
        let mut data_buf = vec![0u8; (max_data_len as usize).saturating_add(64).max(256)];
        let mut values = BTreeMap::new();
        let mut index: u32 = 0;

        loop {
            let mut name_len = u32::try_from(name_buf.len()).unwrap_or(u32::MAX);
            let mut data_len = u32::try_from(data_buf.len()).unwrap_or(u32::MAX);
            let mut reg_type: u32 = 0;

            // SAFETY: `name_buf` holds `name_len` UTF-16 code units, `data_buf` holds `data_len` bytes.
            let status = unsafe {
                RegEnumValueW(
                    self.handle,
                    index,
                    name_buf.as_mut_ptr(),
                    &raw mut name_len,
                    ptr::null_mut(),
                    &raw mut reg_type,
                    data_buf.as_mut_ptr(),
                    &raw mut data_len,
                )
            };

            match status {
                ERROR_SUCCESS => {
                    let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    let val = RegValue::from_raw(reg_type, &data_buf[..data_len as usize]);
                    values.insert(name, val);
                    index = index.saturating_add(1);
                }
                ERROR_MORE_DATA => {
                    if (data_len as usize) > data_buf.len() {
                        data_buf.resize((data_len as usize).saturating_add(64), 0);
                    } else {
                        name_buf.resize(name_buf.len().saturating_mul(2), 0);
                        data_buf.resize(data_buf.len().saturating_mul(2), 0);
                    }
                }
                ERROR_NO_MORE_ITEMS => break,
                code => return Err(code),
            }
        }

        Ok(values)
    }
}

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if self.owned && !self.handle.is_null() {
            // SAFETY: `self.handle` was returned by `RegOpenKeyExW` and is closed exactly once.
            unsafe {
                RegCloseKey(self.handle);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
