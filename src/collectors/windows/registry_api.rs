use std::collections::BTreeMap;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_LINK, REG_OPTION_OPEN_LINK,
    REG_SAM_FLAGS, RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW,
    RegQueryValueExW,
};

use crate::model::{RegValue, RegistryHive};

/// Hard safety cap on Win32 registry enumeration buffer allocations (16 MiB).
pub const MAX_REG_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const MAX_REG_ENUM_RETRIES: usize = 8;
const MAX_REG_NAME_CHARS: usize = 32_768;

/// Resolves the effective per-value byte cap (`0` means unlimited up to `MAX_REG_BUFFER_BYTES`).
pub fn effective_value_byte_cap(max_value_bytes: usize) -> usize {
    if max_value_bytes == 0 {
        MAX_REG_BUFFER_BYTES
    } else {
        max_value_bytes.min(MAX_REG_BUFFER_BYTES)
    }
}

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

/// Result of enumerating values under a registry key with an optional byte cap.
pub struct EnumValuesOutcome {
    pub values: BTreeMap<String, RegValue>,
    pub skipped_oversized: Vec<(String, usize)>,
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

    /// Opens a subkey under this handle with read-only access (following symbolic links normally).
    pub fn open_subkey(&self, subkey: &str, view: RegView) -> OpenKeyOutcome {
        self.open_subkey_with_options(subkey, view, false)
    }

    /// Opens a subkey under this handle with `REG_OPTION_OPEN_LINK` so `REG_LINK` symbolic links
    /// open the link object itself instead of silently following its target.
    pub fn open_subkey_no_follow(&self, subkey: &str, view: RegView) -> OpenKeyOutcome {
        self.open_subkey_with_options(subkey, view, true)
    }

    fn open_subkey_with_options(
        &self,
        subkey: &str,
        view: RegView,
        open_link: bool,
    ) -> OpenKeyOutcome {
        if subkey.is_empty() && !self.owned && view == RegView::Default {
            return OpenKeyOutcome::Opened(Self {
                handle: self.handle,
                owned: false,
            });
        }

        let wide = to_wide_nul(subkey);
        let mut out_handle: HKEY = ptr::null_mut();
        let options = if open_link { REG_OPTION_OPEN_LINK } else { 0 };
        // SAFETY: `self.handle` is a valid predefined or opened HKEY, `wide` is NUL-terminated,
        // and `out_handle` is a valid writable out-pointer.
        let status = unsafe {
            RegOpenKeyExW(
                self.handle,
                wide.as_ptr(),
                options,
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

    /// Returns `true` if this key (typically opened with `open_subkey_no_follow`) contains a
    /// `REG_LINK` `SymbolicLinkValue` entry indicating a Windows Registry symbolic link.
    pub fn is_symbolic_link(&self) -> Result<bool, u32> {
        let wide_name = to_wide_nul("SymbolicLinkValue");
        let mut reg_type: u32 = 0;
        let mut data_len: u32 = 0;
        // SAFETY: `self.handle` is a valid HKEY, `wide_name` is NUL-terminated,
        // and `lpdata` is null to query existence and value type only.
        let status = unsafe {
            RegQueryValueExW(
                self.handle,
                wide_name.as_ptr(),
                ptr::null(),
                &raw mut reg_type,
                ptr::null_mut(),
                &raw mut data_len,
            )
        };
        match status {
            ERROR_SUCCESS | ERROR_MORE_DATA => Ok(reg_type == REG_LINK),
            ERROR_FILE_NOT_FOUND => Ok(false),
            code => Err(code),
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

        let buf_len = (max_subkey_len as usize)
            .saturating_add(16)
            .clamp(256, MAX_REG_NAME_CHARS);
        let mut name_buf = vec![0u16; buf_len];
        let mut subkeys = Vec::new();
        let mut index: u32 = 0;
        let mut retries_for_item: usize = 0;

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
                    let safe_len = (written_len as usize).min(name_buf.len());
                    let name = String::from_utf16_lossy(&name_buf[..safe_len]);
                    subkeys.push(name);
                    index = index.saturating_add(1);
                    retries_for_item = 0;
                }
                ERROR_MORE_DATA => {
                    retries_for_item += 1;
                    let next_len = name_buf.len().saturating_mul(2).min(MAX_REG_NAME_CHARS);
                    if retries_for_item > MAX_REG_ENUM_RETRIES || next_len <= name_buf.len() {
                        return Err(ERROR_MORE_DATA);
                    }
                    name_buf.resize(next_len, 0);
                }
                ERROR_NO_MORE_ITEMS => break,
                code => return Err(code),
            }
        }

        Ok(subkeys)
    }

    /// Enumerates all values on this registry key losslessly as `BTreeMap<String, RegValue>`.
    pub fn enum_values(&self) -> Result<BTreeMap<String, RegValue>, u32> {
        self.enum_values_with_limit(None)
            .map(|outcome| outcome.values)
    }

    /// Enumerates values on this key while enforcing an optional per-value byte cap.
    pub fn enum_values_with_limit(
        &self,
        max_value_bytes: Option<usize>,
    ) -> Result<EnumValuesOutcome, u32> {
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

        let effective_cap = effective_value_byte_cap(max_value_bytes.unwrap_or(0));

        let mut name_buf = vec![
            0u16;
            (max_name_len as usize)
                .saturating_add(16)
                .clamp(256, MAX_REG_NAME_CHARS)
        ];
        let mut data_buf = vec![
            0u8;
            (max_data_len as usize)
                .saturating_add(64)
                .clamp(256, effective_cap.max(256))
        ];
        let mut values = BTreeMap::new();
        let mut skipped_oversized = Vec::new();
        let mut index: u32 = 0;
        let mut retries_for_item: usize = 0;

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
                    let safe_name_len = (name_len as usize).min(name_buf.len());
                    let safe_data_len = (data_len as usize).min(data_buf.len());
                    let name = String::from_utf16_lossy(&name_buf[..safe_name_len]);
                    if safe_data_len > effective_cap {
                        skipped_oversized.push((name, safe_data_len));
                    } else {
                        let val = RegValue::from_raw(reg_type, &data_buf[..safe_data_len]);
                        values.insert(name, val);
                    }
                    index = index.saturating_add(1);
                    retries_for_item = 0;
                }
                ERROR_MORE_DATA => {
                    retries_for_item += 1;
                    if retries_for_item > MAX_REG_ENUM_RETRIES {
                        return Err(ERROR_MORE_DATA);
                    }

                    // If required data exceeds the configured/hard cap (or buffer clamped > cap on
                    // name_buf overflow), probe name + exact byte size with lpData = NULL first.
                    if (data_len as usize) > effective_cap {
                        if let Some((name, exact_len)) =
                            self.probe_value_name_and_size(index, &mut name_buf)?
                        {
                            if exact_len > effective_cap {
                                skipped_oversized.push((name, exact_len));
                                index = index.saturating_add(1);
                                retries_for_item = 0;
                            } else {
                                let target_data = exact_len.min(effective_cap);
                                if target_data > data_buf.len() {
                                    data_buf.resize(target_data, 0);
                                }
                            }
                            continue;
                        }
                    }

                    let next_data = ((data_len as usize).saturating_add(64))
                        .max(data_buf.len().saturating_mul(2))
                        .min(effective_cap);
                    // Also grow `name_buf` because Win32 `RegEnumValueW` does NOT update `lpcchValueName`
                    // when `name_buf` itself is what overflowed.
                    let next_name = name_buf.len().saturating_mul(2).min(MAX_REG_NAME_CHARS);

                    if next_data <= data_buf.len() && next_name <= name_buf.len() {
                        if let Some((name, exact_len)) =
                            self.probe_value_name_and_size(index, &mut name_buf)?
                        {
                            if exact_len > effective_cap {
                                skipped_oversized.push((name, exact_len));
                                index = index.saturating_add(1);
                                retries_for_item = 0;
                            } else {
                                let target_data = exact_len.min(effective_cap);
                                if target_data > data_buf.len() {
                                    data_buf.resize(target_data, 0);
                                }
                            }
                            continue;
                        }
                        return Err(ERROR_MORE_DATA);
                    }

                    if next_data > data_buf.len() {
                        data_buf.resize(next_data, 0);
                    }
                    if next_name > name_buf.len() {
                        name_buf.resize(next_name, 0);
                    }
                }
                ERROR_NO_MORE_ITEMS => break,
                code => return Err(code),
            }
        }

        Ok(EnumValuesOutcome {
            values,
            skipped_oversized,
        })
    }

    fn probe_value_name_and_size(
        &self,
        index: u32,
        name_buf: &mut Vec<u16>,
    ) -> Result<Option<(String, usize)>, u32> {
        for _ in 0..=MAX_REG_ENUM_RETRIES {
            let mut name_len = u32::try_from(name_buf.len()).unwrap_or(u32::MAX);
            let mut reg_type: u32 = 0;
            let mut data_len: u32 = 0;
            // SAFETY: Passing `lpData = null` with valid `lpcbData` queries value name and size only.
            let status = unsafe {
                RegEnumValueW(
                    self.handle,
                    index,
                    name_buf.as_mut_ptr(),
                    &raw mut name_len,
                    ptr::null_mut(),
                    &raw mut reg_type,
                    ptr::null_mut(),
                    &raw mut data_len,
                )
            };
            match status {
                ERROR_SUCCESS => {
                    let safe_name_len = (name_len as usize).min(name_buf.len());
                    let name = String::from_utf16_lossy(&name_buf[..safe_name_len]);
                    return Ok(Some((name, data_len as usize)));
                }
                ERROR_MORE_DATA => {
                    let next_name = name_buf.len().saturating_mul(2).min(MAX_REG_NAME_CHARS);
                    if next_name <= name_buf.len() {
                        return Ok(None);
                    }
                    name_buf.resize(next_name, 0);
                }
                ERROR_NO_MORE_ITEMS => return Ok(None),
                code => return Err(code),
            }
        }
        Ok(None)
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

/// Formats a Win32 registry API error code consistently, surfacing `access denied` clearly.
pub fn format_win32_reg_error(code: u32, context: &str) -> String {
    if code == ERROR_ACCESS_DENIED {
        format!("access denied {context}")
    } else {
        format!("Win32 error {code} {context}")
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
