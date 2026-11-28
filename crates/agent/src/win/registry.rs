//! Minimal read-only registry access (64-bit view).

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW, HKEY,
    HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY,
};

use super::{filetime_u64, wide};

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;

pub struct Key(HKEY);

unsafe impl Send for Key {}

#[derive(Debug)]
pub enum OpenError {
    NotFound,
    AccessDenied,
    Other(u32),
}

impl OpenError {
    pub fn code(&self) -> String {
        match self {
            OpenError::NotFound => "not_found".into(),
            OpenError::AccessDenied => "access_denied".into(),
            OpenError::Other(c) => format!("error_{c}"),
        }
    }
}

pub struct Value {
    pub name: String,
    pub kind: u32,
    pub data: Vec<u8>,
}

/// Splits `HKLM\...` style paths into a root key and subkey path.
pub fn split_root(path: &str) -> Option<(HKEY, &str)> {
    let (root, rest) = match path.find('\\') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (path, ""),
    };
    let hkey = match root.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKU" | "HKEY_USERS" => HKEY_USERS,
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKCR" | "HKEY_CLASSES_ROOT" => HKEY_CLASSES_ROOT,
        _ => return None,
    };
    Some((hkey, rest))
}

impl Key {
    pub fn open(root: HKEY, path: &str) -> Result<Key, OpenError> {
        let w = wide(path);
        let mut h: HKEY = null_mut();
        let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut h) };
        match rc {
            ERROR_SUCCESS => Ok(Key(h)),
            ERROR_FILE_NOT_FOUND => Err(OpenError::NotFound),
            ERROR_ACCESS_DENIED => Err(OpenError::AccessDenied),
            c => Err(OpenError::Other(c)),
        }
    }

    pub fn open_path(path: &str) -> Result<Key, OpenError> {
        let (root, sub) = split_root(path).ok_or(OpenError::NotFound)?;
        Key::open(root, sub)
    }

    pub fn subkey(&self, name: &str) -> Result<Key, OpenError> {
        Key::open(self.0, name)
    }

    pub fn last_write(&self) -> u64 {
        let mut ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                std::ptr::null(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut ft,
            );
        }
        filetime_u64(&ft)
    }

    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0u32;
        loop {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(self.0, i, buf.as_mut_ptr(), &mut len, std::ptr::null(), null_mut(), null_mut(), null_mut())
            };
            if rc != ERROR_SUCCESS {
                if rc == ERROR_MORE_DATA {
                    i += 1;
                    continue;
                }
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
            i += 1;
            if i > 100_000 {
                break;
            }
        }
        out
    }

    /// Enumerates values; `max_data` caps the bytes returned per value while
    /// `data_len` callers can obtain via [`Key::values_with_len`].
    pub fn values(&self) -> Vec<Value> {
        self.values_with_len(usize::MAX, usize::MAX).into_iter().map(|(v, _)| v).collect()
    }

    pub fn values_with_len(&self, max_values: usize, max_data: usize) -> Vec<(Value, u32)> {
        let mut out = Vec::new();
        let mut i = 0u32;
        let mut name_buf = vec![0u16; 16_384];
        let mut data_buf = vec![0u8; 64 * 1024];
        while out.len() < max_values {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut kind = 0u32;
            let rc = unsafe {
                RegEnumValueW(
                    self.0,
                    i,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null(),
                    &mut kind,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if rc == ERROR_MORE_DATA {
                if data_len as usize > data_buf.len() && data_len < 64 * 1024 * 1024 {
                    data_buf.resize(data_len as usize, 0);
                    continue; // retry same index
                }
                i += 1;
                continue;
            }
            if rc != ERROR_SUCCESS {
                break;
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let full = data_len;
            let take = (data_len as usize).min(max_data).min(data_buf.len());
            out.push((Value { name, kind, data: data_buf[..take].to_vec() }, full));
            i += 1;
        }
        out
    }

    pub fn raw_value(&self, name: &str) -> Option<(u32, Vec<u8>)> {
        let w = wide(name);
        let mut kind = 0u32;
        let mut len = 0u32;
        let rc = unsafe { RegQueryValueExW(self.0, w.as_ptr(), std::ptr::null(), &mut kind, null_mut(), &mut len) };
        if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
            return None;
        }
        let mut buf = vec![0u8; len as usize + 2];
        let mut len2 = buf.len() as u32;
        let rc = unsafe { RegQueryValueExW(self.0, w.as_ptr(), std::ptr::null(), &mut kind, buf.as_mut_ptr(), &mut len2) };
        if rc != ERROR_SUCCESS {
            return None;
        }
        buf.truncate(len2 as usize);
        Some((kind, buf))
    }

    pub fn get_string(&self, name: &str) -> Option<String> {
        let (kind, data) = self.raw_value(name)?;
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return None;
        }
        Some(crate::util::utf16le_z(&data))
    }

    pub fn get_dword(&self, name: &str) -> Option<u32> {
        let (kind, data) = self.raw_value(name)?;
        if kind != REG_DWORD || data.len() < 4 {
            return None;
        }
        Some(u32::from_le_bytes(data[..4].try_into().ok()?))
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}
