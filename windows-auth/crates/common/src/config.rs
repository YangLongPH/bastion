use crate::{
    from_utf16_null, to_utf16_null, DEFAULT_READER_NAME, REG_CONFIG_SUBKEY, REG_VAL_READER_NAME,
    REG_VAL_TRUSTED_CA,
};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY,
    REG_SZ, REG_VALUE_TYPE,
};
use windows_core::PCWSTR;

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn open_config_key() -> Result<RegKeyGuard, u32> {
    let subkey = to_utf16_null(REG_CONFIG_SUBKEY);
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(status.0);
    }
    Ok(RegKeyGuard(hkey))
}

/// Reads the pinned DER-encoded Windows CA certificate from `HKLM\SOFTWARE\WinScardAuth\TrustedCA`.
pub fn read_trusted_ca_der() -> Result<Vec<u8>, u32> {
    let key = open_config_key()?;
    let val_name = to_utf16_null(REG_VAL_TRUSTED_CA);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut size: u32 = 0;

    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(status.0);
    }
    if val_type != REG_BINARY || size == 0 || size > 64 * 1024 {
        return Err(13); // ERROR_INVALID_DATA
    }

    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(status.0);
    }
    buf.truncate(size as usize);
    Ok(buf)
}

/// Reads the configured virtual smart card reader name, defaulting to `"Teleport"`.
pub fn read_reader_name() -> String {
    let Ok(key) = open_config_key() else {
        return DEFAULT_READER_NAME.to_string();
    };
    let val_name = to_utf16_null(REG_VAL_READER_NAME);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut size: u32 = 0;

    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS || val_type != REG_SZ || size < 2 || size > 1024 {
        return DEFAULT_READER_NAME.to_string();
    }

    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS {
        return DEFAULT_READER_NAME.to_string();
    }

    let u16_slice: Vec<u16> = buf[..size as usize]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = from_utf16_null(&u16_slice).trim().to_string();
    if s.is_empty() {
        DEFAULT_READER_NAME.to_string()
    } else {
        s
    }
}
