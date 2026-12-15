pub mod config;
pub mod logging;
pub mod protocol;

use windows_core::GUID;

/// LSA authentication package name registered in HKLM\...\Lsa\Authentication Packages.
pub const PACKAGE_NAME: &str = "WinScardAuth";
pub const PACKAGE_NAME_A: &[u8] = b"WinScardAuth\0";
pub const DLL_FILENAME: &str = "winscardauth.dll";

/// Default virtual smart card reader name presented by RDP smart card redirection.
pub const DEFAULT_READER_NAME: &str = "Teleport";

/// COM CLSID for the Credential Provider (`ICredentialProvider`).
/// {7B8E2C14-4A31-4D88-9F52-1C6E4B9A2D01}
pub const CLSID_PROVIDER: GUID = GUID::from_u128(0x7B8E2C14_4A31_4D88_9F52_1C6E4B9A2D01);
pub const CLSID_PROVIDER_STR: &str = "{7B8E2C14-4A31-4D88-9F52-1C6E4B9A2D01}";

/// COM CLSID for the Credential Provider Filter (`ICredentialProviderFilter`).
/// {7B8E2C14-4A31-4D88-9F52-1C6E4B9A2D02}
pub const CLSID_FILTER: GUID = GUID::from_u128(0x7B8E2C14_4A31_4D88_9F52_1C6E4B9A2D02);
pub const CLSID_FILTER_STR: &str = "{7B8E2C14-4A31-4D88-9F52-1C6E4B9A2D02}";

/// Registry configuration location under HKLM.
pub const REG_CONFIG_SUBKEY: &str = "SOFTWARE\\WinScardAuth";
pub const REG_VAL_TRUSTED_CA: &str = "TrustedCA";
pub const REG_VAL_READER_NAME: &str = "ReaderName";

/// Log directory and file path.
pub const LOG_DIR: &str = "C:\\ProgramData\\WinScardAuth";
pub const LOG_FILE: &str = "C:\\ProgramData\\WinScardAuth\\winscardauth.log";

/// X.509 OIDs.
pub const OID_SMARTCARD_LOGON: &str = "1.3.6.1.4.1.311.20.2.2";
/// Ignored cluster metadata OIDs (intentionally not enforced).
pub const OID_IGNORED_LICENSE: &str = "1.3.9999.2.14";
pub const OID_IGNORED_LIMIT_EXCEEDED: &str = "1.3.9999.2.17";
/// Reserved for future automated user provisioning.
pub const OID_CREATE_USER: &str = "1.3.9999.2.16";

/// Converts a Rust `&str` to a NUL-terminated UTF-16 vector.
pub fn to_utf16_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Converts a UTF-16 slice (stopping at the first NUL if present) into a `String`.
pub fn from_utf16_null(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

/// Reads a NUL-terminated UTF-16 string from a raw pointer safely up to `max_chars`.
///
/// # Safety
/// `ptr` must be valid for reads up to the NUL terminator or `max_chars` code units.
pub unsafe fn read_pcwstr_bounded(ptr: *const u16, max_chars: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < max_chars {
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(slice))
}
