use windows::Win32::Security::Authentication::Identity::{
    KerbCertificateLogon, KerbCertificateUnlockLogon, KerbInteractiveLogon, KerbSmartCardLogon,
    KerbWorkstationUnlockLogon, LsaConnectUntrusted, LsaDeregisterLogonProcess,
    LsaLookupAuthenticationPackage, KERB_CERTIFICATE_LOGON, KERB_INTERACTIVE_LOGON,
    KERB_INTERACTIVE_UNLOCK_LOGON, KERB_SMART_CARD_LOGON, LSA_STRING, LSA_UNICODE_STRING,
};
use winscardauth_common::protocol::{deserialize_auth_logon, SecretUtf16};
use winscardauth_common::{log_info, log_warn, PACKAGE_NAME_A};

/// Looks up our LSA authentication package ID (`WinScardAuth`).
pub fn lookup_our_auth_package_id() -> Result<u32, i32> {
    let mut handle = windows::Win32::Foundation::HANDLE::default();
    let status = unsafe { LsaConnectUntrusted(&mut handle) };
    if status.0 < 0 {
        return Err(status.0);
    }

    let pkg_name = LSA_STRING {
        Length: (PACKAGE_NAME_A.len() - 1) as u16,
        MaximumLength: PACKAGE_NAME_A.len() as u16,
        Buffer: windows_core::PSTR(PACKAGE_NAME_A.as_ptr() as *mut u8),
    };
    let mut pkg_id: u32 = 0;
    let lookup = unsafe { LsaLookupAuthenticationPackage(handle, &pkg_name, &mut pkg_id) };
    unsafe {
        let _ = LsaDeregisterLogonProcess(handle);
    }
    if lookup.0 < 0 {
        return Err(lookup.0);
    }
    Ok(pkg_id)
}

/// Extracts a smart card PIN from a `CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION` payload.
/// Supports our custom `AuthLogonHeader` as well as standard Windows `KERB_*` logon structs
/// produced by RDP auto-logon (`INFO_PASSWORD_IS_SC_PIN`).
pub fn extract_pin_from_bytes(bytes: &[u8]) -> Option<SecretUtf16> {
    if bytes.len() < 4 {
        return None;
    }

    if let Ok((pin, _reader)) = deserialize_auth_logon(bytes) {
        log_info!("UI", "Parsed custom AuthLogonHeader buffer");
        return Some(pin);
    }

    let msg_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as i32;
    log_info!(
        "UI",
        "Inspecting serialized logon buffer: len={}, MessageType={}",
        bytes.len(),
        msg_type
    );

    if msg_type == KerbSmartCardLogon.0 {
        if bytes.len() < std::mem::size_of::<KERB_SMART_CARD_LOGON>() {
            log_warn!("UI", "KERB_SMART_CARD_LOGON buffer too short");
            return None;
        }
        let s = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<KERB_SMART_CARD_LOGON>()) };
        return extract_unicode_string(bytes, &s.Pin);
    }

    if msg_type == KerbInteractiveLogon.0 {
        if bytes.len() < std::mem::size_of::<KERB_INTERACTIVE_LOGON>() {
            log_warn!("UI", "KERB_INTERACTIVE_LOGON buffer too short");
            return None;
        }
        let s =
            unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<KERB_INTERACTIVE_LOGON>()) };
        return extract_unicode_string(bytes, &s.Password);
    }

    if msg_type == KerbWorkstationUnlockLogon.0 {
        if bytes.len() < std::mem::size_of::<KERB_INTERACTIVE_UNLOCK_LOGON>() {
            log_warn!("UI", "KERB_INTERACTIVE_UNLOCK_LOGON buffer too short");
            return None;
        }
        let s = unsafe {
            std::ptr::read_unaligned(bytes.as_ptr().cast::<KERB_INTERACTIVE_UNLOCK_LOGON>())
        };
        return extract_unicode_string(bytes, &s.Logon.Password);
    }

    if msg_type == KerbCertificateLogon.0 || msg_type == KerbCertificateUnlockLogon.0 {
        if bytes.len() < std::mem::size_of::<KERB_CERTIFICATE_LOGON>() {
            log_warn!("UI", "KERB_CERTIFICATE_LOGON buffer too short");
            return None;
        }
        let s =
            unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<KERB_CERTIFICATE_LOGON>()) };
        return extract_unicode_string(bytes, &s.Pin);
    }

    log_warn!("UI", "Unsupported MessageType={} in serialization", msg_type);
    None
}

fn extract_unicode_string(bytes: &[u8], us: &LSA_UNICODE_STRING) -> Option<SecretUtf16> {
    let byte_len = us.Length as usize;
    if byte_len == 0 || byte_len % 2 != 0 {
        return None;
    }
    let ptr_val = us.Buffer.0 as usize;
    if ptr_val == 0 {
        return None;
    }

    let base_addr = bytes.as_ptr() as usize;
    let rel_offset = if ptr_val < bytes.len() {
        ptr_val
    } else if ptr_val >= base_addr && ptr_val - base_addr < bytes.len() {
        ptr_val - base_addr
    } else {
        log_warn!(
            "UI",
            "UNICODE_STRING pointer outside serialized buffer (len={}, ptr=0x{:x})",
            byte_len,
            ptr_val
        );
        return None;
    };

    let end = rel_offset.checked_add(byte_len)?;
    if end > bytes.len() {
        log_warn!("UI", "UNICODE_STRING exceeds buffer bounds");
        return None;
    }

    let mut out = Vec::with_capacity(byte_len / 2);
    for chunk in bytes[rel_offset..end].chunks_exact(2) {
        out.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    if out.is_empty() {
        None
    } else {
        Some(SecretUtf16::from_vec(out))
    }
}
