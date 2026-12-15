use std::ffi::CStr;
use windows::Win32::Security::Cryptography::{
    CertAddCertificateContextToStore, CertCloseStore, CertCreateCertificateChainEngine,
    CertCreateCertificateContext, CertFreeCertificateChain, CertFreeCertificateChainEngine,
    CertFreeCertificateContext, CertGetCertificateChain, CertGetEnhancedKeyUsage,
    CertGetNameStringW, CertOpenStore, CertVerifyTimeValidity, CERT_CHAIN_ENGINE_CONFIG,
    CERT_CHAIN_PARA, CERT_CONTEXT, CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG, CERT_NAME_ATTR_TYPE,
    CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE, CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY,
    CERT_USAGE_MATCH, CTL_USAGE, HCERTCHAINENGINE, HCERTSTORE, PKCS_7_ASN_ENCODING,
    USAGE_MATCH_TYPE_AND, X509_ASN_ENCODING, szOID_COMMON_NAME,
};
use windows_core::PSTR;
use winscardauth_common::{
    from_utf16_null, log_info, log_warn, OID_IGNORED_LICENSE, OID_IGNORED_LIMIT_EXCEEDED,
    OID_SMARTCARD_LOGON,
};

struct CertCtxGuard(*const CERT_CONTEXT);
impl Drop for CertCtxGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CertFreeCertificateContext(Some(self.0));
            }
        }
    }
}

struct CertStoreGuard(HCERTSTORE);
impl Drop for CertStoreGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CertCloseStore(Some(self.0), 0);
            }
        }
    }
}

struct ChainEngineGuard(HCERTCHAINENGINE);
impl Drop for ChainEngineGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                CertFreeCertificateChainEngine(Some(self.0));
            }
        }
    }
}

struct ChainGuard(*mut windows::Win32::Security::Cryptography::CERT_CHAIN_CONTEXT);
impl Drop for ChainGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CertFreeCertificateChain(self.0);
            }
        }
    }
}

/// Validates `cert_der` against the pinned `ca_der` using an exclusive-root CryptoAPI chain engine:
/// 1. Checks certificate time validity (`CertVerifyTimeValidity`).
/// 2. Verifies Smartcard Logon EKU (`1.3.6.1.4.1.311.20.2.2`) extension is present.
/// 3. Verifies chain trust strictly against `ca_der` via `hExclusiveRoot` (never system roots).
/// 4. Explicitly ignores cluster limit/license extensions (`1.3.9999.2.14`, `1.3.9999.2.17`).
/// 5. Extracts and validates the Subject Common Name as the local Windows username.
pub fn validate_certificate_and_extract_username(
    cert_der: &[u8],
    ca_der: &[u8],
) -> Result<String, String> {
    let cert_ctx =
        unsafe { CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, cert_der) };
    if cert_ctx.is_null() {
        return Err("invalid leaf certificate DER".to_string());
    }
    let _leaf_guard = CertCtxGuard(cert_ctx);

    let ca_ctx =
        unsafe { CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, ca_der) };
    if ca_ctx.is_null() {
        return Err("invalid pinned CA certificate DER".to_string());
    }
    let _ca_guard = CertCtxGuard(ca_ctx);

    let cert_info = unsafe { (*cert_ctx).pCertInfo };
    if cert_info.is_null() {
        return Err("leaf certificate missing CERT_INFO".to_string());
    }

    // 1. Check leaf time validity
    let time_cmp = unsafe { CertVerifyTimeValidity(None, cert_info) };
    if time_cmp != 0 {
        return Err(format!(
            "certificate time validity check failed (cmp={time_cmp})"
        ));
    }

    // 2. Check Smartcard Logon EKU extension
    if !has_smartcard_logon_eku(cert_ctx)? {
        return Err(format!(
            "certificate missing required Smartcard Logon EKU ({OID_SMARTCARD_LOGON})"
        ));
    }

    // 3. Log ignored extensions (1.3.9999.2.14 / 1.3.9999.2.17) for diagnostic transparency
    log_ignored_extensions(unsafe { &*cert_info });

    // 4. Verify chain exclusively against pinned cluster CA
    let h_store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_MEMORY,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(0),
            None,
        )
    }
        .map_err(|e| format!("CertOpenStore(MEMORY): {e}"))?;
    let _store_guard = CertStoreGuard(h_store);

    unsafe {
        CertAddCertificateContextToStore(
            Some(h_store),
            ca_ctx,
            CERT_STORE_ADD_ALWAYS,
            None,
        )
    }
    .map_err(|e| format!("CertAddCertificateContextToStore: {e}"))?;

    let mut cfg = CERT_CHAIN_ENGINE_CONFIG {
        cbSize: std::mem::size_of::<CERT_CHAIN_ENGINE_CONFIG>() as u32,
        hExclusiveRoot: h_store,
        ..Default::default()
    };
    let mut h_engine = HCERTCHAINENGINE::default();
    unsafe { CertCreateCertificateChainEngine(&mut cfg, &mut h_engine) }
        .map_err(|e| format!("CertCreateCertificateChainEngine: {e}"))?;
    let _engine_guard = ChainEngineGuard(h_engine);

    let mut eku_oid = format!("{OID_SMARTCARD_LOGON}\0").into_bytes();
    let mut rg_eku = [PSTR(eku_oid.as_mut_ptr())];
    let chain_para = CERT_CHAIN_PARA {
        cbSize: std::mem::size_of::<CERT_CHAIN_PARA>() as u32,
        RequestedUsage: CERT_USAGE_MATCH {
            dwType: USAGE_MATCH_TYPE_AND,
            Usage: CTL_USAGE {
                cUsageIdentifier: 1,
                rgpszUsageIdentifier: rg_eku.as_mut_ptr(),
            },
        },
        ..Default::default()
    };

    let mut p_chain = std::ptr::null_mut();
    unsafe {
        CertGetCertificateChain(
            Some(h_engine),
            cert_ctx,
            None,
            Some(h_store),
            &chain_para,
            0,
            None,
            &mut p_chain,
        )
    }
    .map_err(|e| format!("CertGetCertificateChain: {e}"))?;
    let _chain_guard = ChainGuard(p_chain);

    let trust_err = unsafe { (*p_chain).TrustStatus.dwErrorStatus };
    if trust_err != 0 {
        return Err(format!(
            "certificate chain trust failed (dwErrorStatus=0x{trust_err:08X})"
        ));
    }

    // 5. Extract and sanitize Subject Common Name
    let mut name_buf = [0u16; 260];
    let len = unsafe {
        CertGetNameStringW(
            cert_ctx,
            CERT_NAME_ATTR_TYPE,
            0,
            Some(szOID_COMMON_NAME.as_ptr().cast()),
            Some(&mut name_buf),
        )
    };
    if len <= 1 {
        return Err("certificate Subject CommonName is empty".to_string());
    }
    let username = from_utf16_null(&name_buf[..(len as usize).min(name_buf.len())]);
    validate_local_username(&username)?;

    log_info!(
        "LSA",
        "Validated certificate chain for local username '{}' (exclusive root OK)",
        username
    );
    Ok(username)
}

fn has_smartcard_logon_eku(cert_ctx: *const CERT_CONTEXT) -> Result<bool, String> {
    let mut size: u32 = 0;
    let first = unsafe {
        CertGetEnhancedKeyUsage(
            cert_ctx,
            CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG.0,
            None,
            &mut size,
        )
    };
    if first.is_err() || size == 0 {
        return Err("certificate has no Extended Key Usage extension".to_string());
    }

    let mut buf = vec![0u8; size as usize];
    unsafe {
        CertGetEnhancedKeyUsage(
            cert_ctx,
            CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG.0,
            Some(buf.as_mut_ptr().cast()),
            &mut size,
        )
    }
    .map_err(|e| format!("CertGetEnhancedKeyUsage: {e}"))?;

    let eku = unsafe { &*(buf.as_ptr().cast::<CTL_USAGE>()) };
    if eku.rgpszUsageIdentifier.is_null() {
        return Ok(false);
    }
    let oids = unsafe {
        std::slice::from_raw_parts(eku.rgpszUsageIdentifier, eku.cUsageIdentifier as usize)
    };
    for oid_ptr in oids {
        if !oid_ptr.0.is_null() {
            if let Ok(s) = unsafe { CStr::from_ptr(oid_ptr.0.cast()) }.to_str() {
                if s == OID_SMARTCARD_LOGON {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn log_ignored_extensions(cert_info: &windows::Win32::Security::Cryptography::CERT_INFO) {
    if cert_info.rgExtension.is_null() || cert_info.cExtension == 0 {
        return;
    }
    let exts = unsafe {
        std::slice::from_raw_parts(cert_info.rgExtension, cert_info.cExtension as usize)
    };
    for ext in exts {
        if ext.pszObjId.0.is_null() {
            continue;
        }
        let Ok(oid) = unsafe { CStr::from_ptr(ext.pszObjId.0.cast()) }.to_str() else {
            continue;
        };
        if oid == OID_IGNORED_LICENSE || oid == OID_IGNORED_LIMIT_EXCEEDED {
            let val_bytes = if !ext.Value.pbData.is_null() && ext.Value.cbData > 0 {
                unsafe { std::slice::from_raw_parts(ext.Value.pbData, ext.Value.cbData as usize) }
            } else {
                &[]
            };
            let val_str = String::from_utf8_lossy(val_bytes);
            log_info!(
                "LSA",
                "Ignoring cluster extension {}='{}'",
                oid,
                val_str
            );
        }
    }
}

pub fn validate_local_username(username: &str) -> Result<(), String> {
    if username.is_empty() || username.len() > 256 {
        return Err("invalid username length in certificate CN".to_string());
    }
    if username == "." || username == ".." {
        return Err("invalid relative username in certificate CN".to_string());
    }
    for ch in username.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\\' | '/' | '@' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            )
        {
            return Err(format!(
                "certificate CN contains forbidden character '{ch}'"
            ));
        }
    }
    Ok(())
}

// Keep log_warn used if needed
#[allow(dead_code)]
fn _unused_warn() {
    log_warn!("LSA", "");
}
