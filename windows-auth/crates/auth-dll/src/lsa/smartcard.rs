use windows::Win32::Foundation::{GetLastError, NTSTATUS, STATUS_SUCCESS};
use windows::Win32::Security::Authentication::Identity::LSA_SECPKG_FUNCTION_TABLE;
use windows::Win32::Security::Cryptography::{
    BCryptGenRandom, CertCreateCertificateContext, CertFreeCertificateContext, CryptAcquireContextW,
    CryptCreateHash, CryptDestroyHash, CryptDestroyKey, CryptGetKeyParam, CryptGetUserKey,
    CryptHashData, CryptImportPublicKeyInfo, CryptReleaseContext, CryptSetProvParam,
    CryptSignHashW, CryptVerifySignatureW, AT_KEYEXCHANGE, AT_SIGNATURE,
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, CALG_SHA_256, CRYPT_SILENT, CRYPT_VERIFYCONTEXT,
    KP_CERTIFICATE, MS_ENH_RSA_AES_PROV_W, MS_SCARD_PROV_W, PKCS_7_ASN_ENCODING,
    PP_KEYEXCHANGE_PIN, PP_SIGNATURE_PIN, PROV_RSA_AES, PROV_RSA_FULL, X509_ASN_ENCODING,
};
use windows::Win32::Security::RevertToSelf;
use windows_core::PCWSTR;
use winscardauth_common::protocol::SecretUtf16;
use winscardauth_common::{log_error, log_info, log_warn, to_utf16_null};

const SCARD_W_WRONG_CHV: u32 = 0x8010_006B;
const SCARD_W_CHV_BLOCKED: u32 = 0x8010_006C;
const SCARD_W_CARD_NOT_AUTHENTICATED: u32 = 0x8010_006F;
const NTE_NO_KEY: u32 = 0x8009_000D;

const STATUS_LOGON_FAILURE: i32 = -1073741715; // 0xC000006D
const STATUS_SMARTCARD_WRONG_PIN: i32 = -1073740928; // 0xC0000380
const STATUS_SMARTCARD_CARD_BLOCKED: i32 = -1073740927; // 0xC0000381
const STATUS_SMARTCARD_NO_KEYSET: i32 = -1073740926; // 0xC0000382

pub struct SmartCardError {
    pub status: NTSTATUS,
    pub substatus: NTSTATUS,
    pub detail: String,
}

impl SmartCardError {
    fn from_win32(err: u32, op: &str) -> Self {
        let status = match err {
            SCARD_W_WRONG_CHV => NTSTATUS(STATUS_SMARTCARD_WRONG_PIN),
            SCARD_W_CHV_BLOCKED => NTSTATUS(STATUS_SMARTCARD_CARD_BLOCKED),
            NTE_NO_KEY => NTSTATUS(STATUS_SMARTCARD_NO_KEYSET),
            SCARD_W_CARD_NOT_AUTHENTICATED => NTSTATUS(STATUS_LOGON_FAILURE),
            _ => NTSTATUS(STATUS_LOGON_FAILURE),
        };
        Self {
            status,
            substatus: NTSTATUS(err as i32),
            detail: format!("{op} failed (win32=0x{err:08X})"),
        }
    }
}

struct ClientImpersonationGuard {
    active: bool,
}

impl ClientImpersonationGuard {
    fn enter(dispatch: &LSA_SECPKG_FUNCTION_TABLE) -> Result<Self, SmartCardError> {
        let func = dispatch.ImpersonateClient.ok_or_else(|| SmartCardError {
            status: NTSTATUS(STATUS_LOGON_FAILURE),
            substatus: NTSTATUS(0),
            detail: "LSA dispatch table missing ImpersonateClient".to_string(),
        })?;
        let st = unsafe { func() };
        if st != STATUS_SUCCESS {
            return Err(SmartCardError {
                status: st,
                substatus: NTSTATUS(0),
                detail: format!("ImpersonateClient failed: 0x{:08X}", st.0 as u32),
            });
        }
        Ok(Self { active: true })
    }
}

impl Drop for ClientImpersonationGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                let _ = RevertToSelf();
            }
        }
    }
}

struct CryptProvGuard(usize);
impl Drop for CryptProvGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = CryptReleaseContext(self.0, 0);
            }
        }
    }
}

struct CryptKeyGuard(usize);
impl Drop for CryptKeyGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = CryptDestroyKey(self.0);
            }
        }
    }
}

struct CryptHashGuard(usize);
impl Drop for CryptHashGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = CryptDestroyHash(self.0);
            }
        }
    }
}

/// Impersonates the calling logon client so Session 0 `lsass.exe` sees the RDP session's
/// redirected virtual smart card reader, sets the PIN, retrieves the leaf certificate, and
/// performs a mandatory challenge-response proof of possession using the card's private key.
pub fn read_cert_and_prove_possession(
    dispatch: &LSA_SECPKG_FUNCTION_TABLE,
    pin: &SecretUtf16,
    reader_name: &str,
) -> Result<Vec<u8>, SmartCardError> {
    let _impersonation = ClientImpersonationGuard::enter(dispatch)?;

    let container = format!("\\\\.\\{reader_name}\\");
    let container_w = to_utf16_null(&container);

    let mut h_prov: usize = 0;
    let ok = unsafe {
        CryptAcquireContextW(
            &mut h_prov,
            PCWSTR(container_w.as_ptr()),
            MS_SCARD_PROV_W,
            PROV_RSA_FULL,
            CRYPT_SILENT,
        )
    };
    if ok.is_err() {
        let err = unsafe { GetLastError().0 };
        return Err(SmartCardError::from_win32(
            err,
            &format!("CryptAcquireContextW({container})"),
        ));
    }
    let _prov_guard = CryptProvGuard(h_prov);

    let pin_ascii = pin.to_ascii_bytes_nul().map_err(|e| SmartCardError {
        status: NTSTATUS(STATUS_SMARTCARD_WRONG_PIN),
        substatus: NTSTATUS(0),
        detail: e.to_string(),
    })?;

    // PIV authentication key (slot 9A) maps to AT_KEYEXCHANGE in Microsoft Base Smart Card CSP;
    // fall back to AT_SIGNATURE if AT_KEYEXCHANGE is absent.
    let (key_spec, _key_guard, h_key) = acquire_key_with_pin(h_prov, pin_ascii.as_slice())?;

    // Read DER-encoded leaf certificate from the smart card key container.
    let mut cert_len: u32 = 0;
    if unsafe { CryptGetKeyParam(h_key, KP_CERTIFICATE, None, &mut cert_len, 0) }.is_err()
        || cert_len == 0
    {
        let err = unsafe { GetLastError().0 };
        return Err(SmartCardError::from_win32(
            err,
            "CryptGetKeyParam(KP_CERTIFICATE size)",
        ));
    }
    let mut cert_der = vec![0u8; cert_len as usize];
    if unsafe {
        CryptGetKeyParam(
            h_key,
            KP_CERTIFICATE,
            Some(cert_der.as_mut_ptr()),
            &mut cert_len,
            0,
        )
    }
    .is_err()
    {
        let err = unsafe { GetLastError().0 };
        return Err(SmartCardError::from_win32(
            err,
            "CryptGetKeyParam(KP_CERTIFICATE)",
        ));
    }
    cert_der.truncate(cert_len as usize);

    // Mandatory cryptographic challenge-response to prove live private key possession.
    let mut challenge = [0u8; 32];
    let rand_status =
        unsafe { BCryptGenRandom(None, &mut challenge, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if rand_status != STATUS_SUCCESS {
        return Err(SmartCardError {
            status: NTSTATUS(STATUS_LOGON_FAILURE),
            substatus: rand_status,
            detail: format!("BCryptGenRandom failed: 0x{:08X}", rand_status.0 as u32),
        });
    }

    let mut h_hash: usize = 0;
    if unsafe { CryptCreateHash(h_prov, CALG_SHA_256, 0, 0, &mut h_hash) }.is_err() {
        let err = unsafe { GetLastError().0 };
        return Err(SmartCardError::from_win32(err, "CryptCreateHash(SHA256)"));
    }
    let _hash_guard = CryptHashGuard(h_hash);

    if unsafe { CryptHashData(h_hash, &challenge, 0) }.is_err() {
        let err = unsafe { GetLastError().0 };
        return Err(SmartCardError::from_win32(err, "CryptHashData"));
    }

    let mut sig_len: u32 = 0;
    if unsafe { CryptSignHashW(h_hash, key_spec, PCWSTR::null(), 0, None, &mut sig_len) }.is_err()
        || sig_len == 0
    {
        let err = unsafe { GetLastError().0 };
        return Err(SmartCardError::from_win32(err, "CryptSignHashW(size)"));
    }
    let mut signature = vec![0u8; sig_len as usize];
    if unsafe {
        CryptSignHashW(
            h_hash,
            key_spec,
            PCWSTR::null(),
            0,
            Some(signature.as_mut_ptr()),
            &mut sig_len,
        )
    }
    .is_err()
    {
        let err = unsafe { GetLastError().0 };
        return Err(SmartCardError::from_win32(err, "CryptSignHashW"));
    }
    signature.truncate(sig_len as usize);

    // Verify the smart card signature independently in software against the cert's public key.
    verify_challenge_signature(&cert_der, &challenge, &signature).map_err(|msg| {
        log_error!("LSA", "Challenge-response verification failed: {}", msg);
        SmartCardError {
            status: NTSTATUS(STATUS_LOGON_FAILURE),
            substatus: NTSTATUS(0),
            detail: msg,
        }
    })?;

    log_info!(
        "LSA",
        "Smart card challenge-response succeeded (reader='{}', cert_bytes={})",
        reader_name,
        cert_der.len()
    );
    Ok(cert_der)
}

fn acquire_key_with_pin(
    h_prov: usize,
    pin_ascii_nul: &[u8],
) -> Result<(u32, CryptKeyGuard, usize), SmartCardError> {
    let attempts = [
        (AT_KEYEXCHANGE, PP_KEYEXCHANGE_PIN, "AT_KEYEXCHANGE"),
        (AT_SIGNATURE, PP_SIGNATURE_PIN, "AT_SIGNATURE"),
    ];

    let mut last_err = 0u32;
    for (key_spec, pin_param, label) in attempts {
        if unsafe { CryptSetProvParam(h_prov, pin_param, pin_ascii_nul.as_ptr(), 0) }.is_err() {
            let err = unsafe { GetLastError().0 };
            log_warn!(
                "LSA",
                "CryptSetProvParam({}) failed: 0x{:08X}",
                label,
                err
            );
            last_err = err;
            if err == SCARD_W_WRONG_CHV || err == SCARD_W_CHV_BLOCKED {
                return Err(SmartCardError::from_win32(err, "CryptSetProvParam"));
            }
            continue;
        }

        let mut h_key: usize = 0;
        if unsafe { CryptGetUserKey(h_prov, key_spec.0, &mut h_key) }.is_ok() {
            return Ok((key_spec.0, CryptKeyGuard(h_key), h_key));
        }
        last_err = unsafe { GetLastError().0 };
        log_warn!("LSA", "CryptGetUserKey({}) failed: 0x{:08X}", label, last_err);
    }

    Err(SmartCardError::from_win32(last_err, "acquire_key_with_pin"))
}

/// Verifies a CryptoAPI SHA-256 RSA signature over `challenge` against the public key in `cert_der`.
pub fn verify_challenge_signature(
    cert_der: &[u8],
    challenge: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let cert_ctx =
        unsafe { CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, cert_der) };
    if cert_ctx.is_null() {
        return Err("CertCreateCertificateContext failed".to_string());
    }
    struct CertGuard(*const windows::Win32::Security::Cryptography::CERT_CONTEXT);
    impl Drop for CertGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CertFreeCertificateContext(Some(self.0));
            }
        }
    }
    let _cert_guard = CertGuard(cert_ctx);

    let mut h_verify_prov: usize = 0;
    unsafe {
        CryptAcquireContextW(
            &mut h_verify_prov,
            PCWSTR::null(),
            MS_ENH_RSA_AES_PROV_W,
            PROV_RSA_AES,
            CRYPT_VERIFYCONTEXT,
        )
    }
    .map_err(|e| format!("CryptAcquireContextW(VERIFYCONTEXT): {e}"))?;
    let _prov_guard = CryptProvGuard(h_verify_prov);

    let mut h_pub_key: usize = 0;
    let pub_key_info = unsafe { &(*(*cert_ctx).pCertInfo).SubjectPublicKeyInfo };
    unsafe {
        CryptImportPublicKeyInfo(
            h_verify_prov,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            pub_key_info,
            &mut h_pub_key,
        )
    }
    .map_err(|e| format!("CryptImportPublicKeyInfo: {e}"))?;
    let _key_guard = CryptKeyGuard(h_pub_key);

    let mut h_hash: usize = 0;
    unsafe { CryptCreateHash(h_verify_prov, CALG_SHA_256, 0, 0, &mut h_hash) }
        .map_err(|e| format!("CryptCreateHash(verify): {e}"))?;
    let _hash_guard = CryptHashGuard(h_hash);

    unsafe { CryptHashData(h_hash, challenge, 0) }
        .map_err(|e| format!("CryptHashData(verify): {e}"))?;

    unsafe { CryptVerifySignatureW(h_hash, signature, h_pub_key, PCWSTR::null(), 0) }
        .map_err(|e| format!("CryptVerifySignatureW failed: {e}"))?;

    Ok(())
}

const _: () = ();
