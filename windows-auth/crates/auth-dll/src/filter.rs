use std::ffi::c_void;
use windows::Win32::Foundation::{E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY};
use windows::Win32::System::Com::CoTaskMemAlloc;
use windows::Win32::UI::Shell::{
    ICredentialProviderFilter, ICredentialProviderFilter_Impl,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, CREDENTIAL_PROVIDER_USAGE_SCENARIO, CPUS_LOGON,
    CPUS_UNLOCK_WORKSTATION,
};
use windows_core::{implement, BOOL, GUID};
use winscardauth_common::config::read_reader_name;
use winscardauth_common::protocol::serialize_auth_logon;
use winscardauth_common::{log_info, log_warn, CLSID_PROVIDER};

use crate::com_factory::{dll_add_ref, dll_release};
use crate::kerb_parse::{extract_pin_from_bytes, lookup_our_auth_package_id};
use crate::scard_detect::find_matching_reader;

/// Built-in Windows Smartcard Credential Provider (Win10/Server 2019/2022): {8FD7E19C-3BF7-489B-A72C-846AB3678C96}
const CLSID_WIN_SMARTCARD_PROVIDER_V2: GUID =
    GUID::from_u128(0x8FD7E19C_3BF7_489B_A72C_846AB3678C96);

/// Built-in Windows Smartcard Credential Provider: {8BF9A910-A8FF-457F-999F-A5CA10B4A885}
const CLSID_WIN_SMARTCARD_PROVIDER: GUID =
    GUID::from_u128(0x8BF9A910_A8FF_457F_999F_A5CA10B4A885);

/// Built-in Windows Smartcard PIN Provider: {94596C7E-3744-41CE-893E-BBF09122F76A}
const CLSID_WIN_SMARTCARD_PIN_PROVIDER: GUID =
    GUID::from_u128(0x94596C7E_3744_41CE_893E_BBF09122F76A);

/// Built-in Windows Cert / Smartcard V2 Provider: {1B283861-754F-4022-AD47-A5EAAA618894}
const CLSID_WIN_SMARTCARD_READER_PROVIDER: GUID =
    GUID::from_u128(0x1B283861_754F_4022_AD47_A5EAAA618894);

#[implement(ICredentialProviderFilter)]
pub struct WinScardFilter;

impl WinScardFilter {
    pub fn new() -> Self {
        dll_add_ref();
        Self
    }
}

impl Drop for WinScardFilter {
    fn drop(&mut self) {
        dll_release();
    }
}

impl ICredentialProviderFilter_Impl for WinScardFilter_Impl {
    fn Filter(
        &self,
        cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO,
        _dwflags: u32,
        rgclsidproviders: *const GUID,
        rgballow: *mut BOOL,
        cproviders: u32,
    ) -> windows_core::Result<()> {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> windows_core::Result<()> {
            if cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION {
                return Ok(());
            }
            if rgclsidproviders.is_null() || rgballow.is_null() || cproviders == 0 {
                return Ok(());
            }

            let target_reader = read_reader_name();
            let reader_found = find_matching_reader(&target_reader);

            let providers =
                unsafe { std::slice::from_raw_parts(rgclsidproviders, cproviders as usize) };
            let allow =
                unsafe { std::slice::from_raw_parts_mut(rgballow, cproviders as usize) };

            log_info!(
                "FILTER",
                "Filter(cpus={}, cProviders={}, reader_present={})",
                cpus.0,
                cproviders,
                reader_found.is_some()
            );

            if reader_found.is_none() {
                return Ok(());
            }

            for (idx, clsid) in providers.iter().enumerate() {
                if *clsid == CLSID_WIN_SMARTCARD_PROVIDER_V2
                    || *clsid == CLSID_WIN_SMARTCARD_PROVIDER
                    || *clsid == CLSID_WIN_SMARTCARD_PIN_PROVIDER
                    || *clsid == CLSID_WIN_SMARTCARD_READER_PROVIDER
                {
                    allow[idx] = BOOL(0);
                    log_info!("FILTER", "Blocked built-in smart card provider {:?}", clsid);
                } else {
                    log_info!("FILTER", "Allowed provider [{}]: {:?}", idx, clsid);
                }
            }

            Ok(())
        }));

        match res {
            Ok(r) => r,
            Err(_) => Ok(()),
        }
    }

    fn UpdateRemoteCredential(
        &self,
        pcpcsin: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        pcpcsout: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    ) -> windows_core::Result<()> {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> windows_core::Result<()> {
            if pcpcsin.is_null() || pcpcsout.is_null() {
                return Err(E_INVALIDARG.into());
            }

            let in_ser = unsafe { &*pcpcsin };
            log_info!(
                "FILTER",
                "UpdateRemoteCredential called: pkg={}, clsid={:?}, cb={}",
                in_ser.ulAuthenticationPackage,
                in_ser.clsidCredentialProvider,
                in_ser.cbSerialization
            );

            let target_reader = read_reader_name();
            let Some(matched_reader) = find_matching_reader(&target_reader) else {
                log_info!("FILTER", "Target reader '{}' not present; ignoring remote cred", target_reader);
                return Err(E_NOTIMPL.into());
            };

            if in_ser.rgbSerialization.is_null() || in_ser.cbSerialization == 0 {
                return Err(E_NOTIMPL.into());
            }

            let in_bytes = unsafe {
                std::slice::from_raw_parts(
                    in_ser.rgbSerialization,
                    in_ser.cbSerialization as usize,
                )
            };
            let Some(pin) = extract_pin_from_bytes(in_bytes) else {
                log_warn!("FILTER", "Could not extract PIN from remote serialization");
                return Err(E_NOTIMPL.into());
            };

            let pkg_id = match lookup_our_auth_package_id() {
                Ok(id) => id,
                Err(status) => {
                    log_warn!(
                        "FILTER",
                        "LsaLookupAuthenticationPackage failed: 0x{:08X}",
                        status as u32
                    );
                    return Err(E_NOTIMPL.into());
                }
            };

            let reader_u16: Vec<u16> = matched_reader.encode_utf16().collect();
            let payload = match serialize_auth_logon(pin.as_slice(), &reader_u16) {
                Ok(p) => p,
                Err(e) => {
                    log_warn!("FILTER", "serialize_auth_logon failed: {}", e);
                    return Err(E_NOTIMPL.into());
                }
            };

            let buf_ptr = unsafe { CoTaskMemAlloc(payload.len()) } as *mut u8;
            if buf_ptr.is_null() {
                return Err(E_OUTOFMEMORY.into());
            }
            unsafe {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), buf_ptr, payload.len());
                *pcpcsout = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION {
                    ulAuthenticationPackage: pkg_id,
                    clsidCredentialProvider: CLSID_PROVIDER,
                    cbSerialization: payload.len() as u32,
                    rgbSerialization: buf_ptr,
                };
            }

            log_info!(
                "FILTER",
                "Rewrote remote credential for pkg_id={} reader='{}' ({} bytes)",
                pkg_id,
                matched_reader,
                payload.len()
            );
            Ok(())
        }));

        match res {
            Ok(r) => r,
            Err(_) => Err(E_NOTIMPL.into()),
        }
    }
}

// Keep unused import check quiet if c_void not needed directly
const _: Option<*mut c_void> = None;
