use std::cell::RefCell;
use windows::Win32::Foundation::{E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, S_OK};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree};
use windows::Win32::UI::Shell::{
    ICredentialProvider, ICredentialProviderCredential, ICredentialProviderCredentialEvents,
    ICredentialProviderCredential_Impl, ICredentialProviderEvents, ICredentialProvider_Impl,
    CPFS_DISPLAY_IN_BOTH, CPFS_HIDDEN, CPFT_LARGE_TEXT, CPGSR_NO_CREDENTIAL_NOT_FINISHED,
    CPGSR_RETURN_CREDENTIAL_FINISHED, CPSI_ERROR, CPSI_NONE, CPUS_LOGON, CPUS_UNLOCK_WORKSTATION,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR,
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE, CREDENTIAL_PROVIDER_FIELD_STATE,
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE, CREDENTIAL_PROVIDER_NO_DEFAULT,
    CREDENTIAL_PROVIDER_STATUS_ICON, CREDENTIAL_PROVIDER_USAGE_SCENARIO,
};
use windows_core::{implement, BOOL, GUID, PCWSTR, PWSTR};
use winscardauth_common::config::read_reader_name;
use winscardauth_common::protocol::{
    deserialize_auth_logon, serialize_auth_logon, SecretUtf16,
};
use winscardauth_common::{log_info, log_warn, to_utf16_null, CLSID_PROVIDER};

use crate::com_factory::{dll_add_ref, dll_release};
use crate::kerb_parse::{extract_pin_from_bytes, lookup_our_auth_package_id};
use crate::scard_detect::find_matching_reader;

const FIELD_TITLE: u32 = 0;
const FIELD_SUBTITLE: u32 = 1;
const NUM_FIELDS: u32 = 2;

struct ProviderState {
    cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO,
    pin: Option<SecretUtf16>,
    reader: Option<String>,
    cred: Option<ICredentialProviderCredential>,
}

#[implement(ICredentialProvider)]
pub struct WinScardProvider {
    state: RefCell<ProviderState>,
}

impl WinScardProvider {
    pub fn new() -> Self {
        dll_add_ref();
        Self {
            state: RefCell::new(ProviderState {
                cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO(0),
                pin: None,
                reader: None,
                cred: None,
            }),
        }
    }
}

impl Drop for WinScardProvider {
    fn drop(&mut self) {
        dll_release();
    }
}

fn co_alloc_wide(s: &str) -> windows_core::Result<PWSTR> {
    let wide = to_utf16_null(s);
    let byte_len = wide.len() * 2;
    let ptr = unsafe { CoTaskMemAlloc(byte_len) } as *mut u16;
    if ptr.is_null() {
        return Err(E_OUTOFMEMORY.into());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
    }
    Ok(PWSTR(ptr))
}

impl ICredentialProvider_Impl for WinScardProvider_Impl {
    fn SetUsageScenario(
        &self,
        cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO,
        dwflags: u32,
    ) -> windows_core::Result<()> {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            log_info!(
                "PROVIDER",
                "SetUsageScenario(cpus={}, flags=0x{:08X})",
                cpus.0,
                dwflags
            );
            if cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION {
                return Err(E_NOTIMPL.into());
            }
            if let Ok(mut st) = self.state.try_borrow_mut() {
                st.cpus = cpus;
            }
            Ok(())
        }));
        res.unwrap_or_else(|_| Err(E_NOTIMPL.into()))
    }

    fn SetSerialization(
        &self,
        pcpcs: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    ) -> windows_core::Result<()> {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> windows_core::Result<()> {
            if pcpcs.is_null() {
                return Err(E_INVALIDARG.into());
            }
            let ser = unsafe { &*pcpcs };
            log_info!(
                "PROVIDER",
                "SetSerialization called: pkg={}, clsid={:?}, cb={}",
                ser.ulAuthenticationPackage,
                ser.clsidCredentialProvider,
                ser.cbSerialization
            );

            if ser.rgbSerialization.is_null() || ser.cbSerialization == 0 {
                return Ok(());
            }

            let target_reader = read_reader_name();
            let bytes = unsafe {
                std::slice::from_raw_parts(ser.rgbSerialization, ser.cbSerialization as usize)
            };

            let (pin, reader) = if let Ok((p, r)) = deserialize_auth_logon(bytes) {
                (p, r)
            } else if let Some(p) = extract_pin_from_bytes(bytes) {
                let Some(matched) = find_matching_reader(&target_reader) else {
                    log_info!(
                        "PROVIDER",
                        "SetSerialization ignored: target reader '{}' not present",
                        target_reader
                    );
                    return Ok(());
                };
                (p, matched)
            } else {
                log_warn!("PROVIDER", "SetSerialization: no smart card PIN found");
                return Ok(());
            };

            if let Ok(mut st) = self.state.try_borrow_mut() {
                let cred: ICredentialProviderCredential = WinScardCredential::new(
                    SecretUtf16::from_vec(pin.as_slice().to_vec()),
                    reader.clone(),
                )
                .into();
                st.pin = Some(pin);
                st.reader = Some(reader.clone());
                st.cred = Some(cred);
                log_info!("PROVIDER", "Prepared auto-logon credential for reader '{}'", reader);
            }
            Ok(())
        }));
        res.unwrap_or_else(|_| Err(E_NOTIMPL.into()))
    }

    fn Advise(
        &self,
        _pcpe: windows_core::Ref<ICredentialProviderEvents>,
        _upadvisecontext: usize,
    ) -> windows_core::Result<()> {
        Ok(())
    }

    fn UnAdvise(&self) -> windows_core::Result<()> {
        Ok(())
    }

    fn GetFieldDescriptorCount(&self) -> windows_core::Result<u32> {
        Ok(NUM_FIELDS)
    }

    fn GetFieldDescriptorAt(
        &self,
        dwindex: u32,
    ) -> windows_core::Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if dwindex >= NUM_FIELDS {
                return Err(E_INVALIDARG.into());
            }
            let ptr = unsafe {
                CoTaskMemAlloc(std::mem::size_of::<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR>())
            } as *mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR;
            if ptr.is_null() {
                return Err(E_OUTOFMEMORY.into());
            }

            let label = if dwindex == FIELD_TITLE {
                "Smart Card Sign-in"
            } else {
                "Authenticating virtual smart card..."
            };
            let label_ptr = match co_alloc_wide(label) {
                Ok(p) => p,
                Err(e) => {
                    unsafe { CoTaskMemFree(Some(ptr.cast())) };
                    return Err(e);
                }
            };

            unsafe {
                *ptr = CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR {
                    dwFieldID: dwindex,
                    cpft: CPFT_LARGE_TEXT,
                    pszLabel: label_ptr,
                    guidFieldType: GUID::zeroed(),
                };
            }
            Ok(ptr)
        }));
        res.unwrap_or_else(|_| Err(E_INVALIDARG.into()))
    }

    fn GetCredentialCount(
        &self,
        pdwcount: *mut u32,
        pdwdefault: *mut u32,
        pbautologonwithdefault: *mut BOOL,
    ) -> windows_core::Result<()> {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if pdwcount.is_null() || pdwdefault.is_null() || pbautologonwithdefault.is_null() {
                return Err(E_INVALIDARG.into());
            }

            let has_cred = self
                .state
                .try_borrow()
                .map(|st| st.cred.is_some())
                .unwrap_or(false);

            unsafe {
                if has_cred {
                    *pdwcount = 1;
                    *pdwdefault = 0;
                    *pbautologonwithdefault = BOOL(1);
                } else {
                    *pdwcount = 0;
                    *pdwdefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
                    *pbautologonwithdefault = BOOL(0);
                }
            }
            log_info!(
                "PROVIDER",
                "GetCredentialCount -> count={}, auto_logon={}",
                if has_cred { 1 } else { 0 },
                has_cred
            );
            Ok(())
        }));
        res.unwrap_or_else(|_| Err(E_INVALIDARG.into()))
    }

    fn GetCredentialAt(&self, dwindex: u32) -> windows_core::Result<ICredentialProviderCredential> {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if dwindex != 0 {
                return Err(E_INVALIDARG.into());
            }
            let st = self.state.try_borrow().map_err(|_| E_INVALIDARG)?;
            st.cred.clone().ok_or_else(|| E_INVALIDARG.into())
        }));
        res.unwrap_or_else(|_| Err(E_INVALIDARG.into()))
    }
}

#[implement(ICredentialProviderCredential)]
pub struct WinScardCredential {
    pin: RefCell<SecretUtf16>,
    reader: String,
}

impl WinScardCredential {
    pub fn new(pin: SecretUtf16, reader: String) -> Self {
        dll_add_ref();
        Self {
            pin: RefCell::new(pin),
            reader,
        }
    }
}

impl Drop for WinScardCredential {
    fn drop(&mut self) {
        dll_release();
    }
}

impl ICredentialProviderCredential_Impl for WinScardCredential_Impl {
    fn Advise(
        &self,
        _pcpce: windows_core::Ref<ICredentialProviderCredentialEvents>,
    ) -> windows_core::Result<()> {
        Ok(())
    }

    fn UnAdvise(&self) -> windows_core::Result<()> {
        Ok(())
    }

    fn SetSelected(&self) -> windows_core::Result<BOOL> {
        Ok(BOOL(1))
    }

    fn SetDeselected(&self) -> windows_core::Result<()> {
        Ok(())
    }

    fn GetFieldState(
        &self,
        dwfieldid: u32,
        pcpfs: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        pcpfis: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> windows_core::Result<()> {
        if dwfieldid >= NUM_FIELDS || pcpfs.is_null() || pcpfis.is_null() {
            return Err(E_INVALIDARG.into());
        }
        unsafe {
            *pcpfs = if dwfieldid == FIELD_TITLE {
                CPFS_DISPLAY_IN_BOTH
            } else {
                CPFS_HIDDEN
            };
            *pcpfis = CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE(0);
        }
        Ok(())
    }

    fn GetStringValue(&self, dwfieldid: u32) -> windows_core::Result<PWSTR> {
        match dwfieldid {
            FIELD_TITLE => co_alloc_wide("Smart Card Sign-in"),
            FIELD_SUBTITLE => co_alloc_wide("Virtual Smart Card"),
            _ => Err(E_INVALIDARG.into()),
        }
    }

    fn GetBitmapValue(&self, _dwfieldid: u32) -> windows_core::Result<HBITMAP> {
        Err(E_NOTIMPL.into())
    }

    fn GetCheckboxValue(
        &self,
        _dwfieldid: u32,
        _pbchecked: *mut BOOL,
        _ppszlabel: *mut PWSTR,
    ) -> windows_core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn GetSubmitButtonValue(&self, _dwfieldid: u32) -> windows_core::Result<u32> {
        Err(E_NOTIMPL.into())
    }

    fn GetComboBoxValueCount(
        &self,
        _dwfieldid: u32,
        _pcitems: *mut u32,
        _pdwselecteditem: *mut u32,
    ) -> windows_core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn GetComboBoxValueAt(&self, _dwfieldid: u32, _dwitem: u32) -> windows_core::Result<PWSTR> {
        Err(E_NOTIMPL.into())
    }

    fn SetStringValue(&self, _dwfieldid: u32, _psz: &PCWSTR) -> windows_core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn SetCheckboxValue(&self, _dwfieldid: u32, _bchecked: BOOL) -> windows_core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn SetComboBoxSelectedValue(&self, _dwfieldid: u32, _dwselecteditem: u32) -> windows_core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn CommandLinkClicked(&self, _dwfieldid: u32) -> windows_core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn GetSerialization(
        &self,
        pcpgsr: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        pcpcs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        ppszoptionalstatustext: *mut PWSTR,
        pcpsioptionalstatusicon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> windows_core::Result<()> {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> windows_core::Result<()> {
            if pcpgsr.is_null() || pcpcs.is_null() {
                return Err(E_INVALIDARG.into());
            }
            if !ppszoptionalstatustext.is_null() {
                unsafe { *ppszoptionalstatustext = PWSTR::null() };
            }
            if !pcpsioptionalstatusicon.is_null() {
                unsafe { *pcpsioptionalstatusicon = CPSI_NONE };
            }

            let pkg_id = match lookup_our_auth_package_id() {
                Ok(id) => id,
                Err(status) => {
                    log_warn!(
                        "PROVIDER",
                        "GetSerialization: LsaLookupAuthenticationPackage failed 0x{:08X}",
                        status as u32
                    );
                    unsafe { *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED };
                    return Ok(());
                }
            };

            let pin = self.pin.borrow();
            if pin.is_empty() {
                unsafe { *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED };
                return Ok(());
            }

            let reader_u16: Vec<u16> = self.reader.encode_utf16().collect();
            let payload = serialize_auth_logon(pin.as_slice(), &reader_u16)
                .map_err(|_| E_INVALIDARG)?;

            let buf_ptr = unsafe { CoTaskMemAlloc(payload.len()) } as *mut u8;
            if buf_ptr.is_null() {
                return Err(E_OUTOFMEMORY.into());
            }
            unsafe {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), buf_ptr, payload.len());
                *pcpcs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION {
                    ulAuthenticationPackage: pkg_id,
                    clsidCredentialProvider: CLSID_PROVIDER,
                    cbSerialization: payload.len() as u32,
                    rgbSerialization: buf_ptr,
                };
                *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
            }

            log_info!(
                "PROVIDER",
                "GetSerialization returning {} bytes for pkg_id={} reader='{}'",
                payload.len(),
                pkg_id,
                self.reader
            );
            Ok(())
        }));
        res.unwrap_or_else(|_| Err(E_INVALIDARG.into()))
    }

    fn ReportResult(
        &self,
        ntsstatus: windows::Win32::Foundation::NTSTATUS,
        ntssubstatus: windows::Win32::Foundation::NTSTATUS,
        ppszoptionalstatustext: *mut PWSTR,
        pcpsioptionalstatusicon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> windows_core::Result<()> {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            log_info!(
                "PROVIDER",
                "ReportResult(status=0x{:08X}, substatus=0x{:08X})",
                ntsstatus.0 as u32,
                ntssubstatus.0 as u32
            );
            if ntsstatus.0 < 0 {
                let msg = match ntsstatus.0 as u32 {
                    0xC0000064 => "Local user account not found.",
                    0xC000006E => "Account is disabled, locked, or restricted.",
                    0xC000006D => "Smart card certificate or challenge verification failed.",
                    0xC0000380 => "Smart card PIN was rejected.",
                    _ => "Smart card sign-in failed.",
                };
                if !ppszoptionalstatustext.is_null() {
                    if let Ok(p) = co_alloc_wide(msg) {
                        unsafe { *ppszoptionalstatustext = p };
                    }
                }
                if !pcpsioptionalstatusicon.is_null() {
                    unsafe { *pcpsioptionalstatusicon = CPSI_ERROR };
                }
            }
            Ok(())
        }));
        res.unwrap_or(Ok(()))
    }
}

const _: windows_core::HRESULT = S_OK;
