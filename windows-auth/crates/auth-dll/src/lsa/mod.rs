pub mod cert;
pub mod smartcard;
pub mod token;

use std::ffi::c_void;
use std::sync::OnceLock;
use windows::Win32::Foundation::{LUID, NTSTATUS, STATUS_SUCCESS};
use windows::Win32::Security::Authentication::Identity::{
    LSA_SECPKG_FUNCTION_TABLE, LSA_STRING, LSA_TOKEN_INFORMATION_TYPE, LSA_UNICODE_STRING,
    SECPKG_PRIMARY_CRED, SECPKG_SUPPLEMENTAL_CRED_ARRAY, SECURITY_LOGON_TYPE,
};
use token::LsaClientRequest;
use windows_core::PSTR;
use winscardauth_common::config::read_trusted_ca_der;
use winscardauth_common::protocol::deserialize_auth_logon;
use winscardauth_common::{log_error, log_info, log_warn, PACKAGE_NAME_A};

const STATUS_NOT_SUPPORTED: i32 = -1073741637; // 0xC00000BB
const STATUS_INVALID_PARAMETER: i32 = -1073741811; // 0xC000000D
const STATUS_LOGON_FAILURE: i32 = -1073741715; // 0xC000006D

/// Safe wrapper storing the LSA dispatch table pointer provided at boot.
struct DispatchHolder(*const LSA_SECPKG_FUNCTION_TABLE);
unsafe impl Send for DispatchHolder {}
unsafe impl Sync for DispatchHolder {}

static LSA_DISPATCH: OnceLock<DispatchHolder> = OnceLock::new();

fn get_dispatch() -> Option<&'static LSA_SECPKG_FUNCTION_TABLE> {
    let holder = LSA_DISPATCH.get()?;
    if holder.0.is_null() {
        None
    } else {
        Some(unsafe { &*holder.0 })
    }
}

pub unsafe fn initialize_package(
    package_id: u32,
    dispatch_table: *const LSA_SECPKG_FUNCTION_TABLE,
    auth_package_name: *mut *mut LSA_STRING,
) -> NTSTATUS {
    if dispatch_table.is_null() || auth_package_name.is_null() {
        return NTSTATUS(STATUS_INVALID_PARAMETER);
    }

    let _ = LSA_DISPATCH.set(DispatchHolder(dispatch_table));
    let dispatch = unsafe { &*dispatch_table };

    let Some(alloc_lsa) = dispatch.AllocateLsaHeap else {
        return NTSTATUS(STATUS_INVALID_PARAMETER);
    };

    let str_struct = unsafe { alloc_lsa(std::mem::size_of::<LSA_STRING>() as u32) }.cast::<LSA_STRING>();
    let str_buf = unsafe { alloc_lsa(PACKAGE_NAME_A.len() as u32) }.cast::<u8>();
    if str_struct.is_null() || str_buf.is_null() {
        if let Some(free_lsa) = dispatch.FreeLsaHeap {
            if !str_struct.is_null() {
                unsafe { free_lsa(str_struct.cast()) };
            }
            if !str_buf.is_null() {
                unsafe { free_lsa(str_buf.cast()) };
            }
        }
        return NTSTATUS(-1073741670); // STATUS_INSUFFICIENT_RESOURCES
    }

    unsafe {
        std::ptr::copy_nonoverlapping(PACKAGE_NAME_A.as_ptr(), str_buf, PACKAGE_NAME_A.len());
        (*str_struct) = LSA_STRING {
            Length: (PACKAGE_NAME_A.len() - 1) as u16,
            MaximumLength: PACKAGE_NAME_A.len() as u16,
            Buffer: PSTR(str_buf),
        };
        *auth_package_name = str_struct;
    }

    log_info!(
        "LSA",
        "LsaApInitializePackage succeeded (package_id={})",
        package_id
    );
    STATUS_SUCCESS
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn logon_user_ex2(
    client_request: LsaClientRequest,
    logon_type: SECURITY_LOGON_TYPE,
    auth_info: *mut c_void,
    _client_auth_base: *mut c_void,
    auth_info_len: u32,
    profile_buffer: *mut *mut c_void,
    profile_buffer_length: *mut u32,
    logon_id: *mut LUID,
    sub_status: *mut NTSTATUS,
    token_information_type: *mut LSA_TOKEN_INFORMATION_TYPE,
    token_information: *mut *mut c_void,
    account_name: *mut *mut LSA_UNICODE_STRING,
    authenticating_authority: *mut *mut LSA_UNICODE_STRING,
    machine_name: *mut *mut LSA_UNICODE_STRING,
    primary_credentials: *mut SECPKG_PRIMARY_CRED,
    supplemental_credentials: *mut *mut SECPKG_SUPPLEMENTAL_CRED_ARRAY,
) -> NTSTATUS {
    let Some(dispatch) = get_dispatch() else {
        log_error!("LSA", "LsaApLogonUserEx2 called before initialize");
        return NTSTATUS(STATUS_LOGON_FAILURE);
    };

    if !sub_status.is_null() {
        unsafe { *sub_status = STATUS_SUCCESS };
    }
    if auth_info.is_null() || auth_info_len == 0 {
        return NTSTATUS(STATUS_INVALID_PARAMETER);
    }

    log_info!(
        "LSA",
        "LsaApLogonUserEx2 enter (logon_type={}, auth_len={})",
        logon_type.0,
        auth_info_len
    );

    let raw_bytes = unsafe { std::slice::from_raw_parts(auth_info.cast::<u8>(), auth_info_len as usize) };
    let (pin, reader_name) = match deserialize_auth_logon(raw_bytes) {
        Ok(pair) => pair,
        Err(e) => {
            log_warn!("LSA", "Invalid auth payload: {}", e);
            return NTSTATUS(STATUS_INVALID_PARAMETER);
        }
    };

    let ca_der = match read_trusted_ca_der() {
        Ok(ca) => ca,
        Err(err) => {
            log_error!("LSA", "Failed to read TrustedCA from registry (err={})", err);
            return NTSTATUS(STATUS_LOGON_FAILURE);
        }
    };

    let cert_der = match smartcard::read_cert_and_prove_possession(dispatch, &pin, &reader_name) {
        Ok(der) => der,
        Err(err) => {
            log_warn!("LSA", "Smart card auth failed: {}", err.detail);
            if !sub_status.is_null() {
                unsafe { *sub_status = err.substatus };
            }
            return err.status;
        }
    };
    drop(pin);

    let username = match cert::validate_certificate_and_extract_username(&cert_der, &ca_der) {
        Ok(u) => u,
        Err(msg) => {
            log_warn!("LSA", "Certificate validation failed: {}", msg);
            return NTSTATUS(STATUS_LOGON_FAILURE);
        }
    };

    let status = unsafe {
        token::build_local_logon_result(
            dispatch,
            client_request,
            &username,
            profile_buffer,
            profile_buffer_length,
            logon_id,
            sub_status,
            token_information_type,
            token_information,
            account_name,
            authenticating_authority,
            machine_name,
            primary_credentials,
            supplemental_credentials,
        )
    };
    if status != STATUS_SUCCESS {
        log_warn!(
            "LSA",
            "Local token build failed for '{}' (status=0x{:08X})",
            username,
            status.0 as u32
        );
    }
    status
}

pub fn logon_terminated(logon_id: *const LUID) {
    if !logon_id.is_null() {
        let l = unsafe { *logon_id };
        log_info!("LSA", "LsaApLogonTerminated LUID=0x{:x}:{:08x}", l.HighPart, l.LowPart);
    }
}

pub fn call_package_unsupported() -> NTSTATUS {
    NTSTATUS(STATUS_NOT_SUPPORTED)
}
