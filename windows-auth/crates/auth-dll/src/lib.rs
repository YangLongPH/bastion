mod com_factory;
mod filter;
mod kerb_parse;
pub mod lsa;
mod provider;
mod scard_detect;

use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows::Win32::Foundation::{E_FAIL, HMODULE, LUID, NTSTATUS};
use windows::Win32::Security::Authentication::Identity::{
    LSA_SECPKG_FUNCTION_TABLE, LSA_STRING, LSA_TOKEN_INFORMATION_TYPE, LSA_UNICODE_STRING,
    SECPKG_PRIMARY_CRED, SECPKG_SUPPLEMENTAL_CRED_ARRAY, SECURITY_LOGON_TYPE,
};
use lsa::token::LsaClientRequest;
use windows_core::{BOOL, GUID, HRESULT};

static DLL_HMODULE: AtomicUsize = AtomicUsize::new(0);
const DLL_PROCESS_ATTACH: u32 = 1;
const STATUS_UNSUCCESSFUL: i32 = -1073741823; // 0xC0000001

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HMODULE,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> BOOL {
    if fdw_reason == DLL_PROCESS_ATTACH {
        DLL_HMODULE.store(hinst_dll.0 as usize, Ordering::Relaxed);
    }
    BOOL(1)
}

#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        com_factory::get_class_object(rclsid, riid, ppv)
    }))
    .unwrap_or(E_FAIL)
}

#[no_mangle]
pub unsafe extern "system" fn DllCanUnloadNow() -> HRESULT {
    std::panic::catch_unwind(com_factory::can_unload_now).unwrap_or(E_FAIL)
}

#[no_mangle]
pub unsafe extern "system" fn LsaApInitializePackage(
    authentication_package_id: u32,
    lsa_dispatch_table: *const LSA_SECPKG_FUNCTION_TABLE,
    _database: *const LSA_STRING,
    _confidentiality: *const LSA_STRING,
    authentication_package_name: *mut *mut LSA_STRING,
) -> NTSTATUS {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        lsa::initialize_package(
            authentication_package_id,
            lsa_dispatch_table,
            authentication_package_name,
        )
    }))
    .unwrap_or(NTSTATUS(STATUS_UNSUCCESSFUL))
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "system" fn LsaApLogonUserEx2(
    client_request: LsaClientRequest,
    logon_type: SECURITY_LOGON_TYPE,
    authentication_information: *mut c_void,
    client_authentication_base: *mut c_void,
    authentication_information_length: u32,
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
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        lsa::logon_user_ex2(
            client_request,
            logon_type,
            authentication_information,
            client_authentication_base,
            authentication_information_length,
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
    }))
    .unwrap_or(NTSTATUS(STATUS_UNSUCCESSFUL))
}

#[no_mangle]
pub unsafe extern "system" fn LsaApLogonTerminated(logon_id: *const LUID) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        lsa::logon_terminated(logon_id);
    }));
}

#[no_mangle]
pub unsafe extern "system" fn LsaApCallPackage(
    _client_request: LsaClientRequest,
    _protocol_submit_buffer: *mut c_void,
    _client_buffer_base: *mut c_void,
    _submit_buffer_length: u32,
    _protocol_return_buffer: *mut *mut c_void,
    _return_buffer_length: *mut u32,
    _protocol_status: *mut NTSTATUS,
) -> NTSTATUS {
    lsa::call_package_unsupported()
}

#[no_mangle]
pub unsafe extern "system" fn LsaApCallPackageUntrusted(
    _client_request: LsaClientRequest,
    _protocol_submit_buffer: *mut c_void,
    _client_buffer_base: *mut c_void,
    _submit_buffer_length: u32,
    _protocol_return_buffer: *mut *mut c_void,
    _return_buffer_length: *mut u32,
    _protocol_status: *mut NTSTATUS,
) -> NTSTATUS {
    lsa::call_package_unsupported()
}

#[no_mangle]
pub unsafe extern "system" fn LsaApCallPackagePassthrough(
    _client_request: LsaClientRequest,
    _protocol_submit_buffer: *mut c_void,
    _client_buffer_base: *mut c_void,
    _submit_buffer_length: u32,
    _protocol_return_buffer: *mut *mut c_void,
    _return_buffer_length: *mut u32,
    _protocol_status: *mut NTSTATUS,
) -> NTSTATUS {
    lsa::call_package_unsupported()
}
