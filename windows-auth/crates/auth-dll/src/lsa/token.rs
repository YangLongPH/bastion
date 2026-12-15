use std::ffi::c_void;
use windows::Win32::Foundation::{
    GetLastError, ERROR_INSUFFICIENT_BUFFER, FILETIME, LUID, NTSTATUS, STATUS_SUCCESS,
};
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserGetGroups, NetUserGetInfo, NetUserGetLocalGroups, GROUP_USERS_INFO_0,
    GROUP_USERS_INFO_1, LG_INCLUDE_INDIRECT, MAX_PREFERRED_LENGTH, UF_ACCOUNTDISABLE, UF_LOCKOUT,
    USER_INFO_4,
};
use windows::Win32::Security::Authentication::Identity::{
    LsaTokenInformationV2, MsV1_0InteractiveProfile, LSA_SECPKG_FUNCTION_TABLE,
    LSA_TOKEN_INFORMATION_TYPE, LSA_TOKEN_INFORMATION_V1, LSA_UNICODE_STRING,
    MSV1_0_INTERACTIVE_PROFILE, SECPKG_PRIMARY_CRED, SECPKG_SUPPLEMENTAL_CRED_ARRAY,
};
use windows::Win32::Security::{
    AllocateLocallyUniqueId, CopySid, GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount,
    InitializeSid, LookupAccountNameW, PSID, SID_AND_ATTRIBUTES, SID_IDENTIFIER_AUTHORITY,
    SID_NAME_USE, SidTypeUser, TOKEN_GROUPS,
};
use windows::Win32::System::SystemInformation::GetSystemTime;
use windows::Win32::System::SystemServices::{SE_GROUP_ENABLED, SE_GROUP_ENABLED_BY_DEFAULT};
use windows::Win32::System::Time::SystemTimeToFileTime;
use windows::Win32::System::WindowsProgramming::GetComputerNameW;
use windows_core::{PCWSTR, PWSTR};
use winscardauth_common::{from_utf16_null, log_info, log_warn, to_utf16_null};

pub type LsaClientRequest = *const *const c_void;

const NERR_USER_NOT_FOUND: u32 = 2221;
const TIMEQ_FOREVER: u32 = u32::MAX;

const STATUS_NO_SUCH_USER: i32 = -1073741724; // 0xC0000064
const STATUS_ACCOUNT_RESTRICTION: i32 = -1073741714; // 0xC000006E
const STATUS_ACCOUNT_DISABLED: i32 = -1073741710; // 0xC0000072
const STATUS_ACCOUNT_LOCKED_OUT: i32 = -1073741260; // 0xC0000234
const STATUS_ACCOUNT_EXPIRED: i32 = -1073741421; // 0xC0000193
const STATUS_INVALID_LOGON_HOURS: i32 = -1073741713; // 0xC000006F
const STATUS_INSUFFICIENT_RESOURCES: i32 = -1073741670; // 0xC000009A
const STATUS_LOGON_FAILURE: i32 = -1073741715; // 0xC000006D

struct NetApiBufferGuard(*mut u8);
impl Drop for NetApiBufferGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = NetApiBufferFree(Some(self.0.cast()));
            }
        }
    }
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn unix_secs_to_filetime(secs: u32) -> i64 {
    (secs as i64) * 10_000_000 + 116_444_736_000_000_000
}

fn get_local_computer_name() -> Result<String, NTSTATUS> {
    let mut buf = [0u16; 64];
    let mut len = buf.len() as u32;
    unsafe { GetComputerNameW(Some(PWSTR(buf.as_mut_ptr())), &mut len) }
        .map_err(|_| NTSTATUS(STATUS_LOGON_FAILURE))?;
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

unsafe fn lsa_alloc(dispatch: &LSA_SECPKG_FUNCTION_TABLE, size: usize) -> Option<*mut c_void> {
    let f = dispatch.AllocateLsaHeap?;
    let p = unsafe { f(size as u32) };
    if !p.is_null() {
        unsafe { std::ptr::write_bytes(p.cast::<u8>(), 0, size) };
    }
    Some(p)
}

unsafe fn lsa_free(dispatch: &LSA_SECPKG_FUNCTION_TABLE, ptr: *mut c_void) {
    if !ptr.is_null() {
        if let Some(f) = dispatch.FreeLsaHeap {
            unsafe { f(ptr) };
        }
    }
}

unsafe fn alloc_lsa_unicode_string(
    dispatch: &LSA_SECPKG_FUNCTION_TABLE,
    s: &str,
) -> Option<*mut LSA_UNICODE_STRING> {
    let wide = to_utf16_null(s);
    let char_len = wide.len() - 1;
    let byte_len = char_len * 2;
    let max_byte_len = wide.len() * 2;
    if max_byte_len > u16::MAX as usize {
        return None;
    }

    let us_ptr = unsafe { lsa_alloc(dispatch, std::mem::size_of::<LSA_UNICODE_STRING>()) }?
        .cast::<LSA_UNICODE_STRING>();
    let buf_ptr = unsafe { lsa_alloc(dispatch, max_byte_len) };
    let Some(buf_ptr) = buf_ptr else {
        unsafe { lsa_free(dispatch, us_ptr.cast()) };
        return None;
    };
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr().cast::<u8>(), buf_ptr.cast::<u8>(), max_byte_len);
        (*us_ptr) = LSA_UNICODE_STRING {
            Length: byte_len as u16,
            MaximumLength: max_byte_len as u16,
            Buffer: PWSTR(buf_ptr.cast::<u16>()),
        };
    }
    Some(us_ptr)
}

unsafe fn fill_inline_unicode_string(
    dispatch: &LSA_SECPKG_FUNCTION_TABLE,
    s: &str,
) -> Option<LSA_UNICODE_STRING> {
    let wide = to_utf16_null(s);
    let char_len = wide.len() - 1;
    let byte_len = char_len * 2;
    let max_byte_len = wide.len() * 2;
    if max_byte_len > u16::MAX as usize {
        return None;
    }
    let buf_ptr = unsafe { lsa_alloc(dispatch, max_byte_len) }?;
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr().cast::<u8>(), buf_ptr.cast::<u8>(), max_byte_len);
    }
    Some(LSA_UNICODE_STRING {
        Length: byte_len as u16,
        MaximumLength: max_byte_len as u16,
        Buffer: PWSTR(buf_ptr.cast::<u16>()),
    })
}

fn lookup_sid(name: &str) -> Result<(Vec<u8>, SID_NAME_USE), u32> {
    let name_w = to_utf16_null(name);
    let mut sid_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut use_type = SID_NAME_USE::default();

    let first = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name_w.as_ptr()),
            None,
            &mut sid_len,
            None,
            &mut dom_len,
            &mut use_type,
        )
    };
    if first.is_ok() {
        return Err(13);
    }
    let err = unsafe { GetLastError().0 };
    if err != ERROR_INSUFFICIENT_BUFFER.0 || sid_len == 0 {
        return Err(err);
    }

    let mut sid_buf = vec![0u8; sid_len as usize];
    let mut dom_buf = vec![0u16; dom_len as usize + 1];
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name_w.as_ptr()),
            Some(PSID(sid_buf.as_mut_ptr().cast())),
            &mut sid_len,
            Some(PWSTR(dom_buf.as_mut_ptr())),
            &mut dom_len,
            &mut use_type,
        )
    }
    .map_err(|_| unsafe { GetLastError().0 })?;

    let actual_len = unsafe { GetLengthSid(PSID(sid_buf.as_ptr() as *mut c_void)) } as usize;
    sid_buf.truncate(actual_len);
    Ok((sid_buf, use_type))
}

fn build_primary_group_sid(user_sid: &[u8], primary_group_rid: u32) -> Result<Vec<u8>, NTSTATUS> {
    let psid = PSID(user_sid.as_ptr() as *mut c_void);
    let sub_count = unsafe { *GetSidSubAuthorityCount(psid) } as usize;
    if sub_count < 2 {
        return Err(NTSTATUS(STATUS_LOGON_FAILURE));
    }

    // Domain SID has sub_count - 1 subauthorities; primary group replaces the last RID.
    let mut out = vec![0u8; user_sid.len()];
    let out_psid = PSID(out.as_mut_ptr().cast());
    let nt_auth = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 5],
    };
    let domain_auth = unsafe {
        let mut a = nt_auth;
        std::ptr::copy_nonoverlapping(
            windows::Win32::Security::GetSidIdentifierAuthority(psid),
            &mut a,
            1,
        );
        a
    };
    unsafe { InitializeSid(out_psid, &domain_auth, sub_count as u8) }
        .map_err(|_| NTSTATUS(STATUS_LOGON_FAILURE))?;

    for i in 0..(sub_count - 1) {
        let val = unsafe { *GetSidSubAuthority(psid, i as u32) };
        unsafe { *GetSidSubAuthority(out_psid, i as u32) = val };
    }
    unsafe { *GetSidSubAuthority(out_psid, (sub_count - 1) as u32) = primary_group_rid };
    Ok(out)
}

fn check_account_restrictions(
    info: &USER_INFO_4,
    username: &str,
    sub_status: &mut NTSTATUS,
) -> Result<i64, NTSTATUS> {
    if (info.usri4_flags & UF_ACCOUNTDISABLE).0 != 0 {
        log_warn!("LSA", "User '{}' account is disabled", username);
        *sub_status = NTSTATUS(STATUS_ACCOUNT_DISABLED);
        return Err(NTSTATUS(STATUS_ACCOUNT_RESTRICTION));
    }
    if (info.usri4_flags & UF_LOCKOUT).0 != 0 {
        log_warn!("LSA", "User '{}' account is locked out", username);
        *sub_status = NTSTATUS(STATUS_ACCOUNT_LOCKED_OUT);
        return Err(NTSTATUS(STATUS_ACCOUNT_RESTRICTION));
    }

    let st = unsafe { GetSystemTime() };
    let mut ft = FILETIME::default();
    unsafe { SystemTimeToFileTime(&st, &mut ft) }.map_err(|_| NTSTATUS(STATUS_LOGON_FAILURE))?;
    let now_ft = ((ft.dwHighDateTime as i64) << 32) | (ft.dwLowDateTime as i64);

    let mut expiration = i64::MAX;
    if info.usri4_acct_expires != TIMEQ_FOREVER {
        let acct_exp_ft = unix_secs_to_filetime(info.usri4_acct_expires);
        if acct_exp_ft <= now_ft {
            log_warn!("LSA", "User '{}' account has expired", username);
            *sub_status = NTSTATUS(STATUS_ACCOUNT_EXPIRED);
            return Err(NTSTATUS(STATUS_ACCOUNT_RESTRICTION));
        }
        expiration = acct_exp_ft;
    }

    if !info.usri4_logon_hours.is_null() {
        let hours = unsafe { std::slice::from_raw_parts(info.usri4_logon_hours, 21) };
        let bit_pos = (st.wDayOfWeek as usize) * 24 + (st.wHour as usize);
        if bit_pos < 168 && ((hours[bit_pos / 8] >> (bit_pos % 8)) & 1) == 0 {
            log_warn!("LSA", "User '{}' outside permitted logon hours", username);
            *sub_status = NTSTATUS(STATUS_INVALID_LOGON_HOURS);
            return Err(NTSTATUS(STATUS_ACCOUNT_RESTRICTION));
        }
    }

    Ok(expiration)
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn build_local_logon_result(
    dispatch: &LSA_SECPKG_FUNCTION_TABLE,
    client_request: LsaClientRequest,
    username: &str,
    profile_buffer: *mut *mut c_void,
    profile_buffer_length: *mut u32,
    logon_id: *mut LUID,
    sub_status: *mut NTSTATUS,
    token_information_type: *mut LSA_TOKEN_INFORMATION_TYPE,
    token_information: *mut *mut c_void,
    account_name_out: *mut *mut LSA_UNICODE_STRING,
    authenticating_authority_out: *mut *mut LSA_UNICODE_STRING,
    machine_name_out: *mut *mut LSA_UNICODE_STRING,
    primary_credentials_out: *mut SECPKG_PRIMARY_CRED,
    supplemental_credentials_out: *mut *mut SECPKG_SUPPLEMENTAL_CRED_ARRAY,
) -> NTSTATUS {
    let computer_name = match get_local_computer_name() {
        Ok(n) => n,
        Err(st) => return st,
    };

    let username_w = to_utf16_null(username);
    let mut user_info_raw: *mut u8 = std::ptr::null_mut();
    let net_rc = unsafe { NetUserGetInfo(PCWSTR::null(), PCWSTR(username_w.as_ptr()), 4, &mut user_info_raw) };
    if net_rc != 0 || user_info_raw.is_null() {
        log_warn!(
            "LSA",
            "NetUserGetInfo('{}') failed: {}",
            username,
            net_rc
        );
        return if net_rc == NERR_USER_NOT_FOUND {
            NTSTATUS(STATUS_NO_SUCH_USER)
        } else {
            NTSTATUS(STATUS_LOGON_FAILURE)
        };
    }
    let _user_info_guard = NetApiBufferGuard(user_info_raw);
    let user_info = unsafe { &*(user_info_raw.cast::<USER_INFO_4>()) };

    let mut local_sub_status = STATUS_SUCCESS;
    let expiration_time = match check_account_restrictions(user_info, username, &mut local_sub_status)
    {
        Ok(exp) => exp,
        Err(st) => {
            if !sub_status.is_null() {
                unsafe { *sub_status = local_sub_status };
            }
            return st;
        }
    };

    // Qualify with local computer name so LookupAccountNameW cannot match a non-local principal.
    let qualified_user = format!("{computer_name}\\{username}");
    let (user_sid, sid_use) = match lookup_sid(&qualified_user) {
        Ok(pair) => pair,
        Err(e) => {
            log_warn!("LSA", "LookupAccountNameW('{}') failed: {}", qualified_user, e);
            return NTSTATUS(STATUS_NO_SUCH_USER);
        }
    };
    if sid_use != SidTypeUser {
        log_warn!(
            "LSA",
            "Principal '{}' is not a local user account (SidType={})",
            qualified_user,
            sid_use.0
        );
        return NTSTATUS(STATUS_NO_SUCH_USER);
    }

    let primary_group_sid = match build_primary_group_sid(&user_sid, user_info.usri4_primary_group_id)
    {
        Ok(s) => s,
        Err(st) => return st,
    };

    // Collect global and local groups for this user.
    let mut group_sids: Vec<(Vec<u8>, u32)> = Vec::new();

    let mut grp_raw: *mut u8 = std::ptr::null_mut();
    let mut grp_read = 0u32;
    let mut grp_total = 0u32;
    if unsafe {
        NetUserGetGroups(
            PCWSTR::null(),
            PCWSTR(username_w.as_ptr()),
            1,
            &mut grp_raw,
            MAX_PREFERRED_LENGTH,
            &mut grp_read,
            &mut grp_total,
        )
    } == 0
        && !grp_raw.is_null()
    {
        let _g = NetApiBufferGuard(grp_raw);
        let entries = unsafe {
            std::slice::from_raw_parts(grp_raw.cast::<GROUP_USERS_INFO_1>(), grp_read as usize)
        };
        for entry in entries {
            if let Some(name) = unsafe { winscardauth_common::read_pcwstr_bounded(entry.grui1_name.0, 256) } {
                let qualified_grp = format!("{computer_name}\\{name}");
                if let Ok((sid, _)) = lookup_sid(&qualified_grp).or_else(|_| lookup_sid(&name)) {
                    group_sids.push((sid, entry.grui1_attributes));
                }
            }
        }
    }

    let mut lgrp_raw: *mut u8 = std::ptr::null_mut();
    let mut lgrp_read = 0u32;
    let mut lgrp_total = 0u32;
    if unsafe {
        NetUserGetLocalGroups(
            PCWSTR::null(),
            PCWSTR(username_w.as_ptr()),
            0,
            LG_INCLUDE_INDIRECT,
            &mut lgrp_raw,
            MAX_PREFERRED_LENGTH,
            &mut lgrp_read,
            &mut lgrp_total,
        )
    } == 0
        && !lgrp_raw.is_null()
    {
        let _lg = NetApiBufferGuard(lgrp_raw);
        let entries = unsafe {
            std::slice::from_raw_parts(lgrp_raw.cast::<GROUP_USERS_INFO_0>(), lgrp_read as usize)
        };
        for entry in entries {
            if let Some(name) = unsafe { winscardauth_common::read_pcwstr_bounded(entry.grui0_name.0, 256) } {
                if let Ok((sid, _)) = lookup_sid(&name) {
                    let attrs = SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT;
                    group_sids.push((sid, attrs as u32));
                }
            }
        }
    }

    // Build single contiguous LSA_TOKEN_INFORMATION_V2 allocation (same layout as V1).
    let v2_size = align8(std::mem::size_of::<LSA_TOKEN_INFORMATION_V1>());
    let user_sid_size = align8(user_sid.len());
    let pg_sid_size = align8(primary_group_sid.len());
    let extra_sa = group_sids.len().saturating_sub(1);
    let tg_size = align8(
        std::mem::size_of::<TOKEN_GROUPS>() + extra_sa * std::mem::size_of::<SID_AND_ATTRIBUTES>(),
    );
    let all_grp_sids_size: usize = group_sids.iter().map(|(s, _)| align8(s.len())).sum();
    let total_token_size = v2_size + user_sid_size + pg_sid_size + tg_size + all_grp_sids_size;

    let Some(token_base) = (unsafe { lsa_alloc(dispatch, total_token_size) }) else {
        return NTSTATUS(STATUS_INSUFFICIENT_RESOURCES);
    };

    let v2 = token_base.cast::<LSA_TOKEN_INFORMATION_V1>();
    let mut cursor = unsafe { token_base.cast::<u8>().add(v2_size) };

    let user_sid_dst = cursor;
    unsafe { CopySid(user_sid.len() as u32, PSID(user_sid_dst.cast()), PSID(user_sid.as_ptr() as *mut c_void)) }
        .map_err(|_| ()).ok();
    cursor = unsafe { cursor.add(user_sid_size) };

    let pg_sid_dst = cursor;
    unsafe { CopySid(primary_group_sid.len() as u32, PSID(pg_sid_dst.cast()), PSID(primary_group_sid.as_ptr() as *mut c_void)) }
        .map_err(|_| ()).ok();
    cursor = unsafe { cursor.add(pg_sid_size) };

    let tg_ptr = cursor.cast::<TOKEN_GROUPS>();
    cursor = unsafe { cursor.add(tg_size) };

    unsafe {
        (*v2).ExpirationTime = expiration_time;
        (*v2).User.User.Sid = PSID(user_sid_dst.cast());
        (*v2).User.User.Attributes = 0;
        (*v2).PrimaryGroup.PrimaryGroup = PSID(pg_sid_dst.cast());
        (*v2).Groups = tg_ptr;
        (*v2).Privileges = std::ptr::null_mut();
        (*v2).Owner.Owner = PSID::default();
        (*v2).DefaultDacl.DefaultDacl = std::ptr::null_mut();

        (*tg_ptr).GroupCount = group_sids.len() as u32;
        let groups_arr = &raw mut (*tg_ptr).Groups as *mut SID_AND_ATTRIBUTES;
        for (i, (sid, attrs)) in group_sids.iter().enumerate() {
            let dst = cursor;
            let _ = CopySid(
                sid.len() as u32,
                PSID(dst.cast()),
                PSID(sid.as_ptr() as *mut c_void),
            );
            (*groups_arr.add(i)) = SID_AND_ATTRIBUTES {
                Sid: PSID(dst.cast()),
                Attributes: *attrs,
            };
            cursor = cursor.add(align8(sid.len()));
        }
    }

    // Create LogonId and LSA Logon Session.
    let mut luid = LUID::default();
    if unsafe { AllocateLocallyUniqueId(&mut luid) }.is_err() {
        unsafe { lsa_free(dispatch, token_base) };
        return NTSTATUS(STATUS_INSUFFICIENT_RESOURCES);
    }
    let Some(create_session) = dispatch.CreateLogonSession else {
        unsafe { lsa_free(dispatch, token_base) };
        return NTSTATUS(STATUS_LOGON_FAILURE);
    };
    let st = unsafe { create_session(&mut luid) };
    if st != STATUS_SUCCESS {
        unsafe { lsa_free(dispatch, token_base) };
        return st;
    }

    // Allocate MSV1_0_INTERACTIVE_PROFILE in client address space.
    if !profile_buffer.is_null() {
        if let Err(st) = unsafe {
            build_client_profile(
                dispatch,
                client_request,
                user_info,
                &computer_name,
                profile_buffer,
                profile_buffer_length,
            )
        } {
            if let Some(del) = dispatch.DeleteLogonSession {
                unsafe { let _ = del(&mut luid); }
            }
            unsafe { lsa_free(dispatch, token_base) };
            return st;
        }
    }

    // Populate AccountName, AuthenticatingAuthority, MachineName, PrimaryCredentials, SupplementalCredentials.
    let Some(acc_us) = (unsafe { alloc_lsa_unicode_string(dispatch, username) }) else {
        if let Some(del) = dispatch.DeleteLogonSession {
            unsafe { let _ = del(&mut luid); }
        }
        unsafe { lsa_free(dispatch, token_base) };
        return NTSTATUS(STATUS_INSUFFICIENT_RESOURCES);
    };
    let Some(auth_us) = (unsafe { alloc_lsa_unicode_string(dispatch, &computer_name) }) else {
        if let Some(del) = dispatch.DeleteLogonSession {
            unsafe { let _ = del(&mut luid); }
        }
        unsafe { lsa_free(dispatch, token_base) };
        return NTSTATUS(STATUS_INSUFFICIENT_RESOURCES);
    };
    let Some(mach_us) = (unsafe { alloc_lsa_unicode_string(dispatch, &computer_name) }) else {
        if let Some(del) = dispatch.DeleteLogonSession {
            unsafe { let _ = del(&mut luid); }
        }
        unsafe { lsa_free(dispatch, token_base) };
        return NTSTATUS(STATUS_INSUFFICIENT_RESOURCES);
    };

    if !primary_credentials_out.is_null() {
        let dom_inline = unsafe { fill_inline_unicode_string(dispatch, &computer_name) }
            .unwrap_or_default();
        let downlevel_inline =
            unsafe { fill_inline_unicode_string(dispatch, username) }.unwrap_or_default();
        let user_sid_copy = unsafe { lsa_alloc(dispatch, user_sid.len()) };
        let psid_copy = if let Some(p) = user_sid_copy {
            unsafe {
                let _ = CopySid(
                    user_sid.len() as u32,
                    PSID(p),
                    PSID(user_sid.as_ptr() as *mut c_void),
                );
            }
            PSID(p)
        } else {
            PSID::default()
        };
        unsafe {
            (*primary_credentials_out) = SECPKG_PRIMARY_CRED {
                LogonId: luid,
                DomainName: dom_inline,
                DownlevelName: downlevel_inline,
                UserSid: psid_copy,
                ..Default::default()
            };
        }
    }

    if !supplemental_credentials_out.is_null() {
        if let Some(supp) =
            unsafe { lsa_alloc(dispatch, std::mem::size_of::<SECPKG_SUPPLEMENTAL_CRED_ARRAY>()) }
        {
            unsafe {
                (*supp.cast::<SECPKG_SUPPLEMENTAL_CRED_ARRAY>()).CredentialCount = 0;
                *supplemental_credentials_out = supp.cast();
            }
        }
    }

    unsafe {
        if !sub_status.is_null() {
            *sub_status = STATUS_SUCCESS;
        }
        *logon_id = luid;
        *token_information_type = LsaTokenInformationV2;
        *token_information = token_base;
        *account_name_out = acc_us;
        *authenticating_authority_out = auth_us;
        *machine_name_out = mach_us;
    }

    log_info!(
        "LSA",
        "Created logon session LUID=0x{:x}:{:08x} for local user '{}' (groups={})",
        luid.HighPart,
        luid.LowPart,
        username,
        group_sids.len()
    );
    STATUS_SUCCESS
}

unsafe fn build_client_profile(
    dispatch: &LSA_SECPKG_FUNCTION_TABLE,
    client_request: LsaClientRequest,
    user_info: &USER_INFO_4,
    computer_name: &str,
    profile_buffer: *mut *mut c_void,
    profile_buffer_length: *mut u32,
) -> Result<(), NTSTATUS> {
    let alloc_client = dispatch
        .AllocateClientBuffer
        .ok_or(NTSTATUS(STATUS_LOGON_FAILURE))?;
    let copy_client = dispatch
        .CopyToClientBuffer
        .ok_or(NTSTATUS(STATUS_LOGON_FAILURE))?;

    let full_name = unsafe {
        winscardauth_common::read_pcwstr_bounded(user_info.usri4_full_name.0, 256)
            .unwrap_or_default()
    };
    let server_u16 = to_utf16_null(computer_name);
    let full_u16 = to_utf16_null(&full_name);

    let hdr_size = align8(std::mem::size_of::<MSV1_0_INTERACTIVE_PROFILE>());
    let server_bytes = server_u16.len() * 2;
    let full_bytes = full_u16.len() * 2;
    let total_size = hdr_size + server_bytes + full_bytes;

    let mut client_ptr: *mut c_void = std::ptr::null_mut();
    let st = unsafe { alloc_client(client_request, total_size as u32, &mut client_ptr) };
    if st != STATUS_SUCCESS || client_ptr.is_null() {
        return Err(if st != STATUS_SUCCESS {
            st
        } else {
            NTSTATUS(STATUS_INSUFFICIENT_RESOURCES)
        });
    }

    let mut local_buf = vec![0u8; total_size];
    let server_client_addr = unsafe { client_ptr.cast::<u8>().add(hdr_size) };
    let full_client_addr = unsafe { server_client_addr.add(server_bytes) };

    unsafe {
        std::ptr::copy_nonoverlapping(
            server_u16.as_ptr().cast::<u8>(),
            local_buf.as_mut_ptr().add(hdr_size),
            server_bytes,
        );
        std::ptr::copy_nonoverlapping(
            full_u16.as_ptr().cast::<u8>(),
            local_buf.as_mut_ptr().add(hdr_size + server_bytes),
            full_bytes,
        );
    }

    let profile = MSV1_0_INTERACTIVE_PROFILE {
        MessageType: MsV1_0InteractiveProfile,
        LogonCount: user_info.usri4_num_logons as u16,
        BadPasswordCount: user_info.usri4_bad_pw_count as u16,
        LogonTime: unix_secs_to_filetime(user_info.usri4_last_logon),
        LogoffTime: if user_info.usri4_acct_expires == TIMEQ_FOREVER {
            i64::MAX
        } else {
            unix_secs_to_filetime(user_info.usri4_acct_expires)
        },
        KickOffTime: if user_info.usri4_acct_expires == TIMEQ_FOREVER {
            i64::MAX
        } else {
            unix_secs_to_filetime(user_info.usri4_acct_expires)
        },
        PasswordLastSet: (user_info.usri4_password_age as i64) * 10_000_000,
        PasswordCanChange: 0,
        PasswordMustChange: i64::MAX,
        LogonScript: LSA_UNICODE_STRING::default(),
        HomeDirectory: LSA_UNICODE_STRING::default(),
        FullName: LSA_UNICODE_STRING {
            Length: ((full_u16.len() - 1) * 2) as u16,
            MaximumLength: full_bytes as u16,
            Buffer: PWSTR(full_client_addr.cast::<u16>()),
        },
        ProfilePath: LSA_UNICODE_STRING::default(),
        HomeDirectoryDrive: LSA_UNICODE_STRING::default(),
        LogonServer: LSA_UNICODE_STRING {
            Length: ((server_u16.len() - 1) * 2) as u16,
            MaximumLength: server_bytes as u16,
            Buffer: PWSTR(server_client_addr.cast::<u16>()),
        },
        UserFlags: 0,
    };

    unsafe {
        std::ptr::copy_nonoverlapping(
            (&profile as *const MSV1_0_INTERACTIVE_PROFILE).cast::<u8>(),
            local_buf.as_mut_ptr(),
            std::mem::size_of::<MSV1_0_INTERACTIVE_PROFILE>(),
        );
    }

    let copy_st = unsafe {
        copy_client(
            client_request,
            total_size as u32,
            client_ptr,
            local_buf.as_ptr().cast::<c_void>().cast_mut(),
        )
    };
    if copy_st != STATUS_SUCCESS {
        if let Some(free_client) = dispatch.FreeClientBuffer {
            unsafe { let _ = free_client(client_request, client_ptr); }
        }
        return Err(copy_st);
    }

    unsafe {
        *profile_buffer = client_ptr;
        if !profile_buffer_length.is_null() {
            *profile_buffer_length = total_size as u32;
        }
    }
    Ok(())
}

// Keep from_utf16_null available if needed
#[allow(dead_code)]
fn _keep_helper(s: &[u16]) -> String {
    from_utf16_null(s)
}
