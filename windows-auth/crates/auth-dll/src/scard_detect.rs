use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::Security::Credentials::{
    SCardEstablishContext, SCardGetStatusChangeW, SCardListReadersW, SCardReleaseContext,
    SCARD_READERSTATEW, SCARD_SCOPE_USER, SCARD_STATE_PRESENT, SCARD_STATE_UNAWARE,
};
use windows_core::PCWSTR;
use winscardauth_common::{from_utf16_null, log_info, log_warn, to_utf16_null};

struct ScardCtxGuard(usize);

impl Drop for ScardCtxGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = SCardReleaseContext(self.0);
            }
        }
    }
}

/// Checks if a reader matching `target_reader` is visible in the current session's WinSCard context.
/// Also checks whether a smart card is present in that reader.
pub fn find_matching_reader(target_reader: &str) -> Option<String> {
    let mut ctx: usize = 0;
    let rc = unsafe { SCardEstablishContext(SCARD_SCOPE_USER, None, None, &mut ctx) };
    if rc != ERROR_SUCCESS.0 as i32 && rc != 0 {
        log_warn!(
            "SCARD",
            "SCardEstablishContext(USER) failed: 0x{:08X}",
            rc as u32
        );
        return None;
    }
    let _guard = ScardCtxGuard(ctx);

    let mut cch_readers: u32 = 0;
    let rc = unsafe { SCardListReadersW(ctx, PCWSTR::null(), None, &mut cch_readers) };
    if rc != 0 || cch_readers == 0 {
        return None;
    }

    let mut buf = vec![0u16; cch_readers as usize];
    let rc = unsafe {
        SCardListReadersW(
            ctx,
            PCWSTR::null(),
            Some(windows_core::PWSTR(buf.as_mut_ptr())),
            &mut cch_readers,
        )
    };
    if rc != 0 {
        log_warn!("SCARD", "SCardListReadersW failed: 0x{:08X}", rc as u32);
        return None;
    }

    let mut readers = Vec::new();
    let mut idx = 0;
    let max = (cch_readers as usize).min(buf.len());
    while idx < max {
        let len = buf[idx..max].iter().position(|&c| c == 0).unwrap_or(max - idx);
        if len == 0 {
            break;
        }
        readers.push(from_utf16_null(&buf[idx..idx + len]));
        idx += len + 1;
    }

    if readers.is_empty() {
        return None;
    }

    let target_lower = target_reader.to_ascii_lowercase();
    let target_prefix = format!("{target_lower} ");

    for r in &readers {
        let r_lower = r.to_ascii_lowercase();
        if r_lower == target_lower || r_lower.starts_with(&target_prefix) {
            let wide = to_utf16_null(r);
            let mut states = [SCARD_READERSTATEW {
                szReader: PCWSTR(wide.as_ptr()),
                pvUserData: std::ptr::null_mut(),
                dwCurrentState: SCARD_STATE_UNAWARE,
                dwEventState: Default::default(),
                cbAtr: 0,
                rgbAtr: [0; 36],
            }];
            let st_rc = unsafe { SCardGetStatusChangeW(ctx, 0, states.as_mut_ptr(), 1) };
            let card_present =
                st_rc == 0 && (states[0].dwEventState.0 & SCARD_STATE_PRESENT.0) != 0;
            log_info!(
                "SCARD",
                "Matched reader '{}' (card_present={}, state=0x{:08X})",
                r,
                card_present,
                states[0].dwEventState.0
            );
            return Some(r.clone());
        }
    }

    log_info!(
        "SCARD",
        "No reader matched '{}' among {} readers: {:?}",
        target_reader,
        readers.len(),
        readers
    );
    None
}
