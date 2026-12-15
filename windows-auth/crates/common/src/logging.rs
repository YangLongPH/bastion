use crate::{to_utf16_null, LOG_DIR, LOG_FILE};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::sync::Mutex;
use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::System::Diagnostics::Debug::OutputDebugStringW;
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThreadId};
use windows_core::PCWSTR;

static LOG_LOCK: Mutex<()> = Mutex::new(());

/// Logs a formatted line to `C:\ProgramData\WinScardAuth\winscardauth.log` and `OutputDebugStringW`.
/// Never panics and never blocks indefinitely; callers must never pass secret PINs or keys.
pub fn log_line(component: &str, level: &str, msg: &str) {
    let st: SYSTEMTIME = unsafe { GetLocalTime() };
    let pid = unsafe { GetCurrentProcessId() };
    let tid = unsafe { GetCurrentThreadId() };

    let line = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} [pid={}:tid={}] [{}] [{}] {}\r\n",
        st.wYear,
        st.wMonth,
        st.wDay,
        st.wHour,
        st.wMinute,
        st.wSecond,
        st.wMilliseconds,
        pid,
        tid,
        component,
        level,
        msg
    );

    let wide = to_utf16_null(&format!("[WinScardAuth/{component}/{level}] {msg}\n"));
    unsafe {
        OutputDebugStringW(PCWSTR(wide.as_ptr()));
    }

    let _guard = LOG_LOCK.lock().ok();
    let _ = std::fs::create_dir_all(LOG_DIR);
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        .share_mode(0x7)
        .open(LOG_FILE)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

#[macro_export]
macro_rules! log_info {
    ($comp:expr, $($arg:tt)*) => {
        $crate::logging::log_line($comp, "INFO", &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_warn {
    ($comp:expr, $($arg:tt)*) => {
        $crate::logging::log_line($comp, "WARN", &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_error {
    ($comp:expr, $($arg:tt)*) => {
        $crate::logging::log_line($comp, "ERROR", &format!($($arg)*))
    };
}
