use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE, LUID,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::Cryptography::{
    CertCreateCertificateContext, CertFreeCertificateContext, PKCS_7_ASN_ENCODING,
    X509_ASN_ENCODING,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    DeleteFileW, MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_BINARY, REG_DWORD,
    REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Shutdown::{
    InitiateSystemShutdownExW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_APPLICATION,
    SHTDN_REASON_MINOR_INSTALLATION,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_core::PCWSTR;
use winscardauth_common::{
    from_utf16_null, to_utf16_null, CLSID_FILTER_STR, CLSID_PROVIDER_STR, DEFAULT_READER_NAME,
    DLL_FILENAME, LOG_DIR, PACKAGE_NAME, REG_CONFIG_SUBKEY, REG_VAL_READER_NAME,
    REG_VAL_TRUSTED_CA,
};

const SYSTEM32_DLL_PATH: &str = "C:\\Windows\\System32\\winscardauth.dll";
const REG_LSA_KEY: &str = "SYSTEM\\CurrentControlSet\\Control\\Lsa";
const REG_AUTH_PACKAGES: &str = "Authentication Packages";
const REG_RUN_AS_PPL: &str = "RunAsPPL";
const REG_RDP_TCP_KEY: &str =
    "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp";
const REG_USER_AUTH: &str = "UserAuthentication";
const REG_TS_POLICY_KEY: &str = "SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services";
const REG_RFX_ENABLED: &str = "fEnableVirtualizedGraphics";
const REG_COLOR_DEPTH: &str = "ColorDepth";
const REG_CRED_PROVIDERS: &str =
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers";
const REG_CRED_FILTERS: &str =
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Provider Filters";

struct RegKey(HKEY);
impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        print_usage();
        return Err("missing subcommand".to_string());
    };

    match cmd {
        "install" => cmd_install(&args[1..]),
        "uninstall" => cmd_uninstall(&args[1..]),
        "status" => cmd_status(),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand: {other}"))
        }
    }
}

fn print_usage() {
    println!(
        "winscardauth-setup — Windows smart card local authentication installer\n\
         \n\
         USAGE:\n\
         \x20 winscardauth-setup install --cert <ca.cer> [--reader <name>] [--dll <path>] [-r|--reboot]\n\
         \x20 winscardauth-setup uninstall [-r|--reboot]\n\
         \x20 winscardauth-setup status"
    );
}

fn cmd_install(args: &[String]) -> Result<(), String> {
    let mut cert_path: Option<PathBuf> = None;
    let mut dll_path: Option<PathBuf> = None;
    let mut reader_name = DEFAULT_READER_NAME.to_string();
    let mut reboot = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if let Some(val) = arg.strip_prefix("--cert=") {
            cert_path = Some(PathBuf::from(val));
        } else if arg == "--cert" {
            i += 1;
            cert_path = Some(PathBuf::from(
                args.get(i).ok_or("--cert requires a path")?,
            ));
        } else if let Some(val) = arg.strip_prefix("--reader=") {
            reader_name = val.to_string();
        } else if arg == "--reader" {
            i += 1;
            reader_name = args.get(i).ok_or("--reader requires a value")?.clone();
        } else if let Some(val) = arg.strip_prefix("--dll=") {
            dll_path = Some(PathBuf::from(val));
        } else if arg == "--dll" {
            i += 1;
            dll_path = Some(PathBuf::from(args.get(i).ok_or("--dll requires a path")?));
        } else if arg == "-r" || arg == "--reboot" {
            reboot = true;
        } else {
            return Err(format!("unknown install flag: {arg}"));
        }
        i += 1;
    }

    let cert_path = cert_path.ok_or("missing required --cert <path> argument")?;
    let ca_der = load_and_validate_ca_cert(&cert_path)?;
    println!(
        "Validated cluster CA certificate ({} bytes DER) from {}",
        ca_der.len(),
        cert_path.display()
    );

    let src_dll = match dll_path {
        Some(p) => p,
        None => {
            let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
            exe.parent()
                .ok_or("cannot determine executable directory")?
                .join(DLL_FILENAME)
        }
    };
    if !src_dll.exists() {
        return Err(format!("DLL not found at {}", src_dll.display()));
    }

    ensure_log_directory()?;

    // Copy DLL to System32 (skip if already identical so live CA rotation works without reboot)
    let dst_dll = Path::new(SYSTEM32_DLL_PATH);
    let already_up_to_date = if dst_dll.exists() {
        match (fs::read(&src_dll), fs::read(dst_dll)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    } else {
        false
    };
    if already_up_to_date {
        println!("{SYSTEM32_DLL_PATH} is already up to date");
    } else {
        fs::copy(&src_dll, dst_dll).map_err(|e| {
            format!(
                "failed to copy {} to {SYSTEM32_DLL_PATH}: {e} (hint: run elevated, or reboot if locked)",
                src_dll.display()
            )
        })?;
        println!("Installed {SYSTEM32_DLL_PATH}");
    }

    // Write HKLM\SOFTWARE\WinScardAuth
    reg_set_binary(REG_CONFIG_SUBKEY, REG_VAL_TRUSTED_CA, &ca_der)?;
    reg_set_sz(REG_CONFIG_SUBKEY, REG_VAL_READER_NAME, &reader_name)?;
    println!("Saved trusted CA and reader name ('{reader_name}') to HKLM\\{REG_CONFIG_SUBKEY}");

    // Register COM CLSIDs
    register_clsid(CLSID_PROVIDER_STR, "WinScardAuth Credential Provider")?;
    register_clsid(CLSID_FILTER_STR, "WinScardAuth Credential Provider Filter")?;

    // Register Credential Provider and Filter
    reg_set_sz(
        &format!("{REG_CRED_PROVIDERS}\\{CLSID_PROVIDER_STR}"),
        "",
        "WinScardAuth Credential Provider",
    )?;
    reg_set_sz(
        &format!("{REG_CRED_FILTERS}\\{CLSID_FILTER_STR}"),
        "",
        "WinScardAuth Credential Provider Filter",
    )?;
    println!("Registered Credential Provider and Filter CLSIDs");

    // Add WinScardAuth to LSA Authentication Packages
    add_lsa_auth_package(PACKAGE_NAME)?;
    println!("Registered '{PACKAGE_NAME}' in LSA Authentication Packages");

    // Disable NLA so smart card Credential Provider runs inside RDP session
    reg_set_dword(REG_RDP_TCP_KEY, REG_USER_AUTH, 0)?;
    println!("Set RDP-Tcp\\UserAuthentication = 0 (disabled NLA)");

    // Enable RemoteFX and 32-bit color depth policy required by browser RDP streaming
    reg_set_dword(REG_TS_POLICY_KEY, REG_RFX_ENABLED, 1)?;
    reg_set_dword(REG_TS_POLICY_KEY, REG_COLOR_DEPTH, 5)?;
    println!(
        "Enabled RemoteFX ({REG_RFX_ENABLED}=1, {REG_COLOR_DEPTH}=5) in HKLM\\{REG_TS_POLICY_KEY}"
    );

    if let Ok(Some(ppl)) = reg_get_dword(REG_LSA_KEY, REG_RUN_AS_PPL) {
        if ppl != 0 {
            eprintln!(
                "WARNING: HKLM\\{REG_LSA_KEY}\\{REG_RUN_AS_PPL} is {ppl}. \
                 Unsigned LSA packages will not load unless RunAsPPL = 0."
            );
        }
    }

    if reboot {
        println!("Initiating system reboot...");
        initiate_reboot("WinScardAuth installation complete")?;
    } else {
        println!("Installation complete. Reboot Windows for lsass.exe to load {PACKAGE_NAME}.");
    }
    Ok(())
}

fn cmd_uninstall(args: &[String]) -> Result<(), String> {
    let mut reboot = false;
    for arg in args {
        if arg == "-r" || arg == "--reboot" {
            reboot = true;
        } else {
            return Err(format!("unknown uninstall flag: {arg}"));
        }
    }

    // Remove LSA Authentication Package entry first
    remove_lsa_auth_package(PACKAGE_NAME)?;
    println!("Removed '{PACKAGE_NAME}' from LSA Authentication Packages");

    // Remove Credential Provider, Filter, and CLSIDs
    let _ = reg_delete_tree(&format!("{REG_CRED_PROVIDERS}\\{CLSID_PROVIDER_STR}"));
    let _ = reg_delete_tree(&format!("{REG_CRED_FILTERS}\\{CLSID_FILTER_STR}"));
    let _ = reg_delete_tree(&format!("SOFTWARE\\Classes\\CLSID\\{CLSID_PROVIDER_STR}"));
    let _ = reg_delete_tree(&format!("SOFTWARE\\Classes\\CLSID\\{CLSID_FILTER_STR}"));
    let _ = reg_delete_tree(REG_CONFIG_SUBKEY);
    println!("Cleaned up Credential Provider, Filter, CLSID, and configuration registry keys");

    // Remove DLL (or schedule deletion on reboot if locked by lsass.exe)
    let dll_w = to_utf16_null(SYSTEM32_DLL_PATH);
    let deleted = unsafe { DeleteFileW(PCWSTR(dll_w.as_ptr())).is_ok() };
    if deleted {
        println!("Deleted {SYSTEM32_DLL_PATH}");
    } else {
        unsafe {
            MoveFileExW(
                PCWSTR(dll_w.as_ptr()),
                PCWSTR::null(),
                MOVEFILE_DELAY_UNTIL_REBOOT,
            )
        }
        .map_err(|e| format!("failed to schedule DLL deletion on reboot: {e}"))?;
        println!("Scheduled deletion of {SYSTEM32_DLL_PATH} on next reboot");
    }

    if reboot {
        println!("Initiating system reboot...");
        initiate_reboot("WinScardAuth uninstallation complete")?;
    } else {
        println!("Uninstall complete. Reboot Windows to finish unloading and removing the DLL.");
    }
    Ok(())
}

fn cmd_status() -> Result<(), String> {
    let dll_exists = Path::new(SYSTEM32_DLL_PATH).exists();
    let packages = read_multi_sz(REG_LSA_KEY, REG_AUTH_PACKAGES).unwrap_or_default();
    let lsa_registered = packages
        .iter()
        .any(|p| p.eq_ignore_ascii_case(PACKAGE_NAME));
    let cp_registered = reg_key_exists(&format!("{REG_CRED_PROVIDERS}\\{CLSID_PROVIDER_STR}"));
    let filter_registered = reg_key_exists(&format!("{REG_CRED_FILTERS}\\{CLSID_FILTER_STR}"));
    let ca_len = winscardauth_common::config::read_trusted_ca_der()
        .map(|b| b.len())
        .ok();
    let reader = winscardauth_common::config::read_reader_name();
    let ppl = reg_get_dword(REG_LSA_KEY, REG_RUN_AS_PPL)
        .ok()
        .flatten()
        .unwrap_or(0);
    let nla = reg_get_dword(REG_RDP_TCP_KEY, REG_USER_AUTH)
        .ok()
        .flatten();
    let rfx = reg_get_dword(REG_TS_POLICY_KEY, REG_RFX_ENABLED)
        .ok()
        .flatten();
    let color_depth = reg_get_dword(REG_TS_POLICY_KEY, REG_COLOR_DEPTH)
        .ok()
        .flatten();

    println!("DLL present ({SYSTEM32_DLL_PATH}): {dll_exists}");
    println!("LSA Authentication Package registered: {lsa_registered} (packages: {packages:?})");
    println!("Credential Provider registered: {cp_registered}");
    println!("Credential Provider Filter registered: {filter_registered}");
    println!("Trusted CA configured (DER bytes): {ca_len:?}");
    println!("Configured reader name: {reader}");
    println!("RunAsPPL: {ppl}");
    println!("RDP-Tcp UserAuthentication (NLA): {nla:?}");
    println!("RemoteFX ({REG_RFX_ENABLED}): {rfx:?}");
    println!("RemoteFX {REG_COLOR_DEPTH}: {color_depth:?}");
    Ok(())
}

fn ensure_log_directory() -> Result<(), String> {
    if Path::new(LOG_DIR).exists() {
        return Ok(());
    }
    // Restrict directory ACL to SYSTEM and Built-in Administrators.
    let sddl = to_utf16_null("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)");
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW: {e}"))?;

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    let dir_w = to_utf16_null(LOG_DIR);
    let res = unsafe {
        windows::Win32::Storage::FileSystem::CreateDirectoryW(
            PCWSTR(dir_w.as_ptr()),
            Some(&sa),
        )
    };
    unsafe {
        let _ = windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(
            sd.0,
        )));
    }
    if let Err(e) = res {
        // Fall back to create_dir_all if already exists or race.
        if !Path::new(LOG_DIR).exists() {
            return Err(format!("CreateDirectoryW({LOG_DIR}): {e}"));
        }
    }
    Ok(())
}

fn register_clsid(clsid: &str, desc: &str) -> Result<(), String> {
    let base = format!("SOFTWARE\\Classes\\CLSID\\{clsid}");
    reg_set_sz(&base, "", desc)?;
    let inproc = format!("{base}\\InprocServer32");
    reg_set_sz(&inproc, "", SYSTEM32_DLL_PATH)?;
    reg_set_sz(&inproc, "ThreadingModel", "Apartment")?;
    Ok(())
}

fn open_or_create_key(subkey: &str) -> Result<RegKey, String> {
    let subkey_w = to_utf16_null(subkey);
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW({subkey}) failed: {}", status.0));
    }
    Ok(RegKey(hkey))
}

fn reg_key_exists(subkey: &str) -> bool {
    let subkey_w = to_utf16_null(subkey);
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if status == ERROR_SUCCESS {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        true
    } else {
        false
    }
}

fn reg_set_sz(subkey: &str, name: &str, val: &str) -> Result<(), String> {
    let key = open_or_create_key(subkey)?;
    let name_w = to_utf16_null(name);
    let val_w = to_utf16_null(val);
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(val_w.as_ptr().cast::<u8>(), val_w.len() * 2) };
    let status = unsafe {
        RegSetValueExW(
            key.0,
            if name.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(name_w.as_ptr())
            },
            Some(0),
            REG_SZ,
            Some(bytes),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({subkey}\\{name}) failed: {}", status.0));
    }
    Ok(())
}

fn reg_set_binary(subkey: &str, name: &str, data: &[u8]) -> Result<(), String> {
    let key = open_or_create_key(subkey)?;
    let name_w = to_utf16_null(name);
    let status = unsafe {
        RegSetValueExW(
            key.0,
            PCWSTR(name_w.as_ptr()),
            Some(0),
            REG_BINARY,
            Some(data),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({subkey}\\{name}) failed: {}", status.0));
    }
    Ok(())
}

fn reg_set_dword(subkey: &str, name: &str, val: u32) -> Result<(), String> {
    let key = open_or_create_key(subkey)?;
    let name_w = to_utf16_null(name);
    let bytes = val.to_le_bytes();
    let status = unsafe {
        RegSetValueExW(
            key.0,
            PCWSTR(name_w.as_ptr()),
            Some(0),
            REG_DWORD,
            Some(&bytes),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({subkey}\\{name}) failed: {}", status.0));
    }
    Ok(())
}

fn reg_get_dword(subkey: &str, name: &str) -> Result<Option<u32>, String> {
    let subkey_w = to_utf16_null(subkey);
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return Ok(None);
    }
    let key = RegKey(hkey);
    let name_w = to_utf16_null(name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut buf = [0u8; 4];
    let mut size = 4u32;
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(format!("RegQueryValueExW({subkey}\\{name}) failed: {}", status.0));
    }
    Ok(Some(u32::from_le_bytes(buf)))
}

fn reg_delete_tree(subkey: &str) -> Result<(), String> {
    let subkey_w = to_utf16_null(subkey);
    let status = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(subkey_w.as_ptr())) };
    if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
        return Err(format!("RegDeleteTreeW({subkey}) failed: {}", status.0));
    }
    Ok(())
}

fn read_multi_sz(subkey: &str, name: &str) -> Result<Vec<String>, String> {
    let subkey_w = to_utf16_null(subkey);
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW({subkey}) failed: {}", status.0));
    }
    let key = RegKey(hkey);
    let name_w = to_utf16_null(name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("RegQueryValueExW({subkey}\\{name}) failed: {}", status.0));
    }
    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("RegQueryValueExW({subkey}\\{name}) failed: {}", status.0));
    }
    let u16s: Vec<u16> = buf[..size as usize]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut out = Vec::new();
    let mut start = 0;
    while start < u16s.len() {
        let len = u16s[start..].iter().position(|&c| c == 0).unwrap_or(u16s.len() - start);
        if len == 0 {
            break;
        }
        out.push(from_utf16_null(&u16s[start..start + len]));
        start += len + 1;
    }
    Ok(out)
}

fn write_multi_sz(subkey: &str, name: &str, values: &[String]) -> Result<(), String> {
    let key = open_or_create_key(subkey)?;
    let name_w = to_utf16_null(name);
    let mut u16s = Vec::new();
    for v in values {
        if !v.is_empty() {
            u16s.extend(v.encode_utf16());
            u16s.push(0);
        }
    }
    u16s.push(0);
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(u16s.as_ptr().cast::<u8>(), u16s.len() * 2) };
    let status = unsafe {
        RegSetValueExW(
            key.0,
            PCWSTR(name_w.as_ptr()),
            Some(0),
            REG_MULTI_SZ,
            Some(bytes),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({subkey}\\{name}) failed: {}", status.0));
    }
    Ok(())
}

fn add_lsa_auth_package(pkg: &str) -> Result<(), String> {
    let mut packages = read_multi_sz(REG_LSA_KEY, REG_AUTH_PACKAGES)?;
    if !packages.iter().any(|p| p.eq_ignore_ascii_case(pkg)) {
        packages.push(pkg.to_string());
        write_multi_sz(REG_LSA_KEY, REG_AUTH_PACKAGES, &packages)?;
    }
    Ok(())
}

fn remove_lsa_auth_package(pkg: &str) -> Result<(), String> {
    let mut packages = read_multi_sz(REG_LSA_KEY, REG_AUTH_PACKAGES)?;
    let before = packages.len();
    packages.retain(|p| !p.eq_ignore_ascii_case(pkg));
    if packages.len() != before {
        write_multi_sz(REG_LSA_KEY, REG_AUTH_PACKAGES, &packages)?;
    }
    Ok(())
}

fn load_and_validate_ca_cert(path: &Path) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let der = if let Ok(text) = std::str::from_utf8(&raw) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            extract_pem_cert(text)?
        } else {
            raw
        }
    } else {
        raw
    };

    let ctx = unsafe {
        CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &der)
    };
    if ctx.is_null() {
        return Err("certificate file is not a valid X.509 PEM or DER certificate".to_string());
    }
    unsafe {
        let _ = CertFreeCertificateContext(Some(ctx));
    }
    Ok(der)
}

fn extract_pem_cert(pem: &str) -> Result<Vec<u8>, String> {
    let begin = pem
        .find("-----BEGIN CERTIFICATE-----")
        .ok_or("missing BEGIN CERTIFICATE marker")?;
    let after_begin = &pem[begin + "-----BEGIN CERTIFICATE-----".len()..];
    let end = after_begin
        .find("-----END CERTIFICATE-----")
        .ok_or("missing END CERTIFICATE marker")?;
    let body = &after_begin[..end];
    decode_base64(body)
}

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 byte: 0x{b:02x}")),
        } as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

fn initiate_reboot(reason: &str) -> Result<(), String> {
    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    }
    .map_err(|e| format!("OpenProcessToken: {e}"))?;

    let priv_name = to_utf16_null("SeShutdownPrivilege");
    let mut luid = LUID::default();
    unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(priv_name.as_ptr()), &mut luid) }
        .map_err(|e| {
            unsafe { let _ = CloseHandle(token); }
            format!("LookupPrivilegeValueW: {e}")
        })?;

    let mut tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [windows::Win32::Security::LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    unsafe { AdjustTokenPrivileges(token, false, Some(&mut tp), 0, None, None) }.map_err(|e| {
        unsafe { let _ = CloseHandle(token); }
        format!("AdjustTokenPrivileges: {e}")
    })?;
    unsafe {
        let _ = CloseHandle(token);
    }

    let msg_w = to_utf16_null(reason);
    unsafe {
        InitiateSystemShutdownExW(
            PCWSTR::null(),
            PCWSTR(msg_w.as_ptr()),
            3,
            true,
            true,
            SHTDN_REASON_MAJOR_APPLICATION
                | SHTDN_REASON_MINOR_INSTALLATION
                | SHTDN_REASON_FLAG_PLANNED,
        )
    }
    .map_err(|e| format!("InitiateSystemShutdownExW: {e}"))
}
