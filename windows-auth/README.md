# Windows Smart Card Local Authentication (`winscardauth`)

Clean-room, open-source Windows LSA Authentication Package, COM Credential Provider, Credential Provider Filter, and installer for passwordless smart-card RDP authentication into local (non-Active Directory) Windows accounts.

## Overview

Windows natively routes smart-card RDP logons through Active Directory / Kerberos (`KerbSmartCardLogon`). On standalone or workgroup Windows machines without AD, smart-card logon fails because there is no domain controller to validate the certificate or map it to a local SAM account.

`winscardauth` bridges that gap for local accounts:

1. **Credential Provider Filter (`ICredentialProviderFilter`)**
   - Detects when the configured virtual smart-card reader (default `"Teleport"`) is present in the RDP session via WinSCard.
   - Filters out Windows' built-in smart-card providers for that session so logon does not fall back to AD/Kerberos.
   - Extracts the smart-card PIN from incoming RDP auto-logon serialization (`UpdateRemoteCredential`) and routes it to the `WinScardAuth` LSA package.
2. **Credential Provider (`ICredentialProvider` / `ICredentialProviderCredential`)**
   - Handles `CPUS_LOGON` and `CPUS_UNLOCK_WORKSTATION` auto-logon serialization (`SetSerialization`) and returns a serialized `AuthLogonHeader` payload (`GetSerialization`) when the virtual reader is present.
   - Yields zero tiles (`count = 0`) when the target virtual reader is absent, leaving standard password logons unaffected.
3. **LSA Authentication Package (`WinScardAuth`)**
   - Runs inside `lsass.exe` and implements `LsaApInitializePackage`, `LsaApLogonUserEx2`, `LsaApLogonTerminated`, and `LsaApCallPackage*`.
   - Impersonates the calling logon client (`ImpersonateClient`) so Session 0 `lsass.exe` can access the RDP session's redirected virtual smart card, and reverts immediately via RAII.
   - Opens `"Microsoft Base Smart Card Crypto Provider"`, sets the PIN, reads the leaf X.509 certificate, and performs a **mandatory cryptographic challenge-response** (`BCryptGenRandom` -> `CryptSignHashW` -> independent software `CryptVerifySignatureW` against the certificate's `SubjectPublicKeyInfo`).
   - Validates the certificate strictly against the pinned CA stored in `HKLM\SOFTWARE\WinScardAuth\TrustedCA` using an exclusive-root `CertCreateCertificateChainEngine` (`hExclusiveRoot`), verifies time validity and Smartcard Logon EKU (`1.3.6.1.4.1.311.20.2.2`), and ignores cluster metadata/limit extensions (`1.3.9999.2.14`, `1.3.9999.2.17`).
   - Extracts and sanitizes the local username from the certificate's Subject Common Name (`CN`), verifies the local SAM account (`NetUserGetInfo`: exists, enabled, not locked out, not expired, within logon hours), and constructs `LSA_TOKEN_INFORMATION_V2` and `MSV1_0_INTERACTIVE_PROFILE` for an interactive RDP session.
   - Wraps all FFI and COM entry points in `std::panic::catch_unwind` with `panic = "unwind"` and static MSVC CRT (`+crt-static`).
4. **Setup Utility (`winscardauth-setup.exe`)**
   - `install`, `uninstall`, and `status` CLI commands for deploying, configuring, and cleanly removing the DLL, COM registrations, LSA package entry, trusted CA, NLA (`UserAuthentication = 0`), and RemoteFX (`fEnableVirtualizedGraphics = 1`, `ColorDepth = 5`).

## Building

Cross-compile from Linux to `x86_64-pc-windows-msvc` using `cargo-xwin` (`XWIN_SDK_VERSION=10.0.22621`):

```bash
cd windows-auth
cargo xwin build --release --workspace --target x86_64-pc-windows-msvc
```

Artifacts:
- `target/x86_64-pc-windows-msvc/release/winscardauth.dll`
- `target/x86_64-pc-windows-msvc/release/winscardauth-setup.exe`

Both binaries link the MSVC CRT statically (`-C target-feature=+crt-static`) and depend only on standard Windows system DLLs.

## Installation & Usage

Run from an elevated (Administrator) Command Prompt or PowerShell on the target Windows host, placing `winscardauth.dll` alongside `winscardauth-setup.exe` (or passing `--dll <path>`):

```powershell
# Install with the cluster's Windows CA certificate (DER or PEM) and reboot
.\winscardauth-setup.exe install --cert .\cluster-ca.cer --reboot

# Optional: override the virtual smart-card reader name (default: "Teleport")
.\winscardauth-setup.exe install --cert .\cluster-ca.cer --reader "Teleport" --reboot

# Inspect installation status
.\winscardauth-setup.exe status

# Uninstall and schedule DLL removal on reboot
.\winscardauth-setup.exe uninstall --reboot
```

Logs are written to `C:\ProgramData\WinScardAuth\winscardauth.log` (directory ACL restricted to `SYSTEM` and `Administrators`). Plaintext PINs are never logged.

To rotate the pinned CA without replacing `winscardauth.dll`, re-run `winscardauth-setup.exe install --cert <new-ca.cer>` without `--reboot`: when `C:\Windows\System32\winscardauth.dll` is already identical, setup skips the DLL copy and updates `HKLM\SOFTWARE\WinScardAuth\TrustedCA` immediately (`lsass.exe` reads `TrustedCA` on each logon attempt).

## Requirements & Limitations

- **Local (non-AD) accounts**: Authenticates existing local Windows accounts matching the certificate Subject `CN`. Automated local user creation (`1.3.9999.2.16`) is not implemented yet.
- **LSA Protection (`RunAsPPL = 0`)**: Because `winscardauth.dll` is not signed with a Microsoft Protected Process Light (PPL) certificate, `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL` must be `0` (disabled).
- **NLA Disabled (`UserAuthentication = 0`)**: The installer sets `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\UserAuthentication = 0` so RDP credential redirection reaches `LogonUI.exe` and `WinScardAuth`.
- **RemoteFX Enabled (`fEnableVirtualizedGraphics = 1`, `ColorDepth = 5`)**: The installer configures `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` with RemoteFX and 32-bit color depth (requires Windows Server Desktop Experience / RDS Host or standalone policy support; applied on reboot).
- **Reboot required**: `lsass.exe` loads Authentication Packages at boot and holds a file lock on `winscardauth.dll` until reboot.
