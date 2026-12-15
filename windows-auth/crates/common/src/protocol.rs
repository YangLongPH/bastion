use std::sync::atomic::{compiler_fence, Ordering};

pub const AUTH_LOGON_MAGIC: u32 = 0x5753_4341; // "WSCA"
pub const AUTH_LOGON_VERSION: u32 = 1;
pub const MAX_PIN_CHARS: usize = 128;
pub const MAX_READER_CHARS: usize = 256;

/// Flat, self-relative authentication buffer passed from the Credential Provider
/// in `LogonUI.exe` across process boundaries to `LsaApLogonUserEx2` in `lsass.exe`.
///
/// All offsets are relative to the start of this header and contain raw UTF-16LE
/// code units (without a NUL terminator).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AuthLogonHeader {
    pub magic: u32,
    pub version: u32,
    pub pin_offset: u32,
    pub pin_bytes: u32,
    pub reader_offset: u32,
    pub reader_bytes: u32,
}

/// Zeroizes a byte slice in place using volatile writes so the compiler cannot elide it.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zeroizes a UTF-16 slice in place using volatile writes.
pub fn zeroize_u16(buf: &mut [u16]) {
    for w in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(w, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zeroizing wrapper for a secret UTF-16 string (e.g. smart card PIN).
pub struct SecretUtf16(Vec<u16>);

impl SecretUtf16 {
    pub fn from_vec(v: Vec<u16>) -> Self {
        Self(v)
    }

    pub fn from_str(s: &str) -> Self {
        Self(s.encode_utf16().collect())
    }

    pub fn as_slice(&self) -> &[u16] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn to_ascii_bytes_nul(&self) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::with_capacity(self.0.len() + 1);
        for &ch in &self.0 {
            if ch == 0 {
                break;
            }
            if ch > 0x7F {
                zeroize_bytes(&mut out);
                return Err("smart card PIN contains non-ASCII character");
            }
            out.push(ch as u8);
        }
        out.push(0);
        Ok(out)
    }
}

impl Drop for SecretUtf16 {
    fn drop(&mut self) {
        zeroize_u16(&mut self.0);
    }
}

/// Zeroizing wrapper for an ASCII/UTF-8 byte secret.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn from_vec(v: Vec<u8>) -> Self {
        Self(v)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Serializes `pin` (UTF-16LE without NUL) and `reader` (UTF-16LE without NUL)
/// into a self-relative `AuthLogonHeader` byte buffer.
pub fn serialize_auth_logon(pin: &[u16], reader: &[u16]) -> Result<Vec<u8>, &'static str> {
    if pin.is_empty() || pin.len() > MAX_PIN_CHARS {
        return Err("invalid PIN length");
    }
    if reader.is_empty() || reader.len() > MAX_READER_CHARS {
        return Err("invalid reader length");
    }

    let header_size = std::mem::size_of::<AuthLogonHeader>();
    let pin_bytes = (pin.len() * 2) as u32;
    let reader_bytes = (reader.len() * 2) as u32;
    let pin_offset = header_size as u32;
    let reader_offset = pin_offset + pin_bytes;
    let total = (reader_offset + reader_bytes) as usize;

    let header = AuthLogonHeader {
        magic: AUTH_LOGON_MAGIC,
        version: AUTH_LOGON_VERSION,
        pin_offset,
        pin_bytes,
        reader_offset,
        reader_bytes,
    };

    let mut out = vec![0u8; total];
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&header as *const AuthLogonHeader).cast::<u8>(),
            out.as_mut_ptr(),
            header_size,
        );
    }
    for (i, &unit) in pin.iter().enumerate() {
        let le = unit.to_le_bytes();
        let pos = pin_offset as usize + i * 2;
        out[pos] = le[0];
        out[pos + 1] = le[1];
    }
    for (i, &unit) in reader.iter().enumerate() {
        let le = unit.to_le_bytes();
        let pos = reader_offset as usize + i * 2;
        out[pos] = le[0];
        out[pos + 1] = le[1];
    }
    Ok(out)
}

/// Validates and parses an `AuthLogonHeader` byte buffer.
pub fn deserialize_auth_logon(buf: &[u8]) -> Result<(SecretUtf16, String), &'static str> {
    let header_size = std::mem::size_of::<AuthLogonHeader>();
    if buf.len() < header_size {
        return Err("auth buffer smaller than header");
    }

    let header = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<AuthLogonHeader>()) };
    if header.magic != AUTH_LOGON_MAGIC {
        return Err("unexpected auth buffer magic");
    }
    if header.version != AUTH_LOGON_VERSION {
        return Err("unsupported auth buffer version");
    }

    let pin_start = header.pin_offset as usize;
    let pin_len = header.pin_bytes as usize;
    if pin_len == 0 || pin_len % 2 != 0 || pin_len / 2 > MAX_PIN_CHARS {
        return Err("invalid PIN byte length");
    }
    let pin_end = pin_start.checked_add(pin_len).ok_or("pin range overflow")?;
    if pin_start < header_size || pin_end > buf.len() {
        return Err("pin range out of bounds");
    }

    let reader_start = header.reader_offset as usize;
    let reader_len = header.reader_bytes as usize;
    if reader_len == 0 || reader_len % 2 != 0 || reader_len / 2 > MAX_READER_CHARS {
        return Err("invalid reader byte length");
    }
    let reader_end = reader_start
        .checked_add(reader_len)
        .ok_or("reader range overflow")?;
    if reader_start < header_size || reader_end > buf.len() {
        return Err("reader range out of bounds");
    }

    let mut pin_u16 = Vec::with_capacity(pin_len / 2);
    for chunk in buf[pin_start..pin_end].chunks_exact(2) {
        pin_u16.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }

    let mut reader_u16 = Vec::with_capacity(reader_len / 2);
    for chunk in buf[reader_start..reader_end].chunks_exact(2) {
        reader_u16.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let reader = String::from_utf16_lossy(&reader_u16)
        .trim_end_matches('\0')
        .to_string();

    Ok((SecretUtf16::from_vec(pin_u16), reader))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_auth_logon() {
        let pin: Vec<u16> = "12345678".encode_utf16().collect();
        let reader: Vec<u16> = "Teleport".encode_utf16().collect();
        let buf = serialize_auth_logon(&pin, &reader).expect("serialize");
        let (parsed_pin, parsed_reader) = deserialize_auth_logon(&buf).expect("deserialize");
        assert_eq!(parsed_pin.as_slice(), pin.as_slice());
        assert_eq!(parsed_reader, "Teleport");
        assert_eq!(parsed_pin.to_ascii_bytes_nul().unwrap(), b"12345678\0");
    }

    #[test]
    fn reject_corrupt_or_oob_buffers() {
        let pin: Vec<u16> = "87654321".encode_utf16().collect();
        let reader: Vec<u16> = "Teleport".encode_utf16().collect();
        let mut buf = serialize_auth_logon(&pin, &reader).expect("serialize");

        assert!(deserialize_auth_logon(&buf[..4]).is_err());

        let mut bad_magic = buf.clone();
        bad_magic[0] ^= 0xff;
        assert!(deserialize_auth_logon(&bad_magic).is_err());

        // Corrupt pin_bytes beyond buffer end
        buf[12] = 0xff;
        buf[13] = 0x0f;
        assert!(deserialize_auth_logon(&buf).is_err());
    }

    #[test]
    fn reject_empty_inputs() {
        let reader: Vec<u16> = "Teleport".encode_utf16().collect();
        assert!(serialize_auth_logon(&[], &reader).is_err());
        let pin: Vec<u16> = "1234".encode_utf16().collect();
        assert!(serialize_auth_logon(&pin, &[]).is_err());
    }
}
