/// Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) wrapper for encrypting
/// per-device tokens locally tied to the current Windows user account.
#[cfg(windows)]
mod win32_dpapi {
    use std::ptr;

    #[repr(C)]
    #[allow(non_snake_case, clippy::upper_case_acronyms)]
    pub struct DATA_BLOB {
        pub cbData: u32,
        pub pbData: *mut u8,
    }

    pub const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[link(name = "crypt32")]
    extern "system" {
        pub fn CryptProtectData(
            pDataIn: *const DATA_BLOB,
            szDataDescr: *const u16,
            pOptionalEntropy: *const DATA_BLOB,
            pvReserved: *mut std::ffi::c_void,
            pPromptStruct: *const std::ffi::c_void,
            dwFlags: u32,
            pDataOut: *mut DATA_BLOB,
        ) -> i32;

        pub fn CryptUnprotectData(
            pDataIn: *const DATA_BLOB,
            ppszDataDescr: *mut *mut u16,
            pOptionalEntropy: *const DATA_BLOB,
            pvReserved: *mut std::ffi::c_void,
            pPromptStruct: *const std::ffi::c_void,
            dwFlags: u32,
            pDataOut: *mut DATA_BLOB,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn LocalFree(hMem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }

    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut in_buf = plaintext.to_vec();
        let in_blob = DATA_BLOB {
            cbData: in_buf.len() as u32,
            pbData: in_buf.as_mut_ptr(),
        };
        let mut out_blob = DATA_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        unsafe {
            let ok = CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            );
            if ok == 0 || out_blob.pbData.is_null() {
                return Err("CryptProtectData failed".into());
            }
            let result =
                std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
            LocalFree(out_blob.pbData.cast());
            Ok(result)
        }
    }

    pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let mut in_buf = ciphertext.to_vec();
        let in_blob = DATA_BLOB {
            cbData: in_buf.len() as u32,
            pbData: in_buf.as_mut_ptr(),
        };
        let mut out_blob = DATA_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        unsafe {
            let ok = CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            );
            if ok == 0 || out_blob.pbData.is_null() {
                return Err("CryptUnprotectData failed".into());
            }
            let result =
                std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec();
            LocalFree(out_blob.pbData.cast());
            Ok(result)
        }
    }
}

pub fn protect_to_hex(plaintext: &str) -> Result<String, String> {
    #[cfg(windows)]
    let bytes = win32_dpapi::protect(plaintext.as_bytes())?;
    #[cfg(not(windows))]
    let bytes = plaintext.as_bytes().to_vec();
    Ok(bytes_to_hex(&bytes))
}

pub fn unprotect_from_hex(hex_str: &str) -> Result<String, String> {
    let raw = hex_to_bytes(hex_str)?;
    #[cfg(windows)]
    let plain = win32_dpapi::unprotect(&raw)?;
    #[cfg(not(windows))]
    let plain = raw;
    String::from_utf8(plain).map_err(|e| format!("invalid utf8 token: {e}"))
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).map_err(|e| e.to_string())?;
        let val = u8::from_str_radix(pair, 16).map_err(|e| e.to_string())?;
        out.push(val);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_secret() {
        let secret = "device-token-256bit-secret-0123456789abcdef";
        let enc = protect_to_hex(secret).unwrap();
        #[cfg(windows)]
        assert_ne!(enc, bytes_to_hex(secret.as_bytes()));
        let dec = unprotect_from_hex(&enc).unwrap();
        assert_eq!(dec, secret);
    }
}
