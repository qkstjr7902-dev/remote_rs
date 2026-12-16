use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

/// Compute SHA-256 hex digest and total byte size of a file by streaming 64 KiB chunks (constant RAM).
pub fn file_sha256_and_size(path: &Path) -> Result<(String, u64), String> {
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((remotet_storage::dpapi::bytes_to_hex(&hasher.finalize()), total))
}

/// Sanitize a single filename to prevent directory traversal (`..`, `/`, `\`, drive prefixes).
pub fn sanitize_file_name(name: &str) -> Result<String, String> {
    let p = Path::new(name);
    let mut parts = p.components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(os)), None) => {
            let s = os.to_string_lossy().to_string();
            if s.is_empty() || s == "." || s == ".." {
                Err("invalid file name".into())
            } else {
                Ok(s)
            }
        }
        _ => Err(format!("unsafe file name rejected: {name}")),
    }
}

/// Streaming receiver that writes 64 KiB chunks to a `.part` temp file, hashes on the fly,
/// verifies SHA-256 on finish, and atomically renames to the final destination.
pub struct StreamingFileReceiver {
    pub transfer_id: u64,
    pub final_path: PathBuf,
    pub tmp_path: PathBuf,
    pub expected_sha256: String,
    pub total_bytes: u64,
    pub received_bytes: u64,
    pub run_after_save: bool,
    pub is_self_update: bool,
    file: Option<File>,
    hasher: Sha256,
}

impl StreamingFileReceiver {
    pub fn start(
        transfer_id: u64,
        dest_dir: &Path,
        raw_file_name: &str,
        total_bytes: u64,
        expected_sha256: String,
        run_after_save: bool,
        is_self_update: bool,
    ) -> Result<Self, String> {
        let safe_name = sanitize_file_name(raw_file_name)?;
        fs::create_dir_all(dest_dir).map_err(|e| format!("mkdir {}: {e}", dest_dir.display()))?;
        let final_path = dest_dir.join(&safe_name);
        let tmp_path = dest_dir.join(format!(".{safe_name}.{transfer_id}.part"));
        let file = File::create(&tmp_path).map_err(|e| format!("create tmp: {e}"))?;
        Ok(Self {
            transfer_id,
            final_path,
            tmp_path,
            expected_sha256: expected_sha256.to_ascii_lowercase(),
            total_bytes,
            received_bytes: 0,
            run_after_save,
            is_self_update,
            file: Some(file),
            hasher: Sha256::new(),
        })
    }

    pub fn write_chunk(&mut self, data: &[u8]) -> Result<u64, String> {
        let f = self.file.as_mut().ok_or("receiver already closed")?;
        f.write_all(data).map_err(|e| format!("write chunk: {e}"))?;
        self.hasher.update(data);
        self.received_bytes += data.len() as u64;
        Ok(self.received_bytes)
    }

    pub fn finish(mut self, finish_sha256: &str) -> Result<PathBuf, String> {
        if let Some(mut f) = self.file.take() {
            f.flush().map_err(|e| format!("flush: {e}"))?;
        }
        let actual = remotet_storage::dpapi::bytes_to_hex(&self.hasher.clone().finalize());
        let expected_finish = finish_sha256.to_ascii_lowercase();
        if actual != self.expected_sha256 || actual != expected_finish {
            let _ = fs::remove_file(&self.tmp_path);
            return Err(format!(
                "SHA-256 mismatch: expected {}, got {actual}",
                self.expected_sha256
            ));
        }
        // On Windows, Defender/indexers often briefly lock a freshly closed `.exe`/`.part` file
        // with ERROR_ACCESS_DENIED (os error 5) or ERROR_SHARING_VIOLATION (os error 32).
        // Retry remove+rename up to 10 times with short backoff, then fall back to copy+remove.
        let mut last_err = None;
        for attempt in 0..10 {
            if self.final_path.exists() {
                let _ = fs::remove_file(&self.final_path);
            }
            match fs::rename(&self.tmp_path, &self.final_path) {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 9 {
                        std::thread::sleep(std::time::Duration::from_millis(150));
                    }
                }
            }
        }
        if let Some(rename_err) = last_err {
            // Fallback: copy across/in-place if rename remained blocked
            if let Err(copy_err) = fs::copy(&self.tmp_path, &self.final_path) {
                let _ = fs::remove_file(&self.tmp_path);
                return Err(format!(
                    "atomic rename failed: {rename_err} (copy fallback failed: {copy_err})"
                ));
            }
            let _ = fs::remove_file(&self.tmp_path);
        }
        Ok(self.final_path.clone())
    }
}

impl Drop for StreamingFileReceiver {
    fn drop(&mut self) {
        if self.file.is_some() {
            self.file = None;
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_names() {
        assert!(sanitize_file_name("../evil.exe").is_err());
        assert!(sanitize_file_name(r"C:\Windows\a.exe").is_err());
        assert!(sanitize_file_name("sub/file.txt").is_err());
        assert_eq!(sanitize_file_name("patch_v2.exe").unwrap(), "patch_v2.exe");
    }

    #[test]
    fn streaming_receiver_verifies_sha256_and_rejects_corruption() {
        let dir = std::env::temp_dir().join("remotet_file_ops_test");
        let _ = fs::remove_dir_all(&dir);
        let payload = b"hello rust remote file streaming 64kb";
        let expected = remotet_storage::dpapi::bytes_to_hex(&Sha256::digest(payload));

        let mut rx = StreamingFileReceiver::start(
            1,
            &dir,
            "sample.bin",
            payload.len() as u64,
            expected.clone(),
            false,
            false,
        )
        .unwrap();
        rx.write_chunk(&payload[..10]).unwrap();
        rx.write_chunk(&payload[10..]).unwrap();
        let saved = rx.finish(&expected).unwrap();
        assert_eq!(fs::read(&saved).unwrap(), payload);

        // Corrupted hash must fail and delete temp file
        let mut rx_bad = StreamingFileReceiver::start(
            2,
            &dir,
            "bad.bin",
            payload.len() as u64,
            "0000".into(),
            false,
            false,
        )
        .unwrap();
        rx_bad.write_chunk(payload).unwrap();
        assert!(rx_bad.finish("0000").is_err());
        assert!(!dir.join("bad.bin").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
