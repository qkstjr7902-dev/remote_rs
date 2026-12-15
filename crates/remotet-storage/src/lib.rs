pub mod dpapi;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Maximum lines retained in the live UI log viewer (prevents 24/7 memory growth).
pub const DEFAULT_LOG_RING_CAPACITY: usize = 2_000;

/// Number of rotating backups kept alongside `manager_config.json`.
pub const MAX_CONFIG_BACKUPS: usize = 5;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagerConfig {
    pub listen_addr: String,
    #[serde(default = "default_auth_token")]
    pub auth_token: String,
    pub grid_columns: usize,
    pub grid_thumb_width: u16,
    pub grid_thumb_height: u16,
    pub grid_fps: u8,
    pub active_fps: u8,
    pub active_quality: u8,
    pub group_random_delay_enabled: bool,
    pub group_random_delay_max_ms: u64,
    pub pause_when_minimized: bool,
    pub show_log_panel: bool,
    pub groups: Vec<String>,
}

fn default_auth_token() -> String {
    "remotet-local-secret-change-me".to_string()
}

impl Default for ManagerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:65333".to_string(),
            auth_token: default_auth_token(),
            grid_columns: 5,
            grid_thumb_width: 256,
            grid_thumb_height: 144,
            grid_fps: 1,
            active_fps: 12,
            active_quality: 72,
            group_random_delay_enabled: false,
            group_random_delay_max_ms: 1000,
            pause_when_minimized: true,
            show_log_panel: true,
            groups: vec!["전체".into(), "기본".into()],
        }
    }
}

/// Atomic config store with automatic rotating backups (last 5) and corruption recovery.
pub struct ConfigStore {
    path: PathBuf,
    backup_dir: PathBuf,
}

impl ConfigStore {
    pub fn new(base_dir: impl AsRef<Path>) -> Self {
        let base = base_dir.as_ref().to_path_buf();
        Self {
            path: base.join("manager_config.json"),
            backup_dir: base.join("backups"),
        }
    }

    pub fn load_or_recover(&self) -> (ManagerConfig, Option<String>) {
        if let Ok(text) = fs::read_to_string(&self.path) {
            if let Ok(cfg) = serde_json::from_str::<ManagerConfig>(&text) {
                return (cfg, None);
            }
        }

        // Primary missing or corrupted: attempt recovery from newest valid backup.
        if let Ok(entries) = fs::read_dir(&self.backup_dir) {
            let mut backups: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
                .collect();
            backups.sort();
            backups.reverse();
            for candidate in backups {
                if let Ok(text) = fs::read_to_string(&candidate) {
                    if let Ok(cfg) = serde_json::from_str::<ManagerConfig>(&text) {
                        let _ = self.save_atomic(&cfg);
                        return (
                            cfg,
                            Some(format!("손상된 설정을 백업에서 복구함: {}", candidate.display())),
                        );
                    }
                }
            }
        }

        let cfg = ManagerConfig::default();
        let _ = self.save_atomic(&cfg);
        (cfg, None)
    }

    pub fn save_atomic(&self, cfg: &ManagerConfig) -> Result<(), StorageError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(&self.backup_dir)?;

        // Rotate current valid config into backups/ before replacing.
        if self.path.exists() {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let backup_path = self.backup_dir.join(format!("manager_config_{ts}.json"));
            let _ = fs::copy(&self.path, &backup_path);
            self.prune_backups();
        }

        let tmp = self.path.with_extension("json.tmp");
        let serialized = serde_json::to_string_pretty(cfg)?;
        fs::write(&tmp, serialized)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    fn prune_backups(&self) {
        if let Ok(entries) = fs::read_dir(&self.backup_dir) {
            let mut backups: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
                .collect();
            backups.sort();
            while backups.len() > MAX_CONFIG_BACKUPS {
                let oldest = backups.remove(0);
                let _ = fs::remove_file(oldest);
            }
        }
    }
}

/// Fixed-capacity ring buffer for live UI logs (strictly bounded memory for 24/7 operation).
#[derive(Debug, Clone)]
pub struct LogRingBuffer {
    capacity: usize,
    lines: VecDeque<String>,
}

impl LogRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(16),
            lines: VecDeque::with_capacity(capacity.max(16)),
        }
    }

    pub fn push(&mut self, msg: impl Into<String>) {
        if self.lines.len() >= self.capacity {
            self.lines.pop_front();
        }
        self.lines.push_back(msg.into());
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.lines.iter().map(|s| s.as_str())
    }

    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    pub fn clear(&mut self) {
        self.lines.clear();
    }
}

/// Record of a paired client device. Only the SHA-256 hash of its 256-bit token is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDevice {
    pub device_id: String,
    pub display_name: String,
    pub group_name: String,
    pub token_sha256: String,
    pub paired_at_ms: u64,
    pub revoked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PairedDeviceFile {
    devices: BTreeMap<String, PairedDevice>,
}

/// Thread-safe persistent registry of paired client devices with per-device revocation.
#[derive(Clone)]
pub struct DeviceRegistryStore {
    path: Arc<PathBuf>,
    devices: Arc<RwLock<BTreeMap<String, PairedDevice>>>,
}

impl DeviceRegistryStore {
    pub fn load_or_create(base_dir: impl AsRef<Path>) -> Self {
        let path = base_dir.as_ref().join("paired_devices.json");
        let devices = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<PairedDeviceFile>(&s).ok())
            .map(|f| f.devices)
            .unwrap_or_default();
        Self {
            path: Arc::new(path),
            devices: Arc::new(RwLock::new(devices)),
        }
    }

    pub fn in_memory() -> Self {
        Self {
            path: Arc::new(PathBuf::new()),
            devices: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub fn hash_token(token: &str) -> String {
        let digest = Sha256::digest(token.as_bytes());
        dpapi::bytes_to_hex(&digest)
    }

    pub fn register_device(
        &self,
        device_id: String,
        display_name: String,
        group_name: String,
        raw_token: &str,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let rec = PairedDevice {
            device_id: device_id.clone(),
            display_name,
            group_name,
            token_sha256: Self::hash_token(raw_token),
            paired_at_ms: now,
            revoked: false,
        };
        {
            let mut map = self.devices.write().expect("devices lock");
            map.insert(device_id, rec);
        }
        let _ = self.persist();
    }

    /// Constant-time check that `device_id` is paired, not revoked, and matches `raw_token`.
    pub fn verify_token(&self, device_id: &str, raw_token: &str) -> Result<(), &'static str> {
        let map = self.devices.read().expect("devices lock");
        let Some(rec) = map.get(device_id) else {
            return Err("device not paired");
        };
        if rec.revoked {
            return Err("device revoked");
        }
        let actual = Self::hash_token(raw_token);
        if constant_time_str_eq(&actual, &rec.token_sha256) {
            Ok(())
        } else {
            Err("invalid device token")
        }
    }

    pub fn set_revoked(&self, device_id: &str, revoked: bool) -> bool {
        let changed = {
            let mut map = self.devices.write().expect("devices lock");
            if let Some(rec) = map.get_mut(device_id) {
                rec.revoked = revoked;
                true
            } else {
                false
            }
        };
        if changed {
            let _ = self.persist();
        }
        changed
    }

    pub fn set_group(&self, device_id: &str, new_group: String) -> bool {
        let changed = {
            let mut map = self.devices.write().expect("devices lock");
            if let Some(rec) = map.get_mut(device_id) {
                rec.group_name = new_group;
                true
            } else {
                false
            }
        };
        if changed {
            let _ = self.persist();
        }
        changed
    }

    pub fn reassign_group(&self, old_group: &str, fallback_group: &str) {
        let mut changed = false;
        {
            let mut map = self.devices.write().expect("devices lock");
            for rec in map.values_mut() {
                if rec.group_name == old_group {
                    rec.group_name = fallback_group.to_string();
                    changed = true;
                }
            }
        }
        if changed {
            let _ = self.persist();
        }
    }

    pub fn get_device(&self, device_id: &str) -> Option<PairedDevice> {
        self.devices.read().expect("devices lock").get(device_id).cloned()
    }

    pub fn remove_device(&self, device_id: &str) -> bool {
        let removed = {
            let mut map = self.devices.write().expect("devices lock");
            map.remove(device_id).is_some()
        };
        if removed {
            let _ = self.persist();
        }
        removed
    }

    pub fn list_devices(&self) -> Vec<PairedDevice> {
        self.devices
            .read()
            .expect("devices lock")
            .values()
            .cloned()
            .collect()
    }

    fn persist(&self) -> Result<(), StorageError> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let data = PairedDeviceFile {
            devices: self.devices.read().expect("devices lock").clone(),
        };
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(&data)?)?;
        fs::rename(&tmp, self.path.as_ref())?;
        Ok(())
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_stays_bounded() {
        let mut ring = LogRingBuffer::new(16);
        for i in 0..100 {
            ring.push(format!("line {i}"));
        }
        assert_eq!(ring.len(), 16);
        assert_eq!(ring.iter().next(), Some("line 84"));
    }

    #[test]
    fn recovers_corrupted_config_from_backup() {
        let dir = std::env::temp_dir().join(format!(
            "remotet_storage_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = ConfigStore::new(&dir);
        let mut cfg = ManagerConfig {
            grid_columns: 7,
            ..Default::default()
        };
        store.save_atomic(&cfg).unwrap();
        // Save a second time so a backup file is created in backups/
        cfg.grid_columns = 6;
        store.save_atomic(&cfg).unwrap();

        // Corrupt primary config
        fs::write(dir.join("manager_config.json"), "{ invalid json").unwrap();

        let (recovered, notice) = store.load_or_recover();
        assert_eq!(recovered.grid_columns, 7);
        assert!(notice.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
