pub mod file_ops;
pub mod netinfo;
pub mod port_open;
pub mod tls;

use bytes::{Bytes, BytesMut};
use file_ops::{file_sha256_and_size, StreamingFileReceiver};
use rand::rngs::OsRng;
use rand::Rng;
use rand::RngCore;
use remotet_proto::{
    encode_packet, try_decode_packet, ControlMessage, DirEntryInfo, FileMessage, GroupAction,
    InputEvent, MediaFrame, MediaFrameMeta, Packet, PixelFormat, StreamMode, FILE_CHUNK_SIZE,
    PROTOCOL_VERSION,
};
use remotet_storage::DeviceRegistryStore;
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Bounded high-priority queue (Input, ModeSwitch, HeartbeatPong, GroupCommand).
const OUTBOUND_HIGH_CAPACITY: usize = 64;
/// Bounded low-priority queue (64 KiB File chunks — never starves Input/Control).
const OUTBOUND_LOW_CAPACITY: usize = 64;

/// Max completed/active transfer entries retained in memory for UI display.
const MAX_TRANSFER_HISTORY: usize = 32;

/// Enables `TCP_NODELAY` and OS-level TCP Keepalive (15s idle, 5s probe interval)
/// so half-open connections (router reboot / NAT expiry / unplugged LAN) are detected fast.
pub fn configure_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = socket2::SockRef::from(stream);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = sock.set_tcp_keepalive(&ka);
}

#[derive(Debug, Error)]
pub enum NetError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Proto(#[from] remotet_proto::ProtoError),
    #[error("session {0} not found")]
    SessionNotFound(u64),
    #[error("session {0} outbound channel closed or full")]
    SendFailed(u64),
}

#[derive(Debug, Clone)]
pub struct SessionSnapshot {
    pub session_id: u64,
    pub device_id: String,
    pub display_name: String,
    pub group_name: String,
    pub os_info: String,
    pub peer_addr: SocketAddr,
    pub screen_width: u16,
    pub screen_height: u16,
    pub mode: StreamMode,
    pub cpu_percent: u8,
    pub mem_mb: u32,
    pub rtt_ms: u16,
    pub rx_kbps: f32,
    pub frames_received: u64,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub transfer_id: u64,
    pub session_id: u64,
    pub display_name: String,
    pub file_name: String,
    pub is_upload: bool,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct RemoteDirListing {
    pub session_id: u64,
    pub path: String,
    pub entries: Vec<DirEntryInfo>,
    pub error: Option<String>,
}

/// Owns a single connected client's lifecycle.
/// Uses split High/Low priority outbound queues so 64 KiB file chunks never delay Input/Control.
pub struct SessionHandle {
    pub meta: RwLock<SessionSnapshot>,
    pub high_tx: mpsc::Sender<Packet>,
    pub low_tx: mpsc::Sender<Packet>,
    /// Latest-frame watch channel: always holds at most 1 frame (overwrite-on-new, zero backlog).
    pub latest_frame_rx: watch::Receiver<Option<Arc<MediaFrame>>>,
    pub cancel: CancellationToken,
}

impl SessionHandle {
    pub fn snapshot(&self) -> SessionSnapshot {
        self.meta.read().expect("session meta lock").clone()
    }

    pub fn try_send_control(&self, msg: ControlMessage) -> Result<(), NetError> {
        let id = self.meta.read().expect("session meta lock").session_id;
        self.high_tx
            .try_send(Packet::Control(msg))
            .map_err(|_| NetError::SendFailed(id))
    }

    pub async fn send_packet(&self, pkt: Packet) -> Result<(), NetError> {
        let id = self.meta.read().expect("session meta lock").session_id;
        let tx = match &pkt {
            Packet::Control(_) => &self.high_tx,
            Packet::Media(_) | Packet::File(_) => &self.low_tx,
        };
        tx.send(pkt).await.map_err(|_| NetError::SendFailed(id))
    }

    pub fn set_mode(&self, mode: StreamMode) -> Result<(), NetError> {
        {
            let mut m = self.meta.write().expect("session meta lock");
            if m.mode == mode {
                return Ok(());
            }
            m.mode = mode;
        }
        self.try_send_control(ControlMessage::ModeSwitch(mode))
    }

    pub fn latest_frame(&self) -> Option<Arc<MediaFrame>> {
        self.latest_frame_rx.borrow().clone()
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Thread-safe registry of all active client sessions, file transfers, and remote dir views.
#[derive(Clone, Default)]
pub struct SessionRegistry {
    next_id: Arc<AtomicU64>,
    next_transfer_id: Arc<AtomicU64>,
    sessions: Arc<RwLock<BTreeMap<u64, Arc<SessionHandle>>>>,
    events_tx: Arc<RwLock<Option<mpsc::Sender<String>>>>,
    transfers: Arc<RwLock<VecDeque<TransferProgress>>>,
    latest_dir: Arc<RwLock<Option<RemoteDirListing>>>,
    receive_root: Arc<RwLock<PathBuf>>,
}

impl SessionRegistry {
    pub fn new(event_tx: Option<mpsc::Sender<String>>) -> Self {
        let default_rx = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("received");
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            next_transfer_id: Arc::new(AtomicU64::new(1)),
            sessions: Arc::new(RwLock::new(BTreeMap::new())),
            events_tx: Arc::new(RwLock::new(event_tx)),
            transfers: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_TRANSFER_HISTORY))),
            latest_dir: Arc::new(RwLock::new(None)),
            receive_root: Arc::new(RwLock::new(default_rx)),
        }
    }

    pub fn set_receive_root(&self, path: PathBuf) {
        *self.receive_root.write().expect("rx root lock") = path;
    }

    pub fn receive_root(&self) -> PathBuf {
        self.receive_root.read().expect("rx root lock").clone()
    }

    pub fn alloc_transfer_id(&self) -> u64 {
        self.next_transfer_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn upsert_transfer(&self, prog: TransferProgress) {
        let mut q = self.transfers.write().expect("transfers lock");
        if let Some(existing) = q
            .iter_mut()
            .find(|t| t.transfer_id == prog.transfer_id && t.session_id == prog.session_id)
        {
            *existing = prog;
            return;
        }
        if q.len() >= MAX_TRANSFER_HISTORY {
            q.pop_front();
        }
        q.push_back(prog);
    }

    pub fn update_transfer_status(&self, transfer_id: u64, session_id: u64, status: String) {
        let mut q = self.transfers.write().expect("transfers lock");
        if let Some(existing) = q
            .iter_mut()
            .find(|t| t.transfer_id == transfer_id && t.session_id == session_id)
        {
            existing.status = status;
        }
    }

    pub fn list_transfers(&self) -> Vec<TransferProgress> {
        self.transfers
            .read()
            .expect("transfers lock")
            .iter()
            .cloned()
            .collect()
    }

    pub fn set_latest_dir(&self, listing: RemoteDirListing) {
        *self.latest_dir.write().expect("dir lock") = Some(listing);
    }

    pub fn latest_dir(&self) -> Option<RemoteDirListing> {
        self.latest_dir.read().expect("dir lock").clone()
    }

    pub fn emit_event(&self, msg: impl Into<String>) {
        if let Some(tx) = self.events_tx.read().expect("events lock").as_ref() {
            let _ = tx.try_send(msg.into());
        }
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn insert(&self, handle: Arc<SessionHandle>) {
        let id = handle.snapshot().session_id;
        self.sessions.write().expect("sessions lock").insert(id, handle);
    }

    pub fn remove(&self, session_id: u64) {
        if let Some(removed) = self.sessions.write().expect("sessions lock").remove(&session_id) {
            removed.cancel.cancel();
        }
    }

    /// Updates the live `group_name` of any active session matching `device_id` immediately.
    pub fn set_device_group(&self, device_id: &str, new_group: &str) {
        for handle in self.list_handles() {
            let mut m = handle.meta.write().expect("session meta lock");
            if m.device_id == device_id {
                m.group_name = new_group.to_string();
            }
        }
    }

    /// Reassigns all active sessions in `old_group` to `fallback_group`.
    pub fn reassign_session_group(&self, old_group: &str, fallback_group: &str) {
        for handle in self.list_handles() {
            let mut m = handle.meta.write().expect("session meta lock");
            if m.group_name == old_group {
                m.group_name = fallback_group.to_string();
            }
        }
    }
    pub fn disconnect_device(&self, device_id: &str) -> usize {
        let to_drop: Vec<u64> = self
            .sessions
            .read()
            .expect("sessions lock")
            .iter()
            .filter(|(_, h)| h.snapshot().device_id == device_id)
            .map(|(&id, _)| id)
            .collect();
        let count = to_drop.len();
        for id in to_drop {
            self.remove(id);
        }
        count
    }

    pub fn get(&self, session_id: u64) -> Option<Arc<SessionHandle>> {
        self.sessions.read().expect("sessions lock").get(&session_id).cloned()
    }

    pub fn list_handles(&self) -> Vec<Arc<SessionHandle>> {
        self.sessions
            .read()
            .expect("sessions lock")
            .values()
            .cloned()
            .collect()
    }

    pub fn count(&self) -> usize {
        self.sessions.read().expect("sessions lock").len()
    }

    pub fn send_input(&self, session_id: u64, input: InputEvent) -> Result<(), NetError> {
        let handle = self
            .get(session_id)
            .ok_or(NetError::SessionNotFound(session_id))?;
        handle.try_send_control(ControlMessage::Input(input))
    }

    /// Multi-control input mirroring: broadcast mouse/keyboard/clipboard to multiple PCs
    /// with optional randomized jitter (non-blocking).
    pub fn broadcast_input(
        &self,
        session_ids: Vec<u64>,
        input: InputEvent,
        random_delay_max_ms: Option<u64>,
    ) {
        for id in session_ids {
            if let Some(handle) = self.get(id) {
                let ev = input.clone();
                if let Some(max_ms) = random_delay_max_ms.filter(|&m| m > 0) {
                    tokio::spawn(async move {
                        let delay = rand::thread_rng().gen_range(0..=max_ms);
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        let _ = handle.try_send_control(ControlMessage::Input(ev));
                    });
                } else {
                    let _ = handle.try_send_control(ControlMessage::Input(ev));
                }
            }
        }
    }

    /// Stream a local file in 64 KiB chunks with SHA-256 verification to 1..30 sessions concurrently.
    pub fn push_file_to_sessions(
        &self,
        session_ids: Vec<u64>,
        local_path: PathBuf,
        dest_dir: String,
        run_after_save: bool,
        is_self_update: bool,
    ) {
        let reg = self.clone();
        tokio::spawn(async move {
            let file_name = match local_path.file_name().and_then(|s| s.to_str()) {
                Some(s) => s.to_string(),
                None => {
                    reg.emit_event(format!("잘못된 파일 경로: {}", local_path.display()));
                    return;
                }
            };
            let path_for_hash = local_path.clone();
            let hash_res =
                tokio::task::spawn_blocking(move || file_sha256_and_size(&path_for_hash)).await;
            let (sha256_hex, total_bytes) = match hash_res {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    reg.emit_event(format!("파일 해시 계산 실패: {e}"));
                    return;
                }
                Err(e) => {
                    reg.emit_event(format!("파일 읽기 태스크 오류: {e}"));
                    return;
                }
            };

            reg.emit_event(format!(
                "{} 시작: {} ({:.1} KB) -> {}대",
                if is_self_update {
                    "원격 업데이트 배포"
                } else {
                    "파일 일괄 전송"
                },
                file_name,
                total_bytes as f64 / 1024.0,
                session_ids.len()
            ));

            for sid in session_ids {
                let Some(handle) = reg.get(sid) else {
                    continue;
                };
                let tid = reg.alloc_transfer_id();
                let display_name = handle.snapshot().display_name;
                let reg_c = reg.clone();
                let path_c = local_path.clone();
                let fname_c = file_name.clone();
                let dest_c = dest_dir.clone();
                let sha_c = sha256_hex.clone();

                tokio::spawn(async move {
                    reg_c.upsert_transfer(TransferProgress {
                        transfer_id: tid,
                        session_id: sid,
                        display_name: display_name.clone(),
                        file_name: fname_c.clone(),
                        is_upload: true,
                        bytes_done: 0,
                        total_bytes,
                        status: "전송 중...".into(),
                    });

                    let start_pkt = Packet::File(FileMessage::PushStart {
                        transfer_id: tid,
                        file_name: fname_c.clone(),
                        dest_dir: dest_c,
                        total_bytes,
                        sha256_hex: sha_c.clone(),
                        run_after_save,
                        is_self_update,
                    });
                    if handle.send_packet(start_pkt).await.is_err() {
                        reg_c.update_transfer_status(tid, sid, "전송 실패 (연결 끊김)".into());
                        return;
                    }

                    let Ok(mut file) = tokio::fs::File::open(&path_c).await else {
                        reg_c.update_transfer_status(tid, sid, "로컬 파일 열기 실패".into());
                        return;
                    };
                    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
                    let mut offset: u64 = 0;
                    loop {
                        match file.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                let chunk_pkt = Packet::File(FileMessage::Chunk {
                                    transfer_id: tid,
                                    offset,
                                    data: buf[..n].to_vec(),
                                });
                                if handle.send_packet(chunk_pkt).await.is_err() {
                                    reg_c.update_transfer_status(tid, sid, "전송 중단".into());
                                    return;
                                }
                                offset += n as u64;
                                reg_c.upsert_transfer(TransferProgress {
                                    transfer_id: tid,
                                    session_id: sid,
                                    display_name: display_name.clone(),
                                    file_name: fname_c.clone(),
                                    is_upload: true,
                                    bytes_done: offset,
                                    total_bytes,
                                    status: "전송 중...".into(),
                                });
                            }
                            Err(e) => {
                                reg_c.update_transfer_status(tid, sid, format!("읽기 오류: {e}"));
                                return;
                            }
                        }
                    }

                    let fin_pkt = Packet::File(FileMessage::Finish {
                        transfer_id: tid,
                        sha256_hex: sha_c,
                    });
                    if handle.send_packet(fin_pkt).await.is_err() {
                        reg_c.update_transfer_status(tid, sid, "완료 신호 실패".into());
                        return;
                    }
                    reg_c.update_transfer_status(tid, sid, "검증 대기...".into());
                });
            }
        });
    }

    /// Request a remote file download from `session_id` into `receive_root/<display_name>/`.
    pub fn request_pull_file(&self, session_id: u64, remote_path: String) {
        let Some(handle) = self.get(session_id) else {
            return;
        };
        let tid = self.alloc_transfer_id();
        let display_name = handle.snapshot().display_name;
        self.upsert_transfer(TransferProgress {
            transfer_id: tid,
            session_id,
            display_name: display_name.clone(),
            file_name: remote_path.clone(),
            is_upload: false,
            bytes_done: 0,
            total_bytes: 0,
            status: "요청 중...".into(),
        });
        let reg = self.clone();
        tokio::spawn(async move {
            let pkt = Packet::File(FileMessage::PullRequest {
                transfer_id: tid,
                remote_path,
            });
            if handle.send_packet(pkt).await.is_err() {
                reg.update_transfer_status(tid, session_id, "요청 실패".into());
            }
        });
    }

    /// Request remote directory listing for the file browser panel.
    pub fn request_list_dir(&self, session_id: u64, path: String) {
        let Some(handle) = self.get(session_id) else {
            return;
        };
        let req_id = self.alloc_transfer_id();
        tokio::spawn(async move {
            let _ = handle
                .send_packet(Packet::File(FileMessage::ListDirRequest { req_id, path }))
                .await;
        });
    }

    /// Broadcast a group action to selected sessions with optional randomized jitter
    /// (non-blocking async tasks so the GUI never stalls).
    pub fn broadcast_group_action(
        &self,
        session_ids: Vec<u64>,
        action: GroupAction,
        random_delay_max_ms: Option<u64>,
    ) {
        for id in session_ids {
            if let Some(handle) = self.get(id) {
                let action = action.clone();
                let reg = self.clone();
                tokio::spawn(async move {
                    if let Some(max_ms) = random_delay_max_ms {
                        if max_ms > 0 {
                            let delay = rand::thread_rng().gen_range(0..=max_ms);
                            tokio::time::sleep(Duration::from_millis(delay)).await;
                        }
                    }
                    if let Err(e) = handle.try_send_control(ControlMessage::GroupCommand(action)) {
                        reg.emit_event(format!("그룹 명령 전송 실패 (세션 #{id}): {e}"));
                    }
                });
            }
        }
    }

    /// Switch all active sessions to a given mode (e.g., Paused when minimized to tray).
    pub fn set_all_modes(&self, mode: StreamMode) {
        for h in self.list_handles() {
            let _ = h.set_mode(mode);
        }
    }
}

#[derive(Debug, Clone)]
struct ActivePairing {
    /// 6 raw digits without dash (e.g. "482917").
    digits: String,
    expires_at: Instant,
}

/// Manages time-limited 6-digit pairing codes for onboarding new client PCs.
#[derive(Clone, Default)]
pub struct PairingManager {
    active: Arc<RwLock<Option<ActivePairing>>>,
}

impl PairingManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issues a new 6-digit pairing code valid for `ttl` (e.g., 10 minutes).
    /// Returns formatted `"XXX-XXX"`.
    pub fn issue_code(&self, ttl: Duration) -> String {
        let num: u32 = OsRng.gen_range(0..1_000_000);
        let digits = format!("{num:06}");
        let formatted = format!("{}-{}", &digits[..3], &digits[3..]);
        *self.active.write().expect("pairing lock") = Some(ActivePairing {
            digits,
            expires_at: Instant::now() + ttl,
        });
        formatted
    }

    /// Clears the active pairing code immediately.
    pub fn revoke_code(&self) {
        *self.active.write().expect("pairing lock") = None;
    }

    /// Returns `(formatted_code, remaining_secs)` if a non-expired code is active.
    pub fn current_code(&self) -> Option<(String, u64)> {
        let guard = self.active.read().expect("pairing lock");
        let active = guard.as_ref()?;
        let now = Instant::now();
        if now >= active.expires_at {
            return None;
        }
        let rem = active.expires_at.saturating_duration_since(now).as_secs();
        Some((format!("{}-{}", &active.digits[..3], &active.digits[3..]), rem))
    }

    /// Constant-time check of a user-entered pairing code (ignores dashes/spaces).
    pub fn verify_code(&self, candidate: &str) -> bool {
        let normalized: String = candidate.chars().filter(|c| c.is_ascii_digit()).collect();
        let guard = self.active.read().expect("pairing lock");
        let Some(active) = guard.as_ref() else {
            return false;
        };
        if Instant::now() >= active.expires_at {
            return false;
        }
        tls::constant_time_eq(normalized.as_bytes(), active.digits.as_bytes())
    }
}

/// Generates a 256-bit (64 hex char) cryptographically secure per-device token.
pub fn generate_device_token() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    remotet_storage::dpapi::bytes_to_hex(&raw)
}

/// Authentication & TLS context shared across all incoming manager connections.
#[derive(Clone)]
pub struct ManagerAuthContext {
    pub tls_acceptor: TlsAcceptor,
    pub cert_sha256: String,
    pub devices: DeviceRegistryStore,
    pub pairing: PairingManager,
    /// Optional internal token used exclusively by the built-in 30-PC local simulator.
    pub internal_sim_token: Option<String>,
}

/// Start the async TLS 1.3 manager listener with 1-time pairing + per-device token auth.
pub async fn run_manager_server(
    listen_addr: String,
    auth: ManagerAuthContext,
    initial_mode: StreamMode,
    registry: SessionRegistry,
    shutdown: CancellationToken,
) -> Result<(), NetError> {
    let listener = TcpListener::bind(&listen_addr).await?;
    info!("RemoteT Rust Manager listening on {listen_addr} (TLS 1.3 + Per-Device Auth)");
    registry.emit_event(format!(
        "매니저 서버 시작 (TLS 1.3 + 기기별 토큰 인증): {listen_addr}"
    ));

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                info!("Manager server shutting down");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        let reg = registry.clone();
                        let child_cancel = shutdown.child_token();
                        let auth_ctx = auth.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_client_connection(stream, peer_addr, auth_ctx, initial_mode, reg.clone(), child_cancel).await {
                                warn!("Client {peer_addr} disconnected: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        warn!("Accept error: {e}");
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_client_connection(
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    auth: ManagerAuthContext,
    initial_mode: StreamMode,
    registry: SessionRegistry,
    cancel: CancellationToken,
) -> Result<(), NetError> {
    configure_tcp_socket(&tcp_stream);
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), auth.tls_acceptor.accept(tcp_stream))
            .await
            .map_err(|_| {
                NetError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "TLS handshake timeout",
                ))
            })??;

    let mut read_buf = BytesMut::with_capacity(64 * 1024);

    // 1. Wait for PairRequest or AuthHello (bounded 5s timeout)
    let first_pkt = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(pkt) = try_decode_packet(&mut read_buf)? {
                return Ok::<Packet, NetError>(pkt);
            }
            let n = stream.read_buf(&mut read_buf).await?;
            if n == 0 {
                return Err(NetError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF before auth handshake",
                )));
            }
        }
    })
    .await
    .map_err(|_| {
        NetError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "Auth handshake timeout",
        ))
    })??;

    let (
        device_id,
        display_name,
        group_name,
        os_info,
        screen_width,
        screen_height,
        issued_token_for_pair,
    ) = match first_pkt {
        Packet::Control(ControlMessage::PairRequest {
            device_id,
            display_name,
            group_name,
            os_info,
            screen_width,
            screen_height,
            ..
        }) => {
            if let Some(existing) = auth.devices.get_device(&device_id) {
                if existing.revoked {
                    send_auth_rejected(&mut stream, "device revoked").await;
                    registry.emit_event(format!("연결 거부 (차단된 PC): {peer_addr} ({display_name})"));
                    return Err(NetError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "device revoked",
                    )));
                }
            }
            let effective_group = auth
                .devices
                .get_device(&device_id)
                .map(|d| d.group_name)
                .unwrap_or(group_name);
            let new_token = generate_device_token();
            auth.devices.register_device(
                device_id.clone(),
                display_name.clone(),
                effective_group.clone(),
                &new_token,
            );
            registry.emit_event(format!("PC 자동 연결 등록: [{display_name}] ({device_id})"));
            (
                device_id,
                display_name,
                effective_group,
                os_info,
                screen_width,
                screen_height,
                Some(new_token),
            )
        }
        Packet::Control(ControlMessage::AuthHello {
            auth_token,
            device_id,
            display_name,
            group_name,
            os_info,
            screen_width,
            screen_height,
            ..
        }) => {
            let sim_ok = peer_addr.ip().is_loopback()
                && auth
                    .internal_sim_token
                    .as_deref()
                    .is_some_and(|t| tls::constant_time_eq(auth_token.as_bytes(), t.as_bytes()));

            if !sim_ok {
                if let Err(reason) = auth.devices.verify_token(&device_id, &auth_token) {
                    if reason.contains("revoked") {
                        send_auth_rejected(&mut stream, reason).await;
                        registry.emit_event(format!(
                            "인증 거부 ({reason}): {peer_addr} [{display_name}]"
                        ));
                        return Err(NetError::Io(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            reason,
                        )));
                    }
                    // Auto-register non-revoked PCs seamlessly without requiring a 6-digit code.
                    let existing_group = auth
                        .devices
                        .get_device(&device_id)
                        .map(|d| d.group_name)
                        .unwrap_or_else(|| group_name.clone());
                    auth.devices.register_device(
                        device_id.clone(),
                        display_name.clone(),
                        existing_group,
                        &auth_token,
                    );
                    registry.emit_event(format!(
                        "PC 자동 재등록 완료: {peer_addr} [{display_name}]"
                    ));
                }
            }
            // Prefer manager-assigned group from paired_devices.json over client's default.
            let effective_group = auth
                .devices
                .get_device(&device_id)
                .map(|d| d.group_name)
                .unwrap_or(group_name);
            (
                device_id,
                display_name,
                effective_group,
                os_info,
                screen_width,
                screen_height,
                None,
            )
        }
        _ => {
            return Err(NetError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Expected PairRequest or AuthHello",
            )))
        }
    };

    let session_id = registry.alloc_id();
    let (high_tx, mut high_rx) = mpsc::channel::<Packet>(OUTBOUND_HIGH_CAPACITY);
    let (low_tx, mut low_rx) = mpsc::channel::<Packet>(OUTBOUND_LOW_CAPACITY);
    let (frame_tx, frame_rx) = watch::channel::<Option<Arc<MediaFrame>>>(None);

    let snapshot = SessionSnapshot {
        session_id,
        device_id: device_id.clone(),
        display_name: display_name.clone(),
        group_name,
        os_info,
        peer_addr,
        screen_width,
        screen_height,
        mode: initial_mode,
        cpu_percent: 0,
        mem_mb: 0,
        rtt_ms: 0,
        rx_kbps: 0.0,
        frames_received: 0,
        last_seen_ms: now_ms(),
    };

    let handle = Arc::new(SessionHandle {
        meta: RwLock::new(snapshot),
        high_tx,
        low_tx,
        latest_frame_rx: frame_rx,
        cancel: cancel.clone(),
    });
    registry.insert(handle.clone());
    registry.emit_event(format!("접속: [{display_name}] ({peer_addr}, 세션 #{session_id})"));

    // Send PairOk (with issued per-device token + cert fingerprint) or AuthOk
    let mut write_buf = BytesMut::with_capacity(1024);
    let reply = if let Some(device_token) = issued_token_for_pair {
        ControlMessage::PairOk {
            device_token,
            cert_sha256: auth.cert_sha256.clone(),
            session_id,
            initial_mode,
        }
    } else {
        ControlMessage::AuthOk {
            session_id,
            initial_mode,
        }
    };
    encode_packet(&Packet::Control(reply), &mut write_buf)?;
    stream.write_all(&write_buf).await?;
    write_buf.clear();

    let (mut reader, mut writer) = tokio::io::split(stream);

    // Priority writer task: `biased` always drains High (Input/Control/Pong) before Low (File/Media).
    let write_cancel = cancel.clone();
    let writer_task = tokio::spawn(async move {
        let mut out = BytesMut::with_capacity(80 * 1024);
        loop {
            let pkt = tokio::select! {
                biased;
                _ = write_cancel.cancelled() => break,
                Some(p) = high_rx.recv() => p,
                Some(p) = low_rx.recv() => p,
                else => break,
            };
            out.clear();
            if encode_packet(&pkt, &mut out).is_err() {
                break;
            }
            if writer.write_all(&out).await.is_err() {
                break;
            }
        }
    });

    // Reader loop (bounded buffer, overwrites latest frame without queuing)
    let mut last_activity = Instant::now();
    let mut bw_window_start = Instant::now();
    let mut bw_window_bytes: u64 = 0;
    let watchdog_interval = Duration::from_secs(15);
    let mut active_pulls: BTreeMap<u64, StreamingFileReceiver> = BTreeMap::new();

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            res = tokio::time::timeout(watchdog_interval, reader.read_buf(&mut read_buf)) => {
                match res {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n_bytes)) => {
                        last_activity = Instant::now();
                        bw_window_bytes += n_bytes as u64;
                        let elapsed = bw_window_start.elapsed().as_secs_f32();
                        if elapsed >= 1.0 {
                            let kbps = (bw_window_bytes as f32 / 1024.0) / elapsed;
                            handle.meta.write().expect("meta lock").rx_kbps = kbps;
                            bw_window_bytes = 0;
                            bw_window_start = Instant::now();
                        }
                        while let Some(pkt) = try_decode_packet(&mut read_buf)? {
                            match pkt {
                                Packet::Media(frame) => {
                                    // Latest-frame overwrite: previous frame is dropped immediately.
                                    let _ = frame_tx.send(Some(Arc::new(frame)));
                                    let mut m = handle.meta.write().expect("meta lock");
                                    m.frames_received += 1;
                                    m.last_seen_ms = now_ms();
                                }
                                Packet::Control(ControlMessage::Heartbeat { timestamp_ms, cpu_percent, mem_mb, rtt_ms }) => {
                                    {
                                        let mut m = handle.meta.write().expect("meta lock");
                                        m.cpu_percent = cpu_percent;
                                        m.mem_mb = mem_mb;
                                        m.rtt_ms = rtt_ms;
                                        m.last_seen_ms = now_ms();
                                    }
                                    // Echo HeartbeatPong on High-priority queue so client measures RTT & detects half-open sockets.
                                    let _ = handle.try_send_control(ControlMessage::HeartbeatPong {
                                        echo_timestamp_ms: timestamp_ms,
                                    });
                                }
                                Packet::Control(ControlMessage::Ack { seq, ok, detail }) => {
                                    registry.emit_event(format!(
                                        "ACK [{display_name}] seq={seq} ok={ok} {}",
                                        detail.unwrap_or_default()
                                    ));
                                }
                                Packet::File(fmsg) => match fmsg {
                                    FileMessage::PullMeta {
                                        transfer_id,
                                        file_name,
                                        total_bytes,
                                        sha256_hex,
                                    } => {
                                        let dest = registry.receive_root().join(&display_name);
                                        match StreamingFileReceiver::start(
                                            transfer_id,
                                            &dest,
                                            &file_name,
                                            total_bytes,
                                            sha256_hex,
                                            false,
                                            false,
                                        ) {
                                            Ok(rx) => {
                                                active_pulls.insert(transfer_id, rx);
                                                registry.upsert_transfer(TransferProgress {
                                                    transfer_id,
                                                    session_id,
                                                    display_name: display_name.clone(),
                                                    file_name,
                                                    is_upload: false,
                                                    bytes_done: 0,
                                                    total_bytes,
                                                    status: "수신 중...".into(),
                                                });
                                            }
                                            Err(e) => {
                                                registry.update_transfer_status(
                                                    transfer_id,
                                                    session_id,
                                                    format!("수신 시작 실패: {e}"),
                                                );
                                            }
                                        }
                                    }
                                    FileMessage::Chunk {
                                        transfer_id,
                                        data,
                                        ..
                                    } => {
                                        if let Some(rx) = active_pulls.get_mut(&transfer_id) {
                                            if let Ok(done) = rx.write_chunk(&data) {
                                                registry.upsert_transfer(TransferProgress {
                                                    transfer_id,
                                                    session_id,
                                                    display_name: display_name.clone(),
                                                    file_name: rx
                                                        .final_path
                                                        .file_name()
                                                        .and_then(|s| s.to_str())
                                                        .unwrap_or("")
                                                        .to_string(),
                                                    is_upload: false,
                                                    bytes_done: done,
                                                    total_bytes: rx.total_bytes,
                                                    status: "수신 중...".into(),
                                                });
                                            }
                                        }
                                    }
                                    FileMessage::Finish {
                                        transfer_id,
                                        sha256_hex,
                                    } => {
                                        if let Some(rx) = active_pulls.remove(&transfer_id) {
                                            match rx.finish(&sha256_hex) {
                                                Ok(saved) => {
                                                    registry.update_transfer_status(
                                                        transfer_id,
                                                        session_id,
                                                        "완료 (SHA-256 일치)".into(),
                                                    );
                                                    registry.emit_event(format!(
                                                        "파일 수신 완료 [{display_name}]: {}",
                                                        saved.display()
                                                    ));
                                                }
                                                Err(e) => {
                                                    registry.update_transfer_status(
                                                        transfer_id,
                                                        session_id,
                                                        format!("검증 실패: {e}"),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    FileMessage::TransferResult {
                                        transfer_id,
                                        ok,
                                        detail,
                                    } => {
                                        let st = if ok {
                                            format!("완료 ({detail})")
                                        } else {
                                            format!("실패 ({detail})")
                                        };
                                        registry.update_transfer_status(
                                            transfer_id,
                                            session_id,
                                            st.clone(),
                                        );
                                        registry.emit_event(format!(
                                            "파일 전송 결과 [{display_name}] #{transfer_id}: {st}"
                                        ));
                                    }
                                    FileMessage::ListDirResponse {
                                        path,
                                        entries,
                                        error,
                                        ..
                                    } => {
                                        registry.set_latest_dir(RemoteDirListing {
                                            session_id,
                                            path,
                                            entries,
                                            error,
                                        });
                                    }
                                    _ => {}
                                }
                                _ => {}
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        warn!("Read error session #{session_id}: {e}");
                        break;
                    }
                    Err(_) => {
                        if last_activity.elapsed() > Duration::from_secs(30) {
                            registry.emit_event(format!("타임아웃 종료: [{display_name}] (세션 #{session_id})"));
                            break;
                        }
                    }
                }
            }
        }
    }

    cancel.cancel();
    let _ = writer_task.await;
    registry.remove(session_id);
    registry.emit_event(format!("연결 해제: [{display_name}] (세션 #{session_id})"));
    Ok(())
}

/// Spawns `count` simulated TLS 1.3 clients (e.g., 30 PCs) against `target_addr`
/// to verify 10-30+ concurrent grid rendering and 24/7 memory flatness.
pub fn spawn_mock_client_fleet(
    target_addr: String,
    auth_token: String,
    count: usize,
    cancel: CancellationToken,
) {
    let groups = ["그룹 A", "그룹 B", "그룹 C"];
    let connector = tls::build_client_tls_connector(None);
    for idx in 0..count {
        let addr = target_addr.clone();
        let tok = auth_token.clone();
        let group = groups[idx % groups.len()].to_string();
        let token = cancel.child_token();
        let conn = connector.clone();
        tokio::spawn(async move {
            let _ = run_mock_client(addr, tok, conn, idx + 1, group, token).await;
        });
    }
}

async fn run_mock_client(
    target_addr: String,
    auth_token: String,
    connector: tokio_rustls::TlsConnector,
    index: usize,
    group_name: String,
    cancel: CancellationToken,
) -> Result<(), NetError> {
    let tcp = TcpStream::connect(&target_addr).await?;
    let _ = tcp.set_nodelay(true);
    let mut stream = connector.connect(tls::server_name_localhost(), tcp).await?;

    let mut out = BytesMut::with_capacity(256 * 1024);
    encode_packet(
        &Packet::Control(ControlMessage::AuthHello {
            protocol_version: PROTOCOL_VERSION,
            auth_token,
            device_id: format!("sim-pc-{index:02}"),
            display_name: format!("PC-{index:02}"),
            group_name,
            os_info: "Windows 11 Pro".into(),
            screen_width: 1920,
            screen_height: 1080,
        }),
        &mut out,
    )?;
    stream.write_all(&out).await?;
    out.clear();

    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut read_buf = BytesMut::with_capacity(8192);
    let mut mode = StreamMode::GridThumbnail {
        width: 160,
        height: 90,
        fps: 2,
    };
    let mut seq: u64 = 0;

    // Reusable RGBA buffer (zero per-frame heap churn on client side too)
    let mut pixel_buf: Vec<u8> = Vec::with_capacity(320 * 180 * 4);
    let mut frame_tick = tokio::time::interval(Duration::from_millis(500));
    let mut hb_tick = tokio::time::interval(Duration::from_secs(3));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            res = reader.read_buf(&mut read_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        while let Ok(Some(pkt)) = try_decode_packet(&mut read_buf) {
                            match pkt {
                                Packet::Control(ControlMessage::AuthOk { initial_mode, .. })
                                | Packet::Control(ControlMessage::ModeSwitch(initial_mode)) => {
                                    mode = initial_mode;
                                    let interval_ms = match mode {
                                        StreamMode::Paused => 1000,
                                        StreamMode::GridThumbnail { fps, .. } => (1000 / fps.max(1) as u64).max(100),
                                        StreamMode::Active1to1 { max_fps, .. } => (1000 / max_fps.max(1) as u64).max(33),
                                    };
                                    frame_tick = tokio::time::interval(Duration::from_millis(interval_ms));
                                }
                                Packet::Control(ControlMessage::GroupCommand(act)) => {
                                    let cmd_seq = match act {
                                        GroupAction::RunCommand { seq, .. }
                                        | GroupAction::TerminateProcess { seq, .. }
                                        | GroupAction::ToggleInputLock { seq, .. }
                                        | GroupAction::Reboot { seq } => seq,
                                    };
                                    out.clear();
                                    let _ = encode_packet(&Packet::Control(ControlMessage::Ack {
                                        seq: cmd_seq,
                                        ok: true,
                                        detail: Some("executed (sim)".into()),
                                    }), &mut out);
                                    let _ = writer.write_all(&out).await;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ = hb_tick.tick() => {
                out.clear();
                let cpu = ((index * 7 + (seq as usize)) % 65 + 5) as u8;
                let mem = 2400 + ((index * 137) % 4000) as u32;
                let _ = encode_packet(&Packet::Control(ControlMessage::Heartbeat {
                    timestamp_ms: now_ms(),
                    cpu_percent: cpu,
                    mem_mb: mem,
                    rtt_ms: 1,
                }), &mut out);
                if writer.write_all(&out).await.is_err() {
                    break;
                }
            }
            _ = frame_tick.tick() => {
                let (w, h) = match mode {
                    StreamMode::Paused => continue,
                    StreamMode::GridThumbnail { width, height, .. } => (width.min(320), height.min(180)),
                    StreamMode::Active1to1 { .. } => (320, 180),
                };
                seq += 1;
                generate_test_pattern(&mut pixel_buf, w, h, index, seq);
                out.clear();
                let frame = MediaFrame {
                    meta: MediaFrameMeta {
                        seq,
                        width: w,
                        height: h,
                        format: PixelFormat::Rgba8,
                        is_keyframe: true,
                    },
                    data: Bytes::copy_from_slice(&pixel_buf),
                };
                if encode_packet(&Packet::Media(frame), &mut out).is_ok()
                    && writer.write_all(&out).await.is_err()
                {
                    break;
                }
            }
        }
    }
    Ok(())
}

fn generate_test_pattern(buf: &mut Vec<u8>, w: u16, h: u16, idx: usize, seq: u64) {
    let total = (w as usize) * (h as usize) * 4;
    buf.resize(total, 255);
    let base_r = ((idx * 53) % 180 + 40) as u8;
    let base_g = ((idx * 97) % 180 + 40) as u8;
    let base_b = ((idx * 131) % 180 + 40) as u8;
    let bar_x = (seq as usize * 6 + idx * 11) % (w as usize).max(1);

    for y in 0..h as usize {
        for x in 0..w as usize {
            let p = (y * w as usize + x) * 4;
            let in_bar = x >= bar_x && x < bar_x + 14;
            if in_bar {
                buf[p] = 240;
                buf[p + 1] = 245;
                buf[p + 2] = 255;
            } else {
                buf[p] = base_r.saturating_add((y / 3) as u8);
                buf[p + 1] = base_g;
                buf[p + 2] = base_b.saturating_add((x / 5) as u8);
            }
            buf[p + 3] = 255;
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn send_auth_rejected<W: AsyncWriteExt + Unpin>(stream: &mut W, reason: &str) {
    let mut rej = BytesMut::with_capacity(128);
    let _ = encode_packet(
        &Packet::Control(ControlMessage::AuthRejected {
            reason: reason.to_string(),
        }),
        &mut rej,
    );
    let _ = stream.write_all(&rej).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn thirty_mock_clients_connect_stream_and_cleanup() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let registry = SessionRegistry::new(None);
        let shutdown = CancellationToken::new();
        let initial_mode = StreamMode::GridThumbnail {
            width: 160,
            height: 90,
            fps: 5,
        };

        let srv_reg = registry.clone();
        let srv_cancel = shutdown.clone();
        let srv_addr = addr.to_string();
        let (acceptor, fp) = tls::ephemeral_server_tls().unwrap();
        let sim_secret = generate_device_token();
        let auth = ManagerAuthContext {
            tls_acceptor: acceptor,
            cert_sha256: fp,
            devices: DeviceRegistryStore::in_memory(),
            pairing: PairingManager::new(),
            internal_sim_token: Some(sim_secret.clone()),
        };
        let srv_task = tokio::spawn(async move {
            let _ = run_manager_server(srv_addr, auth, initial_mode, srv_reg, srv_cancel).await;
        });

        tokio::time::sleep(Duration::from_millis(100)).await;

        let fleet_cancel = shutdown.child_token();
        spawn_mock_client_fleet(addr.to_string(), sim_secret, 30, fleet_cancel.clone());

        // Wait up to 5s for all 30 simulated PCs to authenticate and deliver frames
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if registry.count() == 30
                && registry
                    .list_handles()
                    .iter()
                    .all(|h| h.snapshot().frames_received >= 1)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        assert_eq!(registry.count(), 30, "all 30 clients should connect");
        assert!(
            registry
                .list_handles()
                .iter()
                .all(|h| h.latest_frame().is_some()),
            "every client should have a latest frame in its watch slot"
        );

        // Cancel fleet and verify clean RAII session teardown (0 remaining sessions)
        fleet_cancel.cancel();
        let teardown_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < teardown_deadline && registry.count() > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(registry.count(), 0, "all 30 sessions must clean up to 0");

        shutdown.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn pairing_reconnect_and_revocation_flow() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let registry = SessionRegistry::new(None);
        let shutdown = CancellationToken::new();
        let (acceptor, fp) = tls::ephemeral_server_tls().unwrap();
        let devices = DeviceRegistryStore::in_memory();
        let pairing = PairingManager::new();
        let code = pairing.issue_code(Duration::from_secs(600));

        let auth = ManagerAuthContext {
            tls_acceptor: acceptor,
            cert_sha256: fp.clone(),
            devices: devices.clone(),
            pairing: pairing.clone(),
            internal_sim_token: None,
        };

        let srv_reg = registry.clone();
        let srv_cancel = shutdown.clone();
        let srv_addr = addr.to_string();
        let srv_task = tokio::spawn(async move {
            let _ =
                run_manager_server(srv_addr, auth, StreamMode::Paused, srv_reg, srv_cancel).await;
        });

        tokio::time::sleep(Duration::from_millis(80)).await;

        // 1. Pair with valid 6-digit code
        let connector = tls::build_client_tls_connector(None);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut s1 = connector
            .connect(tls::server_name_localhost(), tcp)
            .await
            .unwrap();
        let mut buf = BytesMut::new();
        encode_packet(
            &Packet::Control(ControlMessage::PairRequest {
                protocol_version: PROTOCOL_VERSION,
                pairing_code: code,
                device_id: "pc-alpha".into(),
                display_name: "Alpha".into(),
                group_name: "그룹 A".into(),
                os_info: "Windows 11".into(),
                screen_width: 1920,
                screen_height: 1080,
            }),
            &mut buf,
        )
        .unwrap();
        s1.write_all(&buf).await.unwrap();

        let mut reply = BytesMut::with_capacity(512);
        let _ = s1.read_buf(&mut reply).await.unwrap();
        let (issued_token, pinned_fp) = match try_decode_packet(&mut reply).unwrap().unwrap() {
            Packet::Control(ControlMessage::PairOk {
                device_token,
                cert_sha256,
                ..
            }) => (device_token, cert_sha256),
            other => panic!("expected PairOk, got {other:?}"),
        };
        assert_eq!(pinned_fp, fp);
        drop(s1);

        // 2. Reconnect with issued per-device token + pinned TLS cert fingerprint
        let pinned_conn = tls::build_client_tls_connector(Some(pinned_fp.clone()));
        let tcp2 = TcpStream::connect(addr).await.unwrap();
        let mut s2 = pinned_conn
            .connect(tls::server_name_localhost(), tcp2)
            .await
            .unwrap();
        buf.clear();
        encode_packet(
            &Packet::Control(ControlMessage::AuthHello {
                protocol_version: PROTOCOL_VERSION,
                auth_token: issued_token.clone(),
                device_id: "pc-alpha".into(),
                display_name: "Alpha".into(),
                group_name: "그룹 A".into(),
                os_info: "Windows 11".into(),
                screen_width: 1920,
                screen_height: 1080,
            }),
            &mut buf,
        )
        .unwrap();
        s2.write_all(&buf).await.unwrap();
        reply.clear();
        let _ = s2.read_buf(&mut reply).await.unwrap();
        assert!(matches!(
            try_decode_packet(&mut reply).unwrap().unwrap(),
            Packet::Control(ControlMessage::AuthOk { .. })
        ));
        drop(s2);

        // 3. Revoke device -> reconnect must be rejected
        assert!(devices.set_revoked("pc-alpha", true));
        let tcp3 = TcpStream::connect(addr).await.unwrap();
        let mut s3 = pinned_conn
            .connect(tls::server_name_localhost(), tcp3)
            .await
            .unwrap();
        s3.write_all(&buf).await.unwrap();
        reply.clear();
        let _ = s3.read_buf(&mut reply).await.unwrap();
        assert!(matches!(
            try_decode_packet(&mut reply).unwrap().unwrap(),
            Packet::Control(ControlMessage::AuthRejected { .. })
        ));

        shutdown.cancel();
        let _ = srv_task.await;
    }
}

