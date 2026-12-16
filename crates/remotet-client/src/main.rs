#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod capture;
mod input;
mod setup_gui;
mod sysinfo;

use bytes::{Bytes, BytesMut};
use capture::{ScreenCapturer, Win32ScreenCapturer};
use mimalloc::MiMalloc;
use remotet_net::file_ops::{file_sha256_and_size, StreamingFileReceiver};
use remotet_proto::{
    encode_packet, try_decode_packet, ControlMessage, DirEntryInfo, FileMessage, GroupAction,
    MediaFrame, MediaFrameMeta, Packet, PixelFormat, StreamMode, FILE_CHUNK_SIZE, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Max concurrent inbound file pushes (prevents file-handle/disk exhaustion on abandoned pushes).
const MAX_CONCURRENT_PUSHES: usize = 8;
/// Evict incomplete inbound pushes idle for more than 5 minutes.
const STALE_PUSH_TIMEOUT: Duration = Duration::from_secs(300);
/// After 60 seconds with zero screen changes in Grid mode, slow capture down to 0.5 FPS.
const IDLE_SLEEP_THRESHOLD: Duration = Duration::from_secs(60);
/// Bounded outbound high-priority channel (Heartbeat, Ack, TransferResult).
const CLIENT_HIGH_CAPACITY: usize = 32;
/// Bounded outbound low-priority channel (Media JPEG frames + 64 KiB Pull chunks).
const CLIENT_LOW_CAPACITY: usize = 32;
/// Disconnect & reconnect if manager sends no packet / HeartbeatPong for 15s (half-open detection).
const HALF_OPEN_TIMEOUT: Duration = Duration::from_secs(15);

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientConfig {
    manager_addr: String,
    /// Set to `true` once the user saves the manager address so restarts connect automatically.
    #[serde(default)]
    configured: bool,
    /// Per-device 256-bit token encrypted locally with Windows DPAPI (hex).
    #[serde(default)]
    encrypted_token_hex: Option<String>,
    #[serde(default)]
    pinned_cert_sha256: Option<String>,
    device_id: String,
    display_name: String,
    group_name: String,
    allow_input: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WIN-PC".into());
        Self {
            manager_addr: "127.0.0.1:65333".into(),
            configured: false,
            encrypted_token_hex: None,
            pinned_cert_sha256: None,
            device_id: format!("rust-{host}"),
            display_name: host,
            group_name: "기본".into(),
            allow_input: true,
        }
    }
}

fn config_path() -> PathBuf {
    // Anchor next to `remotet-client.exe` so Windows auto-start (CWD=System32) always finds it.
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("client_config.json")))
        .unwrap_or_else(|| PathBuf::from("client_config.json"))
}

fn save_config(cfg: &ClientConfig) {
    if let Ok(text) = serde_json::to_string_pretty(cfg) {
        let _ = fs::write(config_path(), text);
    }
}

fn load_config() -> (ClientConfig, Option<String>, bool, bool) {
    let cfg_path = config_path();
    let mut cfg = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|s| serde_json::from_str::<ClientConfig>(&s).ok())
        .unwrap_or_else(|| {
            let def = ClientConfig::default();
            save_config(&def);
            def
        });

    // CLI overrides: --manager host:port --name PC01 --group "그룹 A" --pair 482-917 --cert-fp SHA256 --setup --post-update
    let args: Vec<String> = std::env::args().collect();
    let mut pair_code: Option<String> = None;
    let mut force_setup = false;
    let mut post_update = false;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--setup" {
            force_setup = true;
            i += 1;
            continue;
        }
        if args[i] == "--post-update" {
            post_update = true;
            i += 1;
            continue;
        }
        if i + 1 < args.len() {
            match args[i].as_str() {
                "--manager" => {
                    cfg.manager_addr =
                        remotet_net::netinfo::normalize_manager_addr(&args[i + 1], 65333);
                    cfg.configured = true;
                }
                "--name" => cfg.display_name = args[i + 1].clone(),
                "--group" => cfg.group_name = args[i + 1].clone(),
                "--pair" => pair_code = Some(args[i + 1].clone()),
                "--cert-fp" => cfg.pinned_cert_sha256 = Some(args[i + 1].clone()),
                _ => {}
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    cfg.manager_addr = remotet_net::netinfo::normalize_manager_addr(&cfg.manager_addr, 65333);
    (cfg, pair_code, force_setup, post_update)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 1)]
async fn main() {
    sysinfo::enable_dpi_awareness();
    sysinfo::lower_process_priority();
    tracing_subscriber::fmt().with_env_filter("info").init();
    let (mut cfg, mut pair_code, mut force_setup, post_update) = load_config();

    // Clean up any leftover `.bak` or `.updater.cmd` from a previous self-update.
    cleanup_update_artifacts();

    // After self-update restart, wait briefly for the previous process mutex to release
    // so we never show the duplicate-instance popup.
    let _instance_guard = if post_update {
        let mut acquired = None;
        for _ in 0..20 {
            if let Ok(g) = setup_gui::acquire_single_instance_or_prompt_silent() {
                acquired = Some(g);
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        acquired
    } else {
        match setup_gui::acquire_single_instance_or_prompt() {
            Ok(guard) => Some(guard),
            Err(true) => {
                force_setup = true;
                None
            }
            Err(false) => return,
        }
    };

    let already_configured = cfg.configured || cfg.encrypted_token_hex.is_some();
    if force_setup || !already_configured {
        if let Some(res) =
            setup_gui::show_pairing_dialog(&cfg.manager_addr, &cfg.display_name, &cfg.group_name)
        {
            cfg.manager_addr =
                remotet_net::netinfo::normalize_manager_addr(&res.manager_addr, 65333);
            if !res.display_name.is_empty() {
                cfg.display_name = res.display_name;
            }
            if !res.group_name.is_empty() {
                cfg.group_name = res.group_name;
            }
            cfg.configured = true;
            cfg.encrypted_token_hex = None;
            cfg.pinned_cert_sha256 = None;
            save_config(&cfg);
            if let Err(e) = setup_gui::set_autostart(res.enable_autostart) {
                warn!("Auto-start registration warning: {e}");
            } else {
                info!("Windows auto-start set to {}", res.enable_autostart);
            }
        } else if !already_configured || force_setup {
            info!("Setup cancelled by user; exiting.");
            return;
        }
    }

    info!(
        "RemoteT Rust Client starting: name={}, manager={}, paired={}",
        cfg.display_name,
        cfg.manager_addr,
        cfg.encrypted_token_hex.is_some()
    );

    let mut backoff_secs = 1u64;
    loop {
        if cfg.encrypted_token_hex.is_none() && pair_code.is_none() {
            pair_code = Some("AUTO".to_string());
        }
        match run_session(&mut cfg, &mut pair_code).await {
            Ok(()) => {
                info!("Session ended cleanly; reconnecting...");
                backoff_secs = 1;
            }
            Err(e) => {
                warn!("Connection error: {e}; retrying in {backoff_secs}s");
                if e.contains("device revoked") {
                    setup_gui::show_error_box(
                        "RemoteT 연결 차단됨",
                        "매니저에서 이 PC의 접속이 차단되었습니다.\n매니저에서 차단을 해제한 뒤 다시 실행해 주세요.",
                    );
                    return;
                }
                if e.contains("authentication rejected")
                    || e.contains("TLS 1.3 handshake failed")
                    || e.contains("DPAPI decrypt failed")
                {
                    // Clear stale token/cert pin and auto-register on next retry without user prompt.
                    cfg.encrypted_token_hex = None;
                    cfg.pinned_cert_sha256 = None;
                    pair_code = Some("AUTO".to_string());
                    save_config(&cfg);
                }
            }
        }
        // Exponential backoff + randomized jitter (prevents 30-PC thundering herd on manager restart).
        let jitter_ms = (now_ms().wrapping_mul(6364136223846793005) >> 53) % 750;
        tokio::time::sleep(Duration::from_secs(backoff_secs) + Duration::from_millis(jitter_ms))
            .await;
        backoff_secs = (backoff_secs * 2).min(10);
    }
}

async fn run_session(cfg: &mut ClientConfig, pair_code: &mut Option<String>) -> Result<(), String> {
    let mut capturer = Win32ScreenCapturer::new()?;
    let (screen_w, screen_h) = capturer.screen_size();

    let tcp = TcpStream::connect(&cfg.manager_addr)
        .await
        .map_err(|e| format!("connect failed: {e}"))?;
    remotet_net::configure_tcp_socket(&tcp);

    let is_pairing = pair_code.is_some();
    let pin = if is_pairing {
        None
    } else {
        cfg.pinned_cert_sha256.clone()
    };
    let connector = remotet_net::tls::build_client_tls_connector(pin);
    let mut stream = connector
        .connect(remotet_net::tls::server_name_localhost(), tcp)
        .await
        .map_err(|e| format!("TLS 1.3 handshake failed: {e}"))?;
    info!("Connected to manager {} (TLS 1.3)", cfg.manager_addr);

    let mut out = BytesMut::with_capacity(64 * 1024);
    let handshake_msg = if let Some(code) = pair_code.as_ref() {
        ControlMessage::PairRequest {
            protocol_version: PROTOCOL_VERSION,
            pairing_code: code.clone(),
            device_id: cfg.device_id.clone(),
            display_name: cfg.display_name.clone(),
            group_name: cfg.group_name.clone(),
            os_info: format!("Windows ({}x{})", screen_w, screen_h),
            screen_width: screen_w,
            screen_height: screen_h,
        }
    } else {
        let enc_hex = cfg
            .encrypted_token_hex
            .as_deref()
            .ok_or_else(|| "missing DPAPI device token".to_string())?;
        let token = remotet_storage::dpapi::unprotect_from_hex(enc_hex)
            .map_err(|e| format!("DPAPI decrypt failed: {e}"))?;
        ControlMessage::AuthHello {
            protocol_version: PROTOCOL_VERSION,
            auth_token: token,
            device_id: cfg.device_id.clone(),
            display_name: cfg.display_name.clone(),
            group_name: cfg.group_name.clone(),
            os_info: format!("Windows ({}x{})", screen_w, screen_h),
            screen_width: screen_w,
            screen_height: screen_h,
        }
    };

    encode_packet(&Packet::Control(handshake_msg), &mut out).map_err(|e| e.to_string())?;
    stream.write_all(&out).await.map_err(|e| e.to_string())?;
    out.clear();

    let (mut reader, mut writer) = tokio::io::split(stream);
    let session_cancel = CancellationToken::new();
    let (high_tx, mut high_rx) = mpsc::channel::<Packet>(CLIENT_HIGH_CAPACITY);
    let (low_tx, mut low_rx) = mpsc::channel::<Packet>(CLIENT_LOW_CAPACITY);

    // Priority writer task: `biased` guarantees Heartbeat/Ack never wait behind 64 KiB Pull chunks.
    let writer_cancel = session_cancel.clone();
    let writer_task = tokio::spawn(async move {
        let mut wbuf = BytesMut::with_capacity(80 * 1024);
        loop {
            let pkt = tokio::select! {
                biased;
                _ = writer_cancel.cancelled() => break,
                Some(p) = high_rx.recv() => p,
                Some(p) = low_rx.recv() => p,
                else => break,
            };
            wbuf.clear();
            if encode_packet(&pkt, &mut wbuf).is_err() {
                break;
            }
            if writer.write_all(&wbuf).await.is_err() {
                break;
            }
            if wbuf.capacity() > 256 * 1024 {
                wbuf = BytesMut::with_capacity(80 * 1024);
            }
        }
    });

    let mut read_buf = BytesMut::with_capacity(16 * 1024);
    let mut mode = StreamMode::GridThumbnail {
        width: 256,
        height: 144,
        fps: 1,
    };
    let mut seq: u64 = 0;
    // Start small (grid 256x144 = 144 KB) instead of 2 MiB; grow only during 1:1 and shrink back!
    let mut pixel_buf: Vec<u8> = Vec::with_capacity(256 * 144 * 4);
    let mut jpeg_buf: Vec<u8> = Vec::with_capacity(32 * 1024);
    let mut last_frame_hash: Option<u64> = None;
    let mut last_screen_change = Instant::now();
    let mut last_manager_rx = Instant::now();
    let mut last_rtt_ms: u16 = 0;
    let mut idle_sleep_active = false;
    let mut active_pushes: BTreeMap<u64, (StreamingFileReceiver, Instant)> = BTreeMap::new();
    let mut cpu_sampler = sysinfo::CpuSampler::default();
    let mut frame_tick = make_frame_interval(mode);
    let mut hb_tick = tokio::time::interval(Duration::from_secs(5));
    hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let session_res: Result<(), String> = 'session: loop {
        tokio::select! {
            res = reader.read_buf(&mut read_buf) => {
                let n = match res {
                    Ok(n) => n,
                    Err(e) => break 'session Err(format!("read error: {e}")),
                };
                if n == 0 {
                    break 'session Ok(());
                }
                last_manager_rx = Instant::now();
                while let Some(pkt) = match try_decode_packet(&mut read_buf) {
                    Ok(p) => p,
                    Err(e) => break 'session Err(e.to_string()),
                } {
                    match pkt {
                        Packet::Control(ControlMessage::PairOk {
                            device_token,
                            cert_sha256,
                            session_id,
                            initial_mode,
                        }) => {
                            let enc = match remotet_storage::dpapi::protect_to_hex(&device_token) {
                                Ok(v) => v,
                                Err(e) => break 'session Err(format!("DPAPI protect failed: {e}")),
                            };
                            cfg.configured = true;
                            cfg.encrypted_token_hex = Some(enc);
                            cfg.pinned_cert_sha256 = Some(cert_sha256);
                            save_config(cfg);
                            *pair_code = None;
                            info!(
                                "Pairing succeeded (session #{session_id}); DPAPI token & TLS cert pinned to client_config.json"
                            );
                            mode = initial_mode;
                            last_frame_hash = None;
                            idle_sleep_active = false;
                            last_screen_change = Instant::now();
                            frame_tick = make_frame_interval(mode);
                        }
                        Packet::Control(ControlMessage::AuthOk { session_id, initial_mode }) => {
                            info!("Authenticated as session #{session_id}, mode={initial_mode:?}");
                            mode = initial_mode;
                            last_frame_hash = None;
                            idle_sleep_active = false;
                            last_screen_change = Instant::now();
                            frame_tick = make_frame_interval(mode);
                        }
                        Packet::Control(ControlMessage::AuthRejected { reason }) => {
                            break 'session Err(format!("authentication rejected by manager: {reason}"));
                        }
                        Packet::Control(ControlMessage::HeartbeatPong { echo_timestamp_ms }) => {
                            let rtt = now_ms().saturating_sub(echo_timestamp_ms).min(u16::MAX as u64) as u16;
                            last_rtt_ms = rtt;
                        }
                        Packet::Control(ControlMessage::ModeSwitch(new_mode)) => {
                            info!("Mode switched -> {new_mode:?}");
                            mode = new_mode;
                            last_frame_hash = None;
                            idle_sleep_active = false;
                            last_screen_change = Instant::now();
                            frame_tick = make_frame_interval(mode);
                            // Reclaim RAM and GDI bitmap handles when leaving Active1to1 or pausing.
                            match mode {
                                StreamMode::Paused => {
                                    capturer.release_cached_surface();
                                    pixel_buf.clear();
                                    pixel_buf.shrink_to_fit();
                                    jpeg_buf.clear();
                                    jpeg_buf.shrink_to(16 * 1024);
                                }
                                StreamMode::GridThumbnail { .. } => {
                                    pixel_buf.clear();
                                    pixel_buf.shrink_to(320 * 180 * 4);
                                    jpeg_buf.clear();
                                    jpeg_buf.shrink_to(32 * 1024);
                                }
                                StreamMode::Active1to1 { .. } => {}
                            }
                        }
                        Packet::Control(ControlMessage::Input(ev)) => {
                            if cfg.allow_input {
                                input::inject_input(&ev);
                                // Wake up from adaptive idle sleep immediately on user input.
                                last_screen_change = Instant::now();
                                if idle_sleep_active {
                                    idle_sleep_active = false;
                                    frame_tick = make_frame_interval(mode);
                                }
                            }
                        }
                        Packet::Control(ControlMessage::GroupCommand(action)) => {
                            let (ack_seq, ok, detail) = handle_group_action(&action).await;
                            let _ = high_tx.try_send(Packet::Control(ControlMessage::Ack {
                                seq: ack_seq,
                                ok,
                                detail,
                            }));
                        }
                        Packet::File(fmsg) => {
                            handle_file_message(fmsg, &mut active_pushes, &high_tx, &low_tx, &session_cancel).await;
                        }
                        _ => {}
                    }
                }
            }
            _ = hb_tick.tick() => {
                // Half-open TCP detection: if manager hasn't responded to pings for 15s, reconnect.
                if last_manager_rx.elapsed() > HALF_OPEN_TIMEOUT {
                    break 'session Err("manager heartbeat timeout (half-open detected)".into());
                }

                // Evict stale incomplete file pushes to guarantee zero leaked file handles / .part files.
                active_pushes.retain(|_, (_, last_touch)| last_touch.elapsed() < STALE_PUSH_TIMEOUT);

                if high_tx
                    .try_send(Packet::Control(ControlMessage::Heartbeat {
                        timestamp_ms: now_ms(),
                        cpu_percent: cpu_sampler.sample_percent(),
                        mem_mb: sysinfo::system_memory_used_mb(),
                        rtt_ms: last_rtt_ms,
                    }))
                    .is_err()
                    && high_tx.is_closed()
                {
                    break 'session Err("outbound writer closed".into());
                }
            }
            _ = frame_tick.tick() => {
                let (src_w, src_h) = capturer.screen_size();
                let (dst_w, dst_h, jpeg_quality) = match mode {
                    StreamMode::Paused => continue,
                    StreamMode::GridThumbnail { width, height, .. } => {
                        let (w, h) = fit_aspect(src_w, src_h, width.min(320), height.min(180));
                        (w, h, 55u8)
                    }
                    StreamMode::Active1to1 { quality, .. } => {
                        // Preserve exact physical aspect ratio up to crisp 1920x1080 (Full HD) for 1:1 control.
                        let (w, h) = fit_aspect(src_w, src_h, 1920, 1080);
                        (w, h, quality.clamp(50, 92))
                    }
                };
                if let Err(e) = capturer.capture_bgra_scaled(dst_w, dst_h, &mut pixel_buf) {
                    warn!("Capture error: {e}");
                    continue;
                }

                // Skip encoding & network transmission when the screen has not changed.
                let hash = fast_frame_hash(&pixel_buf);
                if last_frame_hash == Some(hash) {
                    // Adaptive idle sleep: after 60s unchanged in Grid mode, slow down to 0.5 FPS.
                    if matches!(mode, StreamMode::GridThumbnail { .. })
                        && !idle_sleep_active
                        && last_screen_change.elapsed() >= IDLE_SLEEP_THRESHOLD
                    {
                        idle_sleep_active = true;
                        let mut slow = tokio::time::interval(Duration::from_secs(2));
                        slow.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        frame_tick = slow;
                    }
                    continue;
                }
                last_frame_hash = Some(hash);
                last_screen_change = Instant::now();
                if idle_sleep_active {
                    idle_sleep_active = false;
                    frame_tick = make_frame_interval(mode);
                }

                jpeg_buf.clear();
                let encoder = jpeg_encoder::Encoder::new(&mut jpeg_buf, jpeg_quality);
                if let Err(e) = encoder.encode(&pixel_buf, dst_w, dst_h, jpeg_encoder::ColorType::Bgra) {
                    warn!("JPEG encode error: {e}");
                    continue;
                }

                seq += 1;
                let frame = MediaFrame {
                    meta: MediaFrameMeta {
                        seq,
                        width: dst_w,
                        height: dst_h,
                        format: PixelFormat::Jpeg,
                        is_keyframe: true,
                    },
                    data: Bytes::copy_from_slice(&jpeg_buf),
                };
                // Drop frame if low-priority channel is busy rather than blocking High-priority Control.
                let _ = low_tx.try_send(Packet::Media(frame));
            }
        }
    };

    session_cancel.cancel();
    drop(high_tx);
    drop(low_tx);
    let _ = writer_task.await;
    session_res
}

fn fit_aspect(src_w: u16, src_h: u16, max_w: u16, max_h: u16) -> (u16, u16) {
    let sw = (src_w as f32).max(1.0);
    let sh = (src_h as f32).max(1.0);
    let mw = (max_w as f32).max(1.0);
    let mh = (max_h as f32).max(1.0);
    let scale = (mw / sw).min(mh / sh).min(1.0);
    let w = ((sw * scale).round() as u16).max(2) & !1;
    let h = ((sh * scale).round() as u16).max(2) & !1;
    (w.max(2), h.max(2))
}

fn fast_frame_hash(rgba: &[u8]) -> u64 {
    // Sample every 16th byte (4 pixels stride) with FNV-1a for sub-millisecond change detection.
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in rgba.iter().step_by(16) {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn make_frame_interval(mode: StreamMode) -> tokio::time::Interval {
    let ms = match mode {
        StreamMode::Paused => 1000,
        StreamMode::GridThumbnail { fps, .. } => (1000 / fps.max(1) as u64).max(33),
        StreamMode::Active1to1 { max_fps, .. } => (1000 / max_fps.max(1) as u64).max(16),
    };
    let mut iv = tokio::time::interval(Duration::from_millis(ms));
    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    iv
}

async fn handle_group_action(action: &GroupAction) -> (u64, bool, Option<String>) {
    match action {
        GroupAction::RunCommand { seq, path, args } => match Command::new(path).args(args).spawn() {
            Ok(child) => (*seq, true, Some(format!("spawned pid={:?}", child.id()))),
            Err(e) => (*seq, false, Some(format!("spawn failed: {e}"))),
        },
        GroupAction::TerminateProcess { seq, image_name } => {
            let status = Command::new("taskkill")
                .args(["/F", "/IM", image_name])
                .status()
                .await;
            match status {
                Ok(s) => (*seq, s.success(), Some(format!("exit={s}"))),
                Err(e) => (*seq, false, Some(e.to_string())),
            }
        }
        GroupAction::ToggleInputLock { seq, locked } => (
            *seq,
            true,
            Some(format!("input_lock={locked} (acknowledged)")),
        ),
        GroupAction::Reboot { seq } => (*seq, false, Some("reboot disabled in prototype".into())),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn handle_file_message(
    fmsg: FileMessage,
    active_pushes: &mut BTreeMap<u64, (StreamingFileReceiver, Instant)>,
    high_tx: &mpsc::Sender<Packet>,
    low_tx: &mpsc::Sender<Packet>,
    session_cancel: &CancellationToken,
) {
    match fmsg {
        FileMessage::PushStart {
            transfer_id,
            file_name,
            dest_dir,
            total_bytes,
            sha256_hex,
            run_after_save,
            is_self_update,
        } => {
            if active_pushes.len() >= MAX_CONCURRENT_PUSHES {
                if let Some((&oldest_id, _)) = active_pushes.iter().min_by_key(|(_, (_, t))| *t) {
                    active_pushes.remove(&oldest_id);
                }
            }
            let target_dir = if is_self_update {
                // Stage self-update in %TEMP%\remotet_update so Defender/folder locks on exe_dir
                // do not block the download, while pre-checking write access to exe_dir.
                if let Ok(exe_path) = std::env::current_exe() {
                    if let Some(exe_dir) = exe_path.parent() {
                        let probe = exe_dir.join(".remotet_write_probe.tmp");
                        match fs::write(&probe, b"ok") {
                            Ok(()) => {
                                let _ = fs::remove_file(&probe);
                            }
                            Err(e) => {
                                send_file_result(
                                    transfer_id,
                                    false,
                                    format!(
                                        "업데이트 폴더({}) 쓰기 권한 없음 ({e}) — 일반 폴더로 옮기거나 관리자 권한으로 실행하세요",
                                        exe_dir.display()
                                    ),
                                    high_tx,
                                )
                                .await;
                                return;
                            }
                        }
                    }
                }
                std::env::temp_dir().join("remotet_update")
            } else if dest_dir.trim().is_empty() {
                default_receive_dir()
            } else {
                PathBuf::from(dest_dir)
            };
            let save_name = if is_self_update {
                "remotet-client.new.exe".to_string()
            } else {
                file_name
            };
            match StreamingFileReceiver::start(
                transfer_id,
                &target_dir,
                &save_name,
                total_bytes,
                sha256_hex,
                run_after_save,
                is_self_update,
            ) {
                Ok(rx) => {
                    active_pushes.insert(transfer_id, (rx, Instant::now()));
                }
                Err(e) => {
                    send_file_result(transfer_id, false, e, high_tx).await;
                }
            }
        }
        FileMessage::Chunk {
            transfer_id,
            data,
            ..
        } => {
            if let Some((rx, last_touch)) = active_pushes.get_mut(&transfer_id) {
                *last_touch = Instant::now();
                if let Err(e) = rx.write_chunk(&data) {
                    active_pushes.remove(&transfer_id);
                    send_file_result(transfer_id, false, e, high_tx).await;
                }
            }
        }
        FileMessage::Finish {
            transfer_id,
            sha256_hex,
        } => {
            if let Some((rx, _)) = active_pushes.remove(&transfer_id) {
                let run_after = rx.run_after_save;
                let self_update = rx.is_self_update;
                match rx.finish(&sha256_hex) {
                    Ok(saved_path) => {
                        if self_update {
                            // Sanity-check that the downloaded binary is a valid Windows PE ("MZ").
                            let is_pe = fs::read(&saved_path)
                                .ok()
                                .is_some_and(|b| b.len() >= 64 && &b[..2] == b"MZ");
                            if !is_pe {
                                let _ = fs::remove_file(&saved_path);
                                send_file_result(
                                    transfer_id,
                                    false,
                                    "업데이트 파일이 유효한 Windows 실행파일(MZ)이 아닙니다".into(),
                                    high_tx,
                                )
                                .await;
                                return;
                            }
                            send_file_result(
                                transfer_id,
                                true,
                                "SHA-256 + PE 검증 완료, 종료 후 자동 재실행 (연결 정보 유지)"
                                    .into(),
                                high_tx,
                            )
                            .await;
                            // Give the writer task time to flush TransferResult before exiting.
                            tokio::time::sleep(Duration::from_millis(350)).await;
                            if let Err(e) = trigger_self_update(&saved_path) {
                                warn!("Self-update launch failed: {e}");
                            } else {
                                std::process::exit(0);
                            }
                        } else {
                            let mut detail = format!("저장됨: {}", saved_path.display());
                            if run_after {
                                match Command::new(&saved_path).spawn() {
                                    Ok(c) => {
                                        detail.push_str(&format!(" (실행 pid={:?})", c.id()))
                                    }
                                    Err(e) => detail.push_str(&format!(" (실행 실패: {e})")),
                                }
                            }
                            send_file_result(transfer_id, true, detail, high_tx).await;
                        }
                    }
                    Err(e) => {
                        send_file_result(transfer_id, false, e, high_tx).await;
                    }
                }
            }
        }
        FileMessage::PullRequest {
            transfer_id,
            remote_path,
        } => {
            // Stream large Pull files on Low-priority queue so High-priority Heartbeat/Ack stay at 0ms!
            let tx = low_tx.clone();
            let err_tx = high_tx.clone();
            let cancel = session_cancel.child_token();
            tokio::spawn(async move {
                let path = PathBuf::from(&remote_path);
                let file_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file.bin")
                    .to_string();
                let path_for_hash = path.clone();
                let hash_res =
                    tokio::task::spawn_blocking(move || file_sha256_and_size(&path_for_hash)).await;
                let (sha256_hex, total_bytes) = match hash_res {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        send_file_result(transfer_id, false, e, &err_tx).await;
                        return;
                    }
                    Err(e) => {
                        send_file_result(transfer_id, false, e.to_string(), &err_tx).await;
                        return;
                    }
                };

                if tx
                    .send(Packet::File(FileMessage::PullMeta {
                        transfer_id,
                        file_name,
                        total_bytes,
                        sha256_hex: sha256_hex.clone(),
                    }))
                    .await
                    .is_err()
                {
                    return;
                }

                let Ok(mut file) = tokio::fs::File::open(&path).await else {
                    send_file_result(transfer_id, false, "open pull file failed".into(), &err_tx)
                        .await;
                    return;
                };
                let mut buf = vec![0u8; FILE_CHUNK_SIZE];
                let mut offset: u64 = 0;
                loop {
                    if cancel.is_cancelled() {
                        return;
                    }
                    match file.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            let pkt = Packet::File(FileMessage::Chunk {
                                transfer_id,
                                offset,
                                data: buf[..n].to_vec(),
                            });
                            if tx.send(pkt).await.is_err() {
                                return;
                            }
                            offset += n as u64;
                        }
                        Err(e) => {
                            send_file_result(transfer_id, false, e.to_string(), &err_tx).await;
                            return;
                        }
                    }
                }
                let _ = tx
                    .send(Packet::File(FileMessage::Finish {
                        transfer_id,
                        sha256_hex,
                    }))
                    .await;
            });
        }
        FileMessage::ListDirRequest { req_id, path } => {
            let tx = high_tx.clone();
            tokio::spawn(async move {
                let is_default = path.trim().is_empty();
                let target = if is_default {
                    default_receive_dir()
                } else {
                    PathBuf::from(&path)
                };
                let display_path = target.to_string_lossy().to_string();
                let (entries, error) =
                    tokio::task::spawn_blocking(move || {
                        if is_default {
                            let _ = fs::create_dir_all(&target);
                        }
                        match fs::read_dir(&target) {
                        Ok(rd) => {
                            let mut list = Vec::new();
                            for entry in rd.flatten().take(200) {
                                if let Ok(meta) = entry.metadata() {
                                    list.push(DirEntryInfo {
                                        name: entry.file_name().to_string_lossy().to_string(),
                                        is_dir: meta.is_dir(),
                                        size_bytes: meta.len(),
                                    });
                                }
                            }
                            list.sort_by(|a, b| {
                                b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name))
                            });
                            (list, None)
                        }
                        Err(e) => (Vec::new(), Some(e.to_string())),
                        }
                    })
                    .await
                    .unwrap_or_else(|e| (Vec::new(), Some(e.to_string())));

                let _ = tx
                    .send(Packet::File(FileMessage::ListDirResponse {
                        req_id,
                        path: display_path,
                        entries,
                        error,
                    }))
                    .await;
            });
        }
        _ => {}
    }
}

async fn send_file_result(
    transfer_id: u64,
    ok: bool,
    detail: String,
    pkt_tx: &mpsc::Sender<Packet>,
) {
    let _ = pkt_tx
        .send(Packet::File(FileMessage::TransferResult {
            transfer_id,
            ok,
            detail,
        }))
        .await;
}

fn default_receive_dir() -> PathBuf {
    let base = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
    let desktop = PathBuf::from(&base).join("Desktop");
    let target_desktop = if desktop.exists() {
        desktop
    } else {
        let onedrive_desktop = PathBuf::from(&base).join("OneDrive").join("Desktop");
        if onedrive_desktop.exists() {
            onedrive_desktop
        } else {
            desktop
        }
    };
    target_desktop.join("다운로드")
}

fn cleanup_update_artifacts() {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let _ = fs::remove_file(dir.join("remotet-client.exe.bak"));
            let _ = fs::remove_file(dir.join(".remotet_updater.cmd"));
        }
    }
    let tmp_dir = std::env::temp_dir().join("remotet_update");
    let _ = fs::remove_file(tmp_dir.join("remotet-client.new.exe"));
    let _ = fs::remove_file(tmp_dir.join(".remotet_updater.cmd"));
}

/// Writes a hidden retry-safe updater script in `%TEMP%\remotet_update`:
/// 1. Waits for the current PID to release its file lock (up to 20 retries x 300ms).
/// 2. Backs up old exe -> `.bak`, copies/moves new exe into place (rollback on failure).
/// 3. Keeps `client_config.json` (DPAPI token + TLS cert pin + manager IP) 100% untouched.
/// 4. Relaunches the updated exe with `--post-update` and no console flash (`CREATE_NO_WINDOW`).
fn trigger_self_update(new_exe: &Path) -> Result<(), String> {
    let cur_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let dir = cur_exe
        .parent()
        .ok_or_else(|| "cannot resolve exe parent dir".to_string())?;
    let bak_exe = dir.join("remotet-client.exe.bak");
    let script_dir = std::env::temp_dir().join("remotet_update");
    let _ = fs::create_dir_all(&script_dir);
    let script_path = script_dir.join(".remotet_updater.cmd");

    let script = format!(
        "@echo off\r\n\
         chcp 65001 > nul\r\n\
         setlocal\r\n\
         set \"CUR={cur}\"\r\n\
         set \"NEW={new}\"\r\n\
         set \"BAK={bak}\"\r\n\
         set /a TRIES=0\r\n\
         :wait_swap\r\n\
         set /a TRIES+=1\r\n\
         ping 127.0.0.1 -n 1 -w 300 > nul\r\n\
         if exist \"%BAK%\" del /F /Q \"%BAK%\" > nul 2>&1\r\n\
         move /Y \"%CUR%\" \"%BAK%\" > nul 2>&1\r\n\
         if errorlevel 1 (\r\n\
           if %TRIES% LSS 20 goto wait_swap\r\n\
           exit /b 1\r\n\
         )\r\n\
         copy /Y \"%NEW%\" \"%CUR%\" > nul 2>&1\r\n\
         if errorlevel 1 (\r\n\
           move /Y \"%BAK%\" \"%CUR%\" > nul 2>&1\r\n\
           start \"\" \"%CUR%\" --post-update\r\n\
           exit /b 1\r\n\
         )\r\n\
         del /F /Q \"%NEW%\" > nul 2>&1\r\n\
         start \"\" \"%CUR%\" --post-update\r\n\
         del /F /Q \"%~f0\" > nul 2>&1\r\n",
        cur = cur_exe.display(),
        new = new_exe.display(),
        bak = bak_exe.display(),
    );
    fs::write(&script_path, script).map_err(|e| format!("write updater script: {e}"))?;

    let mut cmd = std::process::Command::new("cmd");
    cmd.args(["/C", &script_path.to_string_lossy()]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn().map_err(|e| format!("spawn updater: {e}"))?;
    Ok(())
}
