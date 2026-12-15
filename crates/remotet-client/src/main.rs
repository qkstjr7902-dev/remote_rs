mod capture;
mod input;
mod sysinfo;

use bytes::{Bytes, BytesMut};
use capture::{ScreenCapturer, Win32ScreenCapturer};
use mimalloc::MiMalloc;
use remotet_proto::{
    encode_packet, try_decode_packet, ControlMessage, GroupAction, MediaFrame, MediaFrameMeta,
    Packet, PixelFormat, StreamMode, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tracing::{info, warn};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientConfig {
    manager_addr: String,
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
            encrypted_token_hex: None,
            pinned_cert_sha256: None,
            device_id: format!("rust-{host}"),
            display_name: host,
            group_name: "그룹 A".into(),
            allow_input: true,
        }
    }
}

fn config_path() -> PathBuf {
    PathBuf::from("client_config.json")
}

fn save_config(cfg: &ClientConfig) {
    if let Ok(text) = serde_json::to_string_pretty(cfg) {
        let _ = fs::write(config_path(), text);
    }
}

fn load_config() -> (ClientConfig, Option<String>) {
    let cfg_path = config_path();
    let mut cfg = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|s| serde_json::from_str::<ClientConfig>(&s).ok())
        .unwrap_or_else(|| {
            let def = ClientConfig::default();
            save_config(&def);
            def
        });

    // CLI overrides: --manager host:port --name PC01 --group "그룹 A" --pair 482-917 --cert-fp SHA256
    let args: Vec<String> = std::env::args().collect();
    let mut pair_code: Option<String> = None;
    let mut i = 1;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--manager" => cfg.manager_addr = args[i + 1].clone(),
            "--name" => cfg.display_name = args[i + 1].clone(),
            "--group" => cfg.group_name = args[i + 1].clone(),
            "--pair" => pair_code = Some(args[i + 1].clone()),
            "--cert-fp" => cfg.pinned_cert_sha256 = Some(args[i + 1].clone()),
            _ => {}
        }
        i += 2;
    }
    (cfg, pair_code)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let (mut cfg, mut pair_code) = load_config();
    info!(
        "RemoteT Rust Client starting: name={}, manager={}, paired={}",
        cfg.display_name,
        cfg.manager_addr,
        cfg.encrypted_token_hex.is_some()
    );

    let mut backoff_secs = 1u64;
    loop {
        if pair_code.is_none() && cfg.encrypted_token_hex.is_none() {
            warn!(
                "Not paired yet. Run with `--pair <6-digit-code>` issued by RemoteT Manager (e.g. --pair 482-917)."
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        match run_session(&mut cfg, &mut pair_code).await {
            Ok(()) => {
                info!("Session ended cleanly; reconnecting...");
                backoff_secs = 1;
            }
            Err(e) => {
                warn!("Connection error: {e}; retrying in {backoff_secs}s");
            }
        }
        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(10);
    }
}

async fn run_session(cfg: &mut ClientConfig, pair_code: &mut Option<String>) -> Result<(), String> {
    let mut capturer = Win32ScreenCapturer::new()?;
    let (screen_w, screen_h) = capturer.screen_size();

    let tcp = TcpStream::connect(&cfg.manager_addr)
        .await
        .map_err(|e| format!("connect failed: {e}"))?;
    let _ = tcp.set_nodelay(true);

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

    let mut out = BytesMut::with_capacity(256 * 1024);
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
    let mut read_buf = BytesMut::with_capacity(16 * 1024);
    let mut mode = StreamMode::GridThumbnail {
        width: 256,
        height: 144,
        fps: 1,
    };
    let mut seq: u64 = 0;
    let mut pixel_buf: Vec<u8> = Vec::with_capacity(960 * 540 * 4);
    let mut jpeg_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut last_frame_hash: Option<u64> = None;
    let mut frame_tick = make_frame_interval(mode);
    let mut hb_tick = tokio::time::interval(Duration::from_secs(5));
    hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            res = reader.read_buf(&mut read_buf) => {
                let n = res.map_err(|e| format!("read error: {e}"))?;
                if n == 0 {
                    return Ok(());
                }
                while let Some(pkt) = try_decode_packet(&mut read_buf).map_err(|e| e.to_string())? {
                    match pkt {
                        Packet::Control(ControlMessage::PairOk {
                            device_token,
                            cert_sha256,
                            session_id,
                            initial_mode,
                        }) => {
                            let enc = remotet_storage::dpapi::protect_to_hex(&device_token)
                                .map_err(|e| format!("DPAPI protect failed: {e}"))?;
                            cfg.encrypted_token_hex = Some(enc);
                            cfg.pinned_cert_sha256 = Some(cert_sha256);
                            save_config(cfg);
                            *pair_code = None;
                            info!(
                                "Pairing succeeded (session #{session_id}); DPAPI token & TLS cert pinned to client_config.json"
                            );
                            mode = initial_mode;
                            last_frame_hash = None;
                            frame_tick = make_frame_interval(mode);
                        }
                        Packet::Control(ControlMessage::AuthOk { session_id, initial_mode }) => {
                            info!("Authenticated as session #{session_id}, mode={initial_mode:?}");
                            mode = initial_mode;
                            last_frame_hash = None;
                            frame_tick = make_frame_interval(mode);
                        }
                        Packet::Control(ControlMessage::AuthRejected { reason }) => {
                            return Err(format!("authentication rejected by manager: {reason}"));
                        }
                        Packet::Control(ControlMessage::ModeSwitch(new_mode)) => {
                            info!("Mode switched -> {new_mode:?}");
                            mode = new_mode;
                            last_frame_hash = None;
                            frame_tick = make_frame_interval(mode);
                        }
                        Packet::Control(ControlMessage::Input(ev)) => {
                            if cfg.allow_input {
                                input::inject_input(&ev);
                            }
                        }
                        Packet::Control(ControlMessage::GroupCommand(action)) => {
                            let (ack_seq, ok, detail) = handle_group_action(&action).await;
                            out.clear();
                            encode_packet(&Packet::Control(ControlMessage::Ack {
                                seq: ack_seq,
                                ok,
                                detail,
                            }), &mut out).map_err(|e| e.to_string())?;
                            writer.write_all(&out).await.map_err(|e| e.to_string())?;
                        }
                        _ => {}
                    }
                }
            }
            _ = hb_tick.tick() => {
                out.clear();
                encode_packet(&Packet::Control(ControlMessage::Heartbeat {
                    timestamp_ms: now_ms(),
                    cpu_percent: 0,
                    mem_mb: sysinfo::system_memory_used_mb(),
                }), &mut out).map_err(|e| e.to_string())?;
                writer.write_all(&out).await.map_err(|e| e.to_string())?;
            }
            _ = frame_tick.tick() => {
                let (dst_w, dst_h, jpeg_quality) = match mode {
                    StreamMode::Paused => continue,
                    StreamMode::GridThumbnail { width, height, .. } => (width.min(320), height.min(180), 55u8),
                    StreamMode::Active1to1 { quality, .. } => (960, 540, quality.clamp(35, 90)),
                };
                if let Err(e) = capturer.capture_rgba_scaled(dst_w, dst_h, &mut pixel_buf) {
                    warn!("Capture error: {e}");
                    continue;
                }

                // Skip encoding & network transmission when the screen has not changed.
                let hash = fast_frame_hash(&pixel_buf);
                if last_frame_hash == Some(hash) {
                    continue;
                }
                last_frame_hash = Some(hash);

                jpeg_buf.clear();
                let encoder = jpeg_encoder::Encoder::new(&mut jpeg_buf, jpeg_quality);
                if let Err(e) = encoder.encode(&pixel_buf, dst_w, dst_h, jpeg_encoder::ColorType::Rgba) {
                    warn!("JPEG encode error: {e}");
                    continue;
                }

                seq += 1;
                out.clear();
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
                encode_packet(&Packet::Media(frame), &mut out).map_err(|e| e.to_string())?;
                writer.write_all(&out).await.map_err(|e| e.to_string())?;
            }
        }
    }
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
