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
    #[serde(default = "default_auth_token")]
    auth_token: String,
    #[serde(default)]
    pinned_cert_sha256: Option<String>,
    device_id: String,
    display_name: String,
    group_name: String,
    allow_input: bool,
}

fn default_auth_token() -> String {
    "remotet-local-secret-change-me".to_string()
}

impl Default for ClientConfig {
    fn default() -> Self {
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WIN-PC".into());
        Self {
            manager_addr: "127.0.0.1:65333".into(),
            auth_token: default_auth_token(),
            pinned_cert_sha256: None,
            device_id: format!("rust-{host}"),
            display_name: host,
            group_name: "그룹 A".into(),
            allow_input: true,
        }
    }
}

fn load_config() -> ClientConfig {
    let cfg_path = PathBuf::from("client_config.json");
    let mut cfg = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|s| serde_json::from_str::<ClientConfig>(&s).ok())
        .unwrap_or_else(|| {
            let def = ClientConfig::default();
            if let Ok(text) = serde_json::to_string_pretty(&def) {
                let _ = fs::write(&cfg_path, text);
            }
            def
        });

    // Simple CLI overrides: --manager host:port --name PC01 --group "그룹 A" --token SECRET --cert-fp SHA256
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--manager" => cfg.manager_addr = args[i + 1].clone(),
            "--name" => cfg.display_name = args[i + 1].clone(),
            "--group" => cfg.group_name = args[i + 1].clone(),
            "--token" => cfg.auth_token = args[i + 1].clone(),
            "--cert-fp" => cfg.pinned_cert_sha256 = Some(args[i + 1].clone()),
            _ => {}
        }
        i += 2;
    }
    cfg
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let cfg = load_config();
    info!(
        "RemoteT Rust Client starting: name={}, manager={}",
        cfg.display_name, cfg.manager_addr
    );

    let mut backoff_secs = 1u64;
    loop {
        match run_session(&cfg).await {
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

async fn run_session(cfg: &ClientConfig) -> Result<(), String> {
    let mut capturer = Win32ScreenCapturer::new()?;
    let (screen_w, screen_h) = capturer.screen_size();

    let tcp = TcpStream::connect(&cfg.manager_addr)
        .await
        .map_err(|e| format!("connect failed: {e}"))?;
    let _ = tcp.set_nodelay(true);

    let connector = remotet_net::tls::build_client_tls_connector(cfg.pinned_cert_sha256.clone());
    let mut stream = connector
        .connect(remotet_net::tls::server_name_localhost(), tcp)
        .await
        .map_err(|e| format!("TLS 1.3 handshake failed: {e}"))?;
    info!("Connected to manager {} (TLS 1.3)", cfg.manager_addr);

    let mut out = BytesMut::with_capacity(256 * 1024);
    encode_packet(
        &Packet::Control(ControlMessage::AuthHello {
            protocol_version: PROTOCOL_VERSION,
            auth_token: cfg.auth_token.clone(),
            device_id: cfg.device_id.clone(),
            display_name: cfg.display_name.clone(),
            group_name: cfg.group_name.clone(),
            os_info: format!("Windows ({}x{})", screen_w, screen_h),
            screen_width: screen_w,
            screen_height: screen_h,
        }),
        &mut out,
    )
    .map_err(|e| e.to_string())?;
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
