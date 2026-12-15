use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Fixed 8-byte binary frame header:
/// [0]: channel (u8)  - 0: Control, 1: Media, 2: File
/// [1]: flags   (u8)  - reserved / compression / keyframe
/// [2..4]: msg_type (u16 LE)
/// [4..8]: payload_len (u32 LE)
pub const FRAME_HEADER_LEN: usize = 8;

/// Hard cap on a single frame payload (4 MiB) to prevent OOM from malformed packets.
pub const MAX_FRAME_PAYLOAD_LEN: usize = 4 * 1024 * 1024;

/// Streaming chunk size for file transfers (64 KiB keeps RAM flat across 30+ parallel transfers).
pub const FILE_CHUNK_SIZE: usize = 64 * 1024;

pub const PROTOCOL_VERSION: u16 = 2;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("payload too large: {0} bytes (max {MAX_FRAME_PAYLOAD_LEN})")]
    PayloadTooLarge(usize),
    #[error("incomplete frame header")]
    IncompleteHeader,
    #[error("incomplete frame payload: need {expected}, have {actual}")]
    IncompletePayload { expected: usize, actual: usize },
    #[error("unknown channel: {0}")]
    UnknownChannel(u8),
    #[error("serialization error: {0}")]
    Codec(#[from] postcard::Error),
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Control = 0,
    Media = 1,
    File = 2,
}

impl TryFrom<u8> for Channel {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(Self::Control),
            1 => Ok(Self::Media),
            2 => Ok(Self::File),
            other => Err(ProtoError::UnknownChannel(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamMode {
    /// Minimized / off-screen: client sends no video frames.
    Paused,
    /// Grid monitoring: low-resolution thumbnail (e.g. 320x180 @ 1-2 FPS).
    GridThumbnail { width: u16, height: u16, fps: u8 },
    /// Active 1:1 control window: full resolution H.264 / RGBA stream.
    Active1to1 { max_fps: u8, quality: u8 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlMessage {
    /// First-time device registration using a manager-issued 6-digit pairing code.
    PairRequest {
        protocol_version: u16,
        pairing_code: String,
        device_id: String,
        display_name: String,
        group_name: String,
        os_info: String,
        screen_width: u16,
        screen_height: u16,
    },
    /// Manager issues a unique 256-bit device token + server TLS cert fingerprint for pinning.
    PairOk {
        device_token: String,
        cert_sha256: String,
        session_id: u64,
        initial_mode: StreamMode,
    },
    AuthHello {
        protocol_version: u16,
        auth_token: String,
        device_id: String,
        display_name: String,
        group_name: String,
        os_info: String,
        screen_width: u16,
        screen_height: u16,
    },
    AuthOk {
        session_id: u64,
        initial_mode: StreamMode,
    },
    AuthRejected {
        reason: String,
    },
    ModeSwitch(StreamMode),
    Heartbeat {
        timestamp_ms: u64,
        cpu_percent: u8,
        mem_mb: u32,
        rtt_ms: u16,
    },
    HeartbeatPong {
        echo_timestamp_ms: u64,
    },
    Input(InputEvent),
    GroupCommand(GroupAction),
    Ack {
        seq: u64,
        ok: bool,
        detail: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InputEvent {
    MouseMove { norm_x: u16, norm_y: u16 },
    MouseButton { button: u8, pressed: bool },
    MouseWheel { delta_y: i16 },
    Key { vk_code: u16, pressed: bool },
    ClipboardText(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GroupAction {
    RunCommand { seq: u64, path: String, args: Vec<String> },
    TerminateProcess { seq: u64, image_name: String },
    ToggleInputLock { seq: u64, locked: bool },
    Reboot { seq: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixelFormat {
    Rgba8,
    Jpeg,
    H264AnnexB,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaFrameMeta {
    pub seq: u64,
    pub width: u16,
    pub height: u16,
    pub format: PixelFormat,
    pub is_keyframe: bool,
}

/// Decoded zero-copy-friendly media frame owned by a single `Bytes` buffer.
#[derive(Debug, Clone)]
pub struct MediaFrame {
    pub meta: MediaFrameMeta,
    pub data: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirEntryInfo {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

/// Streaming file transfer & remote update messages carried on `Channel::File`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FileMessage {
    /// Manager -> Client: begin pushing a file in 64 KiB chunks.
    PushStart {
        transfer_id: u64,
        file_name: String,
        dest_dir: String,
        total_bytes: u64,
        sha256_hex: String,
        run_after_save: bool,
        is_self_update: bool,
    },
    /// Bidirectional 64 KiB data chunk.
    Chunk {
        transfer_id: u64,
        offset: u64,
        data: Vec<u8>,
    },
    /// Sender -> Receiver: all chunks sent; receiver verifies SHA-256 and commits atomically.
    Finish {
        transfer_id: u64,
        sha256_hex: String,
    },
    /// Manager -> Client: request to download a remote file.
    PullRequest {
        transfer_id: u64,
        remote_path: String,
    },
    /// Client -> Manager: metadata before streaming Pull chunks.
    PullMeta {
        transfer_id: u64,
        file_name: String,
        total_bytes: u64,
        sha256_hex: String,
    },
    /// Manager -> Client: list directory entries for remote file browser.
    ListDirRequest {
        req_id: u64,
        path: String,
    },
    /// Client -> Manager: directory listing response.
    ListDirResponse {
        req_id: u64,
        path: String,
        entries: Vec<DirEntryInfo>,
        error: Option<String>,
    },
    /// Final transfer status (success / SHA-256 mismatch / error).
    TransferResult {
        transfer_id: u64,
        ok: bool,
        detail: String,
    },
}

#[derive(Debug, Clone)]
pub enum Packet {
    Control(ControlMessage),
    Media(MediaFrame),
    File(FileMessage),
}

/// Encode a `Packet` into a framed `BytesMut` buffer.
pub fn encode_packet(packet: &Packet, dst: &mut BytesMut) -> Result<(), ProtoError> {
    match packet {
        Packet::Control(msg) => {
            let payload = postcard::to_stdvec(msg)?;
            if payload.len() > MAX_FRAME_PAYLOAD_LEN {
                return Err(ProtoError::PayloadTooLarge(payload.len()));
            }
            dst.reserve(FRAME_HEADER_LEN + payload.len());
            dst.put_u8(Channel::Control as u8);
            dst.put_u8(0);
            dst.put_u16_le(1);
            dst.put_u32_le(payload.len() as u32);
            dst.extend_from_slice(&payload);
        }
        Packet::Media(frame) => {
            let meta_bytes = postcard::to_stdvec(&frame.meta)?;
            let total_len = 2 + meta_bytes.len() + frame.data.len();
            if total_len > MAX_FRAME_PAYLOAD_LEN {
                return Err(ProtoError::PayloadTooLarge(total_len));
            }
            dst.reserve(FRAME_HEADER_LEN + total_len);
            dst.put_u8(Channel::Media as u8);
            dst.put_u8(if frame.meta.is_keyframe { 1 } else { 0 });
            dst.put_u16_le(1);
            dst.put_u32_le(total_len as u32);
            dst.put_u16_le(meta_bytes.len() as u16);
            dst.extend_from_slice(&meta_bytes);
            dst.extend_from_slice(&frame.data);
        }
        Packet::File(fmsg) => {
            let payload = postcard::to_stdvec(fmsg)?;
            if payload.len() > MAX_FRAME_PAYLOAD_LEN {
                return Err(ProtoError::PayloadTooLarge(payload.len()));
            }
            dst.reserve(FRAME_HEADER_LEN + payload.len());
            dst.put_u8(Channel::File as u8);
            dst.put_u8(0);
            dst.put_u16_le(1);
            dst.put_u32_le(payload.len() as u32);
            dst.extend_from_slice(&payload);
        }
    }
    Ok(())
}

/// Try to decode one framed `Packet` from `src`, advancing `src` only on success.
pub fn try_decode_packet(src: &mut BytesMut) -> Result<Option<Packet>, ProtoError> {
    if src.len() < FRAME_HEADER_LEN {
        return Ok(None);
    }
    let channel = Channel::try_from(src[0])?;
    let _flags = src[1];
    let _msg_type = u16::from_le_bytes([src[2], src[3]]);
    let payload_len = u32::from_le_bytes([src[4], src[5], src[6], src[7]]) as usize;
    if payload_len > MAX_FRAME_PAYLOAD_LEN {
        return Err(ProtoError::PayloadTooLarge(payload_len));
    }
    if src.len() < FRAME_HEADER_LEN + payload_len {
        return Ok(None);
    }

    src.advance(FRAME_HEADER_LEN);
    let mut payload = src.split_to(payload_len).freeze();

    match channel {
        Channel::Control => {
            let msg: ControlMessage = postcard::from_bytes(&payload)?;
            Ok(Some(Packet::Control(msg)))
        }
        Channel::Media => {
            if payload.len() < 2 {
                return Err(ProtoError::IncompletePayload {
                    expected: 2,
                    actual: payload.len(),
                });
            }
            let meta_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
            payload.advance(2);
            if payload.len() < meta_len {
                return Err(ProtoError::IncompletePayload {
                    expected: meta_len,
                    actual: payload.len(),
                });
            }
            let meta_bytes = payload.split_to(meta_len);
            let meta: MediaFrameMeta = postcard::from_bytes(&meta_bytes)?;
            Ok(Some(Packet::Media(MediaFrame {
                meta,
                data: payload,
            })))
        }
        Channel::File => {
            let fmsg: FileMessage = postcard::from_bytes(&payload)?;
            Ok(Some(Packet::File(fmsg)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_control_and_media() {
        let mut buf = BytesMut::new();
        let ctrl = Packet::Control(ControlMessage::AuthHello {
            protocol_version: PROTOCOL_VERSION,
            auth_token: "test-token".into(),
            device_id: "pc-01".into(),
            display_name: "메인 PC 01".into(),
            group_name: "그룹 A".into(),
            os_info: "Windows 11".into(),
            screen_width: 1920,
            screen_height: 1080,
        });
        encode_packet(&ctrl, &mut buf).unwrap();

        let media = Packet::Media(MediaFrame {
            meta: MediaFrameMeta {
                seq: 42,
                width: 320,
                height: 180,
                format: PixelFormat::Rgba8,
                is_keyframe: true,
            },
            data: Bytes::from_static(&[1, 2, 3, 4]),
        });
        encode_packet(&media, &mut buf).unwrap();

        match try_decode_packet(&mut buf).unwrap().unwrap() {
            Packet::Control(ControlMessage::AuthHello { device_id, .. }) => {
                assert_eq!(device_id, "pc-01");
            }
            _ => panic!("expected control"),
        }
        match try_decode_packet(&mut buf).unwrap().unwrap() {
            Packet::Media(f) => {
                assert_eq!(f.meta.seq, 42);
                assert_eq!(&f.data[..], &[1, 2, 3, 4]);
            }
            _ => panic!("expected media"),
        }
        assert!(try_decode_packet(&mut buf).unwrap().is_none());
    }

    #[test]
    fn rejects_oversized_payload_and_unknown_channel() {
        let mut bad_chan = BytesMut::from(&[99u8, 0, 1, 0, 0, 0, 0, 0][..]);
        assert!(matches!(
            try_decode_packet(&mut bad_chan),
            Err(ProtoError::UnknownChannel(99))
        ));

        let mut huge = BytesMut::new();
        huge.put_u8(Channel::Control as u8);
        huge.put_u8(0);
        huge.put_u16_le(1);
        huge.put_u32_le((MAX_FRAME_PAYLOAD_LEN + 1) as u32);
        assert!(matches!(
            try_decode_packet(&mut huge),
            Err(ProtoError::PayloadTooLarge(_))
        ));
    }
}
