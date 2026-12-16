use std::net::UdpSocket;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Detects the primary outbound LAN IPv4 address without sending any packets.
pub fn detect_lan_ipv4() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                if !ip.starts_with("127.") && !ip.starts_with("0.") {
                    return ip;
                }
            }
        }
    }
    "127.0.0.1".to_string()
}

/// Fetches the external/public IPv4 address via `api.ipify.org:80` (zero extra crates, 3s timeout).
pub async fn fetch_public_ipv4() -> Option<String> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect("api.ipify.org:80"),
    )
    .await
    .ok()?
    .ok()?;

    let req = b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\nUser-Agent: remotet-mgr\r\n\r\n";
    tokio::time::timeout(Duration::from_secs(2), stream.write_all(req))
        .await
        .ok()?
        .ok()?;

    let mut resp = Vec::with_capacity(512);
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut resp)).await;
    let text = String::from_utf8_lossy(&resp);
    let body = text.split("\r\n\r\n").nth(1)?.trim();
    if body.parse::<std::net::Ipv4Addr>().is_ok() {
        Some(body.to_string())
    } else {
        None
    }
}

/// Normalizes a user-supplied address: if no port is specified (e.g. `172.30.1.69`),
/// appends the default port `:65333`.
pub fn normalize_manager_addr(input: &str, default_port: u16) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return format!("127.0.0.1:{default_port}");
    }
    if trimmed.contains(':') {
        trimmed.to_string()
    } else {
        format!("{trimmed}:{default_port}")
    }
}

/// Extracts the numeric port from a listen address like `0.0.0.0:65333`.
pub fn extract_port(listen_addr: &str) -> u16 {
    listen_addr
        .rsplit(':')
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(65333)
}
