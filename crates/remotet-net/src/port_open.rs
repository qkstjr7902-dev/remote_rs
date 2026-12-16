use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

/// Triggers a Windows UAC elevation prompt to add a Windows Firewall Inbound TCP rule
/// for `port` (`RemoteT Rust Manager`).
#[cfg(windows)]
pub fn open_windows_firewall_uac(port: u16) -> Result<(), String> {
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: isize,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let op = to_wide("runas");
    let file = to_wide("cmd.exe");
    let rule_name = format!("RemoteT Rust Manager ({port})");
    let params = to_wide(&format!(
        "/C netsh advfirewall firewall delete rule name=\"{rule_name}\" >nul 2>&1 & netsh advfirewall firewall add rule name=\"{rule_name}\" dir=in action=allow protocol=TCP localport={port}"
    ));

    let res = unsafe {
        ShellExecuteW(
            0,
            op.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            0, // SW_HIDE
        )
    };
    if res <= 32 {
        Err(format!("UAC 실행 실패 또는 취소됨 (code={res})"))
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn open_windows_firewall_uac(_port: u16) -> Result<(), String> {
    Err("Windows 전용 기능입니다".into())
}

/// Attempts automatic router port-forwarding via UPnP IGD (3-second discovery timeout).
/// Returns the external `ip:port` on success, or a human-readable reason if the router does not support UPnP.
pub async fn try_upnp_port_forward(lan_ipv4: &str, port: u16) -> Result<String, String> {
    let ip: Ipv4Addr = lan_ipv4
        .parse()
        .map_err(|e| format!("내부 IP 파싱 실패 ({lan_ipv4}): {e}"))?;

    let opts = igd_next::SearchOptions {
        timeout: Some(Duration::from_secs(3)),
        ..Default::default()
    };

    let gateway = igd_next::aio::tokio::search_gateway(opts)
        .await
        .map_err(|e| format!("UPnP 공유기 미감지 ({e})"))?;

    let local_addr = SocketAddr::new(IpAddr::V4(ip), port);
    gateway
        .add_port(
            igd_next::PortMappingProtocol::TCP,
            port,
            local_addr,
            0, // lease duration 0 = permanent until router reboot
            "RemoteT Rust Manager",
        )
        .await
        .map_err(|e| format!("UPnP 포트포워딩 등록 실패 ({e})"))?;

    let ext_ip = gateway
        .get_external_ip()
        .await
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| "외부IP".into());

    Ok(format!("{ext_ip}:{port}"))
}
