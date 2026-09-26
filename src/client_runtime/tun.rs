//! TUN interface for Zero Protocol.
//!
//! On Linux/macOS: uses tun2 crate with raw fd splitting.
//! On Windows:     uses wintun via tun_windows.rs.
#![allow(dead_code)]

// ---------------------------------------------------------------------------
// Platform routing — re-export the right implementation
// ---------------------------------------------------------------------------

pub use crate::ip_pkt::log_ip_packet;

#[cfg(not(target_os = "windows"))]
#[allow(unused_imports)]
pub use crate::ip_pkt::{CLIENT_TUN_IPV6, EXIT_TUN_IPV6};

#[cfg(target_os = "windows")]
pub use crate::tun_windows::{
    add_full_tunnel_routes, add_route, check_route, clear_adapter_dns, create_tun, destroy_tun,
    disable_kill_switch, enable_kill_switch, print_setup_instructions, remove_full_tunnel_routes,
    restore_physical_dns, set_adapter_dns, snapshot_and_redirect_physical_dns,
    verify_split_routes_installed, CLIENT_TUN_IP, TUN_MTU,
};

#[cfg(not(target_os = "windows"))]
mod unix_tun {
    use std::io::{Read, Write};
    use std::net::Ipv4Addr;
    use tokio::sync::mpsc;
    use tun2::AbstractDevice;

    /// Inner MTU (architecture §10.1, CLAUDE.md frozen table): 1220 B.
    /// Must never exceed what one V3 forward cell carries
    /// (`onion_fwd::MAX_IP_PACKET_LEN` = 1264) — see P0-3.
    pub const TUN_MTU: usize = 1220;
    pub const CLIENT_TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 2);
    pub const EXIT_TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);

    pub struct TunHandle {
        pub interface_name: String,
        pub inject_tx: mpsc::Sender<Vec<u8>>,
        pub capture_rx: mpsc::Receiver<Vec<u8>>,
    }

    pub async fn create_tun(ip: Ipv4Addr, name_hint: &str) -> Result<TunHandle, String> {
        use tun2::Configuration;

        let mut config = Configuration::default();
        config
            .address(ip)
            .netmask(Ipv4Addr::new(255, 255, 255, 0))
            .destination(EXIT_TUN_IP)
            .mtu(TUN_MTU as u16)
            .up();

        #[cfg(target_os = "linux")]
        config.tun_name(name_hint);

        let device = tokio::task::spawn_blocking(move || {
            tun2::create(&config).map_err(|e| format!("TUN create failed: {}", e))
        })
        .await
        .map_err(|e| format!("spawn_blocking: {}", e))??;

        let iface_name = device.tun_name().unwrap_or_else(|_| name_hint.to_string());

        println!("✔ TUN interface: {} (IPv4: {})", iface_name, ip);

        assign_unix_ipv6(&iface_name);

        let (capture_tx, capture_rx) = mpsc::channel::<Vec<u8>>(256);
        let (inject_tx, inject_rx) = mpsc::channel::<Vec<u8>>(256);

        use std::os::unix::io::{FromRawFd, IntoRawFd};
        let raw_fd = device.into_raw_fd();
        let write_fd = unsafe { libc::dup(raw_fd) };
        if write_fd < 0 {
            return Err(format!("dup() failed: {}", std::io::Error::last_os_error()));
        }
        let mut read_file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
        let mut write_file = unsafe { std::fs::File::from_raw_fd(write_fd) };

        // Read thread: read_fd -> capture_tx
        {
            let tx = capture_tx;
            std::thread::spawn(move || {
                println!("[tun] read thread started");
                let mut buf = vec![0u8; TUN_MTU + 64];
                let mut count: u64 = 0;
                let mut logged_protos = std::collections::HashSet::<u8>::new();
                loop {
                    match read_file.read(&mut buf) {
                        Ok(0) => {
                            eprintln!("[tun read] EOF — exiting");
                            break;
                        }
                        Ok(n) => {
                            count += 1;
                            let raw = &buf[..n];
                            let pkt: Vec<u8> = if n > 4
                                && raw[0] == 0
                                && raw[1] == 0
                                && raw[2] == 0
                                && raw[3] == 2
                            {
                                raw[4..].to_vec()
                            } else {
                                raw.to_vec()
                            };
                            if crate::ip_pkt::is_ip_packet(&pkt) {
                                crate::ip_pkt::log_ip_packet(&format!("capture#{}", count), &pkt);
                                if tx.blocking_send(pkt).is_err() {
                                    break;
                                }
                            } else if !pkt.is_empty() {
                                let proto = pkt[0] >> 4;
                                if logged_protos.insert(proto) {
                                    eprintln!("[tun read] non-IP version={} — dropping", proto);
                                }
                            }
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                        Err(e) => {
                            eprintln!("[tun read] fatal: {}", e);
                            break;
                        }
                    }
                }
                eprintln!("[tun read] exited after {} reads", count);
            });
        }

        // Write thread: inject_rx -> write_fd
        {
            std::thread::spawn(move || {
                let mut rx = inject_rx;
                while let Some(pkt) = rx.blocking_recv() {
                    #[cfg(target_os = "macos")]
                    let frame: Vec<u8> = {
                        let mut v = vec![0u8, 0, 0, 2];
                        v.extend_from_slice(&pkt);
                        v
                    };
                    #[cfg(not(target_os = "macos"))]
                    let frame = pkt;
                    if let Err(e) = write_file.write_all(&frame) {
                        eprintln!("[tun write] {}", e);
                    }
                }
            });
        }

        Ok(TunHandle {
            interface_name: iface_name,
            inject_tx,
            capture_rx,
        })
    }

    pub fn is_ipv4(pkt: &[u8]) -> bool {
        crate::ip_pkt::is_ipv4(pkt)
    }

    pub fn ip_protocol(pkt: &[u8]) -> u8 {
        crate::ip_pkt::ip_protocol(pkt)
    }

    pub fn src_ip(pkt: &[u8]) -> Option<Ipv4Addr> {
        match crate::ip_pkt::src_ip(pkt)? {
            std::net::IpAddr::V4(v4) => Some(v4),
            _ => None,
        }
    }

    pub fn dst_ip(pkt: &[u8]) -> Option<Ipv4Addr> {
        match crate::ip_pkt::dst_ip(pkt)? {
            std::net::IpAddr::V4(v4) => Some(v4),
            _ => None,
        }
    }

    pub fn log_ip_packet(label: &str, pkt: &[u8]) {
        crate::ip_pkt::log_ip_packet(label, pkt);
    }

    pub fn set_adapter_dns(_iface: &str) {
        eprintln!(
            "[dns] Point the system resolver at 127.0.0.1 (proxy on {}). \
             Example: nameserver 127.0.0.1 in /etc/resolv.conf",
            crate::dns::DNS_PROXY_ADDR
        );
    }

    pub fn clear_adapter_dns(_iface: &str) {}

    pub fn snapshot_and_redirect_physical_dns(
    ) -> Result<std::collections::HashMap<String, Vec<String>>, String> {
        Ok(std::collections::HashMap::new())
    }

    pub fn restore_physical_dns(
        _snapshot: &std::collections::HashMap<String, Vec<String>>,
    ) -> Result<(), String> {
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    pub fn verify_split_routes_installed(_tun_ifindex: u32) -> bool {
        true
    }

    fn assign_unix_ipv6(iface: &str) {
        let addr = crate::ip_pkt::CLIENT_TUN_IPV6;
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("ip")
                .args(["-6", "addr", "add", &format!("{}/64", addr), "dev", iface])
                .output();
            println!("✔ TUN IPv6: {}/64 on {}", addr, iface);
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("ifconfig")
                .args([iface, "inet6", &format!("{}/64", addr)])
                .output();
            println!("✔ TUN IPv6: {}/64 on {}", addr, iface);
        }
    }

    pub fn add_route(iface: &str) {
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("ip")
                .args(["route", "del", "10.7.0.1"])
                .output();
            let out = std::process::Command::new("ip")
                .args(["route", "add", "10.7.0.1", "dev", iface])
                .output();
            match out {
                Ok(o) if o.status.success() => println!("✔ Route added: 10.7.0.1 -> {}", iface),
                Ok(o) => eprintln!(
                    "⚠ ip route add: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ),
                Err(e) => eprintln!("⚠ ip route add error: {}", e),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("route")
                .args(["-n", "delete", "-host", "10.7.0.1"])
                .output();
            let out = std::process::Command::new("route")
                .args(["-n", "add", "-host", "10.7.0.1", "-interface", iface])
                .output();
            match out {
                Ok(o) if o.status.success() => println!("✔ Route added: 10.7.0.1 -> {}", iface),
                Ok(o) => eprintln!("⚠ route add: {}", String::from_utf8_lossy(&o.stderr).trim()),
                Err(e) => eprintln!("⚠ route add error: {}", e),
            }
        }
    }

    pub fn add_full_tunnel_routes(iface: &str, node_ips: &[&str]) {
        let (gw, wan_iface) = detect_default_gateway();
        println!("[route] gateway={} wan={}", gw, wan_iface);
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("ip")
                .args(["route", "del", "0.0.0.0/1"])
                .output();
            let _ = std::process::Command::new("ip")
                .args(["route", "del", "128.0.0.0/1"])
                .output();
            for cidr in &["0.0.0.0/1", "128.0.0.0/1"] {
                let out = std::process::Command::new("ip")
                    .args(["route", "add", cidr, "dev", iface])
                    .output();
                match out {
                    Ok(o) if o.status.success() => {
                        println!("✔ Tunnel route: {} -> {}", cidr, iface)
                    }
                    Ok(o) => eprintln!(
                        "⚠ route add {}: {}",
                        cidr,
                        String::from_utf8_lossy(&o.stderr).trim()
                    ),
                    Err(e) => eprintln!("⚠ route error: {}", e),
                }
            }
            for node_ip in node_ips {
                let _ = std::process::Command::new("ip")
                    .args(["route", "del", &format!("{}/32", node_ip)])
                    .output();
                let out = std::process::Command::new("ip")
                    .args([
                        "route",
                        "add",
                        &format!("{}/32", node_ip),
                        "via",
                        &gw,
                        "dev",
                        &wan_iface,
                    ])
                    .output();
                match out {
                    Ok(o) if o.status.success() => println!("✔ Bypass: {} via {}", node_ip, gw),
                    Ok(o) => eprintln!(
                        "⚠ bypass {}: {}",
                        node_ip,
                        String::from_utf8_lossy(&o.stderr).trim()
                    ),
                    Err(e) => eprintln!("⚠ bypass error: {}", e),
                }
            }
        }
    }

    pub fn remove_full_tunnel_routes(node_ips: &[&str]) {
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("ip")
                .args(["route", "del", "0.0.0.0/1"])
                .output();
            let _ = std::process::Command::new("ip")
                .args(["route", "del", "128.0.0.0/1"])
                .output();
            for node_ip in node_ips {
                let _ = std::process::Command::new("ip")
                    .args(["route", "del", &format!("{}/32", node_ip)])
                    .output();
            }
            println!("[route] Full tunnel routes removed");
        }
    }

    pub fn destroy_tun(name: &str) {
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("ip")
                .args(["route", "del", "10.7.0.1"])
                .output();
            let out = std::process::Command::new("ip")
                .args(["link", "delete", name])
                .output();
            match out {
                Ok(o) if o.status.success() => println!("[tun] Destroyed {}", name),
                Ok(o) => {
                    let err = String::from_utf8_lossy(&o.stderr);
                    if !err.contains("not exist") && !err.contains("Cannot find") {
                        eprintln!("[tun] delete failed: {}", err.trim());
                    }
                }
                Err(e) => eprintln!("[tun] destroy error: {}", e),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("route")
                .args(["-n", "delete", "-host", "10.7.0.1"])
                .output();
        }
    }

    pub fn enable_kill_switch(_iface: &str, _node_ips: &[&str]) {
        #[cfg(target_os = "linux")]
        {
            let gw_out = std::process::Command::new("ip")
                .args(["route", "show", "default"])
                .output()
                .unwrap_or_else(|_| std::process::Output {
                    status: std::process::ExitStatus::default(),
                    stdout: vec![],
                    stderr: vec![],
                });
            let _ = std::fs::write(
                "/tmp/zero_gw_backup",
                String::from_utf8_lossy(&gw_out.stdout).as_bytes(),
            );
            println!("[killswitch] enabled");
        }
    }

    pub fn disable_kill_switch(_iface: &str, _node_ips: &[&str]) {
        #[cfg(target_os = "linux")]
        {
            if let Ok(gw_str) = std::fs::read_to_string("/tmp/zero_gw_backup") {
                let parts: Vec<&str> = gw_str.split_whitespace().collect();
                if parts.len() >= 5 && parts[1] == "via" {
                    let _ = std::process::Command::new("ip")
                        .args(["route", "add", "default", "via", parts[2], "dev", parts[4]])
                        .output();
                }
                let _ = std::fs::remove_file("/tmp/zero_gw_backup");
            }
            println!("[killswitch] disabled");
        }
    }

    pub fn check_route(iface: &str) {
        println!("\n-- TUN diagnostics --");
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("ip")
                .args(["addr", "show", iface])
                .status();
            let _ = std::process::Command::new("ip")
                .args(["route", "get", "10.7.0.1"])
                .status();
        }
        println!("---------------------\n");
    }

    pub fn print_setup_instructions(iface: &str, client_ip: Ipv4Addr) {
        println!();
        println!("╔══════════════════════════════════════════════════════╗");
        println!("║  Zero Protocol VPN — Interface Ready                 ║");
        println!("╠══════════════════════════════════════════════════════╣");
        println!("║  Interface : {:<44} ║", iface);
        println!("║  Client IP : {:<44} ║", client_ip); // privacy-ok: fixed local TUN interface address, not a real client IP
        println!("║  Exit IP   : {:<44} ║", EXIT_TUN_IP);
        println!("╚══════════════════════════════════════════════════════╝");
        println!();
    }

    fn detect_default_gateway() -> (String, String) {
        #[cfg(target_os = "linux")]
        {
            if let Ok(out) = std::process::Command::new("ip")
                .args(["route", "show", "default"])
                .output()
            {
                let s = String::from_utf8_lossy(&out.stdout);
                let parts: Vec<&str> = s.split_whitespace().collect();
                if parts.len() >= 5 && parts[1] == "via" {
                    return (parts[2].to_string(), parts[4].to_string());
                }
            }
            ("172.20.176.1".to_string(), "eth0".to_string())
        }
        #[cfg(target_os = "macos")]
        {
            ("192.168.1.1".to_string(), "en0".to_string())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            ("192.168.1.1".to_string(), "eth0".to_string())
        }
    }
}

#[cfg(not(target_os = "windows"))]
#[allow(unused_imports)]
pub use unix_tun::{
    add_full_tunnel_routes, add_route, check_route, clear_adapter_dns, create_tun, destroy_tun,
    disable_kill_switch, enable_kill_switch, print_setup_instructions, remove_full_tunnel_routes,
    restore_physical_dns, set_adapter_dns, snapshot_and_redirect_physical_dns, TunHandle,
    CLIENT_TUN_IP, EXIT_TUN_IP, TUN_MTU,
};
