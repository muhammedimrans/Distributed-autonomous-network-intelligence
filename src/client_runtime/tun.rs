//! TUN interface for Zero Protocol.
//!
//! On Linux/macOS: uses tun2 crate with raw fd splitting.
//! On Windows:     uses wintun via tun_windows.rs.

// ---------------------------------------------------------------------------
// Platform routing — re-export the right implementation
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "windows"))]
#[allow(unused_imports)]
pub use crate::ip_pkt::{CLIENT_TUN_IPV6, EXIT_TUN_IPV6};

#[cfg(target_os = "windows")]
pub use crate::tun_windows::{
    add_full_tunnel_routes, add_route, clear_adapter_dns, create_tun, destroy_tun,
    disable_kill_switch, enable_kill_switch, remove_full_tunnel_routes, restore_physical_dns,
    set_adapter_dns, snapshot_and_redirect_physical_dns, verify_split_routes_installed,
    CLIENT_TUN_IP, TUN_MTU,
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

    pub fn set_adapter_dns(_iface: &str) {
        eprintln!(
            "[dns] Point the system resolver at 127.0.0.1 (proxy on {}). \
             Example: nameserver 127.0.0.1 in /etc/resolv.conf",
            crate::dns::DNS_PROXY_ADDR
        );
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

    /// Send everything through `iface` except the packets to `node_ips`, the
    /// guards. Those routes come first and must succeed: without them the
    /// tunnel's own packets would enter the tunnel again, without end.
    pub fn add_full_tunnel_routes(iface: &str, node_ips: &[&str]) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            let default = ip_route(&["show", "default"])?;
            let way_out = way_out(&default).ok_or("this machine has no default route")?;
            for node_ip in node_ips {
                let mut words = vec!["replace", node_ip];
                words.extend(way_out.iter().copied());
                ip_route(&words).map_err(|e| format!("route to the guard: {e}"))?;
            }
            for half in ["0.0.0.0/1", "128.0.0.0/1"] {
                ip_route(&["replace", half, "dev", iface])?;
            }
            println!("[route] everything but the guard goes through {iface}");
            Ok(())
        }
        // Better no connection than one that carries nothing and says otherwise.
        #[cfg(not(target_os = "linux"))]
        Err(format!(
            "tunnel routes for {iface} ({} guards) are not implemented on this system",
            node_ips.len()
        ))
    }

    /// Run `ip route` with `words` and return what it printed.
    #[cfg(target_os = "linux")]
    fn ip_route(words: &[&str]) -> Result<String, String> {
        let out = std::process::Command::new("ip")
            .arg("route")
            .args(words)
            .output()
            .map_err(|e| format!("cannot run ip: {e}"))?;
        if !out.status.success() {
            let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("ip route {}: {why}", words.join(" ")));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// How the first of the default routes that `ip route show default` lists
    /// leaves the machine: its gateway, if it has one, its device, and `onlink`.
    #[cfg(target_os = "linux")]
    pub(super) fn way_out(default_routes: &str) -> Option<Vec<&str>> {
        let words: Vec<&str> = default_routes.lines().next()?.split_whitespace().collect();
        let after = |key: &str| {
            let at = words.iter().position(|w| *w == key)?;
            words.get(at + 1).copied()
        };
        let mut way = Vec::new();
        if let Some(gateway) = after("via") {
            way.extend(["via", gateway]);
        }
        way.extend(["dev", after("dev")?]);
        if words.contains(&"onlink") {
            way.push("onlink");
        }
        Some(way)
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
}

#[cfg(not(target_os = "windows"))]
#[allow(unused_imports)]
pub use unix_tun::{
    add_full_tunnel_routes, add_route, create_tun, destroy_tun, remove_full_tunnel_routes,
    set_adapter_dns, TunHandle, CLIENT_TUN_IP, EXIT_TUN_IP, TUN_MTU,
};

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::unix_tun::way_out;

    #[test]
    fn every_kind_of_default_route_is_understood() {
        for (line, way) in [
            (
                "default via 192.168.1.1 dev wlan0 proto dhcp metric 600",
                Some("via 192.168.1.1 dev wlan0"),
            ),
            (
                "default via 172.31.1.1 dev eth0 onlink",
                Some("via 172.31.1.1 dev eth0 onlink"),
            ),
            ("default dev ppp0 scope link", Some("dev ppp0")),
            ("", None),
            ("default", None),
        ] {
            assert_eq!(way_out(line).map(|w| w.join(" ")).as_deref(), way, "{line}");
        }
    }
}
