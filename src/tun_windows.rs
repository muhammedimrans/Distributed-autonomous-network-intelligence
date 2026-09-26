//! Windows TUN interface using wintun driver.
//!
//! Replaces the Unix tun.rs implementation on Windows.
//! Creates a wintun virtual adapter, assigns IP 10.7.0.2,
//! and provides the same TunHandle interface as the Linux implementation.

// ── BETA-6: Wintun version pinning ──────────────────────────────────────────
/// Minimum supported wintun.dll major version.
pub const WINTUN_MIN_VERSION_MAJOR: u32 = 0;
/// Minimum supported wintun.dll minor version.
pub const WINTUN_MIN_VERSION_MINOR: u32 = 14;

#[derive(Debug, PartialEq)]
pub enum WintunVersionStatus {
    /// Version meets or exceeds the minimum.
    Ok { major: u32, minor: u32 },
    /// Version is below minimum — warn but do not abort (graceful degradation).
    BelowMinimum {
        found: (u32, u32),
        minimum: (u32, u32),
    },
    /// Version could not be determined (dll not loaded or API unavailable).
    Unknown,
}

/// Check the loaded wintun version against WINTUN_MIN_VERSION_MAJOR/MINOR.
/// Returns WintunVersionStatus — callers should log a warning on BelowMinimum.
#[cfg(target_os = "windows")]
pub fn check_wintun_version() -> WintunVersionStatus {
    match unsafe { wintun::load_from_path("wintun.dll") } {
        Ok(w) => match wintun::get_running_driver_version(&w) {
            Ok(ver) => {
                let major = ver.major as u32;
                let minor = ver.minor as u32;
                if major > WINTUN_MIN_VERSION_MAJOR
                    || (major == WINTUN_MIN_VERSION_MAJOR && minor >= WINTUN_MIN_VERSION_MINOR)
                {
                    WintunVersionStatus::Ok { major, minor }
                } else {
                    WintunVersionStatus::BelowMinimum {
                        found: (major, minor),
                        minimum: (WINTUN_MIN_VERSION_MAJOR, WINTUN_MIN_VERSION_MINOR),
                    }
                }
            }
            Err(_) => WintunVersionStatus::Unknown,
        },
        Err(_) => WintunVersionStatus::Unknown,
    }
}

/// Non-Windows stub — wintun is not applicable.
#[cfg(not(target_os = "windows"))]
pub fn check_wintun_version() -> WintunVersionStatus {
    WintunVersionStatus::Unknown
}

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Inner MTU (architecture §10.1, CLAUDE.md frozen table): 1220 B. See P0-3.
pub const TUN_MTU: usize = 1220;
pub const CLIENT_TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 2);
pub const EXIT_TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);

pub struct TunHandle {
    pub interface_name: String,
    pub inject_tx: mpsc::Sender<Vec<u8>>,
    pub capture_rx: mpsc::Receiver<Vec<u8>>,
}

pub async fn create_tun(_ip: Ipv4Addr, name_hint: &str) -> Result<TunHandle, String> {
    let t_ct = std::time::Instant::now();
    eprintln!("[TIMING][create_tun] +0ms start");
    let adapter_name = name_hint.to_string();

    // Load wintun.dll — must be in the same directory as the exe
    let wintun = unsafe {
        wintun::load_from_path("wintun.dll")
            .map_err(|e| format!("Failed to load wintun.dll: {}. Download from https://wintun.net and place next to zero.exe", e))?
    };
    eprintln!(
        "[TIMING][create_tun] +{}ms wintun.dll loaded",
        t_ct.elapsed().as_millis()
    );

    // BETA-6: version gate — warn (non-fatal) if wintun.dll is below 0.14.
    match check_wintun_version() {
        WintunVersionStatus::BelowMinimum { found, minimum } => {
            eprintln!(
                "[wintun] WARNING: wintun.dll version {}.{} is below minimum {}.{}. \
                 Upgrade from https://wintun.net to avoid instability.",
                found.0, found.1, minimum.0, minimum.1
            );
        }
        WintunVersionStatus::Unknown => {
            eprintln!("[wintun] WARNING: could not determine wintun.dll version.");
        }
        WintunVersionStatus::Ok { major, minor } => {
            println!("[wintun] version {}.{} — OK", major, minor);
        }
    }

    // Create or open the adapter
    eprintln!(
        "[TIMING][create_tun] +{}ms adapter open/create start",
        t_ct.elapsed().as_millis()
    );
    let adapter = match wintun::Adapter::open(&wintun, &adapter_name) {
        Ok(a) => {
            println!("[wintun] Reusing existing adapter: {}", adapter_name);
            a
        }
        Err(_) => wintun::Adapter::create(&wintun, &adapter_name, "ZeroProtocol", None)
            .map_err(|e| format!("Failed to create wintun adapter: {}", e))?,
    };
    eprintln!(
        "[TIMING][create_tun] +{}ms adapter ready",
        t_ct.elapsed().as_millis()
    );

    // Set IP address via PowerShell New-NetIPAddress (works with wintun)
    let ip_str = CLIENT_TUN_IP.to_string();

    // Get the interface index for this adapter
    eprintln!(
        "[TIMING][create_tun] +{}ms PS Get-NetAdapter ifIndex start",
        t_ct.elapsed().as_millis()
    );
    let idx_out = std::process::Command::new("powershell")
        .args([
            "-Command",
            &format!(
                "(Get-NetAdapter | Where-Object {{$_.Name -eq '{}'}}).ifIndex",
                adapter_name
            ),
        ])
        .output()
        .map_err(|e| format!("powershell failed: {}", e))?;
    let if_index = String::from_utf8_lossy(&idx_out.stdout).trim().to_string();
    eprintln!(
        "[TIMING][create_tun] +{}ms PS ifIndex={}",
        t_ct.elapsed().as_millis(),
        if_index
    );
    println!("[wintun] Adapter ifIndex: {}", if_index);

    // Remove any existing IP first (ignore errors)
    eprintln!(
        "[TIMING][create_tun] +{}ms PS Remove-NetIPAddress start",
        t_ct.elapsed().as_millis()
    );
    let _ = std::process::Command::new("powershell")
        .args(["-Command",
            &format!("Remove-NetIPAddress -InterfaceIndex {} -Confirm:$false -ErrorAction SilentlyContinue",
                if_index)])
        .output();

    eprintln!(
        "[TIMING][create_tun] +{}ms PS Remove-NetIPAddress finish",
        t_ct.elapsed().as_millis()
    );
    // Set new IP address
    eprintln!(
        "[TIMING][create_tun] +{}ms PS New-NetIPAddress start",
        t_ct.elapsed().as_millis()
    );
    let set_ip = std::process::Command::new("powershell")
        .args(["-Command",
            &format!("New-NetIPAddress -InterfaceIndex {} -IPAddress {} -PrefixLength 24 -ErrorAction SilentlyContinue",
                if_index, ip_str)])
        .output()
        .map_err(|e| format!("powershell IP set failed: {}", e))?;

    if !set_ip.status.success() {
        let err = String::from_utf8_lossy(&set_ip.stderr);
        if !err.is_empty() {
            eprintln!("[wintun] IP set warning: {}", err.trim());
        }
    }
    eprintln!(
        "[TIMING][create_tun] +{}ms PS New-NetIPAddress IPv4 finish",
        t_ct.elapsed().as_millis()
    );
    println!(
        "[wintun] Adapter IP set: {} on {} (index {})",
        ip_str, adapter_name, if_index
    );

    let v6_str = crate::ip_pkt::CLIENT_TUN_IPV6.to_string();
    eprintln!(
        "[TIMING][create_tun] +{}ms PS New-NetIPAddress IPv6 start",
        t_ct.elapsed().as_millis()
    );
    let _ = std::process::Command::new("powershell")
        .args([
            "-Command",
            &format!(
                "New-NetIPAddress -InterfaceIndex {} -IPAddress '{}' -PrefixLength 64 \
                 -AddressFamily IPv6 -ErrorAction SilentlyContinue",
                if_index, v6_str
            ),
        ])
        .output();
    eprintln!(
        "[TIMING][create_tun] +{}ms PS New-NetIPAddress IPv6 finish",
        t_ct.elapsed().as_millis()
    );
    println!(
        "[wintun] Adapter IPv6 set: {}/64 on {}",
        v6_str, adapter_name
    );

    // Start a wintun session (ring buffer for packet I/O)
    eprintln!(
        "[TIMING][create_tun] +{}ms start_session start",
        t_ct.elapsed().as_millis()
    );
    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| format!("Failed to start wintun session: {}", e))?,
    );
    eprintln!(
        "[TIMING][create_tun] +{}ms start_session finish — adapter ready",
        t_ct.elapsed().as_millis()
    );

    let (capture_tx, capture_rx) = mpsc::channel::<Vec<u8>>(256);
    let (inject_tx, inject_rx) = mpsc::channel::<Vec<u8>>(256);

    // Read thread: wintun -> capture_tx (outbound packets from Windows apps)
    {
        let session_read = session.clone();
        let tx = capture_tx;
        std::thread::spawn(move || {
            println!("[wintun] read thread started");
            loop {
                match session_read.receive_blocking() {
                    Ok(pkt) => {
                        let data = pkt.bytes().to_vec();
                        // Forward both IPv4 and IPv6 packets to the daemon
                        let version = if data.is_empty() { 0 } else { data[0] >> 4 };
                        if (version == 4 || version == 6) && tx.blocking_send(data).is_err() {
                            eprintln!("[wintun] capture channel closed");
                            break;
                        }
                    }
                    Err(e) => {
                        eprintln!("[wintun] read error: {}", e);
                        break;
                    }
                }
            }
            println!("[wintun] read thread exited");
        });
    }

    // Write thread: inject_rx -> wintun (inbound packets to Windows apps)
    {
        let session_write = session.clone();
        std::thread::spawn(move || {
            let mut rx = inject_rx;
            println!("[wintun] write thread started");
            while let Some(pkt) = rx.blocking_recv() {
                match session_write.allocate_send_packet(pkt.len() as u16) {
                    Ok(mut send_pkt) => {
                        send_pkt.bytes_mut().copy_from_slice(&pkt);
                        session_write.send_packet(send_pkt);
                    }
                    Err(e) => {
                        // Don't kill the whole tunnel on a single allocate
                        // failure (ring buffer full, transient driver issue,
                        // oversized packet, etc.).  Drop the offending packet
                        // and keep serving subsequent ones.
                        eprintln!(
                            "[wintun] write error (dropping packet, len={}): {}",
                            pkt.len(),
                            e
                        );
                        continue;
                    }
                }
            }
            println!("[wintun] write thread exited");
        });
    }

    println!(
        "[wintun] adapter ready: {} (IP: {})",
        adapter_name, CLIENT_TUN_IP
    );

    Ok(TunHandle {
        interface_name: adapter_name,
        inject_tx,
        capture_rx,
    })
}

// ---------------------------------------------------------------------------
// Route management — Windows versions
// ---------------------------------------------------------------------------

pub fn add_route(iface: &str) {
    // Get interface index via PowerShell
    let idx_out = std::process::Command::new("powershell")
        .args([
            "-Command",
            &format!(
                "(Get-NetAdapter | Where-Object {{$_.Name -eq '{}'}}).ifIndex",
                iface
            ),
        ])
        .output();
    let if_index = idx_out
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    // Add host route using interface index
    let _ = std::process::Command::new("powershell")
        .args(["-Command",
            "Remove-NetRoute -DestinationPrefix 10.7.0.1/32 -Confirm:$false -ErrorAction SilentlyContinue"])
        .output();
    let out = std::process::Command::new("powershell")
        .args(["-Command",
            &format!("New-NetRoute -InterfaceIndex {} -DestinationPrefix 10.7.0.1/32 -NextHop 0.0.0.0 -RouteMetric 1 -ErrorAction SilentlyContinue",
                if_index)])
        .output();
    match out {
        Ok(o) if o.status.success() => println!(
            "[route] Host route added: 10.7.0.1 -> {} (idx={})",
            iface, if_index
        ),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            if !err.is_empty() {
                eprintln!("[route] route add warning: {}", err.trim());
            }
            println!("[route] Route configured for {} (idx={})", iface, if_index);
        }
        Err(e) => eprintln!("[route] route add error: {}", e),
    }
}

/// Install the two /1 split-default routes that together cover all of IPv4 and
/// force all traffic through the TUN adapter.
///
/// Uses `IF <ifindex>` to pin both routes to the TUN interface so Windows cannot
/// silently place one half on the physical NIC.  Verifies the routing table after
/// install and rolls back if either half is missing.
///
/// Returns the TUN interface index on success (needed by the route watchdog).
pub fn add_full_tunnel_routes(iface: &str, node_ips: &[&str]) -> Result<u32, String> {
    let t_rt = std::time::Instant::now();
    eprintln!(
        "[TIMING][routes] +0ms add_full_tunnel_routes start n_bypass={}",
        node_ips.len()
    );
    use std::os::windows::process::CommandExt;

    // Step 0: Resolve TUN adapter interface index so route.exe binds to the
    // correct interface.  Without IF <idx>, Windows may install only one of the
    // two /1 halves on the TUN and silently place the other on the physical NIC.
    eprintln!(
        "[TIMING][routes] +{}ms PS ifIndex lookup start",
        t_rt.elapsed().as_millis()
    );
    let tun_ifindex: u32 = {
        let idx_out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("(Get-NetAdapter -Name '{}').ifIndex", iface),
            ])
            .creation_flags(0x08000000)
            .output()
            .map_err(|e| format!("[route] ifindex lookup failed: {}", e))?;
        let s = String::from_utf8_lossy(&idx_out.stdout).trim().to_string();
        s.parse::<u32>()
            .map_err(|_| format!("[route] ifindex '{}' not numeric for iface '{}'", s, iface))?
    };
    eprintln!(
        "[TIMING][routes] +{}ms PS ifIndex={} finish",
        t_rt.elapsed().as_millis(),
        tun_ifindex
    );
    eprintln!("[route] TUN ifindex={} iface={}", tun_ifindex, iface);

    // Detect default gateway for bypass routes
    eprintln!(
        "[TIMING][routes] +{}ms detect_default_gateway start",
        t_rt.elapsed().as_millis()
    );
    let gw = detect_default_gateway();
    eprintln!(
        "[TIMING][routes] +{}ms detect_default_gateway finish gw={}",
        t_rt.elapsed().as_millis(),
        gw
    );

    // Pre-delete any stale /1 routes from a previous crashed session.
    // Errors here are expected (no stale route) and intentionally ignored.
    for &(net, mask) in &[("0.0.0.0", "128.0.0.0"), ("128.0.0.0", "128.0.0.0")] {
        let _ = std::process::Command::new("route")
            .args(["delete", net, "mask", mask])
            .output();
    }

    // Install both /1 split routes with explicit interface index.
    // Roll back any installed route if the other fails so we never leave a
    // half-installed routing state.
    // route.exe reports errors on stdout (not stderr) — check both streams.
    eprintln!(
        "[TIMING][routes] +{}ms route.exe /1 pair install start",
        t_rt.elapsed().as_millis()
    );
    let half_routes: &[(&str, &str)] = &[("0.0.0.0", "128.0.0.0"), ("128.0.0.0", "128.0.0.0")];
    let mut installed_routes: Vec<(&str, &str)> = Vec::new();
    let ifidx_str = tun_ifindex.to_string();

    for &(net, mask) in half_routes {
        let out = std::process::Command::new("route")
            .args([
                "add", net, "mask", mask, "10.7.0.1", "metric", "1", "IF", &ifidx_str,
            ])
            .output();
        match out {
            Ok(o) => {
                let stdout = String::from_utf8_lossy(&o.stdout);
                let stderr = String::from_utf8_lossy(&o.stderr);
                let text = format!("{}{}", stdout, stderr).to_lowercase();
                let failed = !o.status.success()
                    || text.contains("error")
                    || text.contains("failed")
                    || text.contains("incorrect")
                    || text.contains("invalid");
                if failed {
                    for &(rn, rm) in &installed_routes {
                        let _ = std::process::Command::new("route")
                            .args(["delete", rn, "mask", rm])
                            .output();
                        eprintln!("[route] rolled back {}/{}", rn, rm);
                    }
                    let msg = format!(
                        "[route] CRITICAL: split-default route install failed — \
                         half of IPv4 space will leak. Refusing to mark VPN as connected. \
                         net={}/{} stdout={} stderr={}",
                        net,
                        mask,
                        stdout.trim(),
                        stderr.trim()
                    );
                    eprintln!("{}", msg);
                    return Err(msg);
                }
                eprintln!(
                    "[route] installed {}/{} -> 10.7.0.1 IF {} ({})",
                    net, mask, tun_ifindex, iface
                );
                installed_routes.push((net, mask));
            }
            Err(e) => {
                for &(rn, rm) in &installed_routes {
                    let _ = std::process::Command::new("route")
                        .args(["delete", rn, "mask", rm])
                        .output();
                }
                return Err(format!(
                    "[route] CRITICAL: route add IO error for {}/{}: {}",
                    net, mask, e
                ));
            }
        }
    }

    eprintln!(
        "[TIMING][routes] +{}ms route.exe /1 pair install finish",
        t_rt.elapsed().as_millis()
    );
    // Verify BOTH halves are present in the live routing table.
    eprintln!(
        "[TIMING][routes] +{}ms verify_split_routes start",
        t_rt.elapsed().as_millis()
    );
    if !verify_split_routes_installed(tun_ifindex) {
        for &(net, mask) in &installed_routes {
            let _ = std::process::Command::new("route")
                .args(["delete", net, "mask", mask])
                .output();
        }
        return Err("[route] CRITICAL: split-default route install failed — \
             half of IPv4 space will leak. Refusing to mark VPN as connected."
            .to_string());
    }
    eprintln!(
        "[TIMING][routes] +{}ms verify_split_routes finish OK",
        t_rt.elapsed().as_millis()
    );
    eprintln!("[route] Both /1 split-tunnel routes installed and VERIFIED in route table");

    // IPv6 default routes through TUN (prevents IPv6 leak)
    eprintln!(
        "[TIMING][routes] +{}ms IPv6 tunnel routes start",
        t_rt.elapsed().as_millis()
    );
    {
        for prefix in &["::/1", "8000::/1"] {
            let _ = std::process::Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!(
                        "Remove-NetRoute -DestinationPrefix '{}' -Confirm:$false \
                            -ErrorAction SilentlyContinue; \
                            New-NetRoute -InterfaceIndex {} -DestinationPrefix '{}' \
                            -NextHop '::' -RouteMetric 1 -ErrorAction SilentlyContinue",
                        prefix, tun_ifindex, prefix
                    ),
                ])
                .creation_flags(0x08000000)
                .output();
            eprintln!("[route] IPv6 tunnel route: {} -> {}", prefix, iface);
        }
    }

    eprintln!(
        "[TIMING][routes] +{}ms IPv6 tunnel routes finish",
        t_rt.elapsed().as_millis()
    );
    // Bypass routes for VPN nodes — go directly via real gateway
    eprintln!(
        "[TIMING][routes] +{}ms bypass routes start n={}",
        t_rt.elapsed().as_millis(),
        node_ips.len()
    );
    for node_ip in node_ips {
        let _ = std::process::Command::new("route")
            .args(["delete", node_ip])
            .output();
        let out = std::process::Command::new("route")
            .args([
                "add",
                node_ip,
                "mask",
                "255.255.255.255",
                &gw,
                "metric",
                "1",
            ])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                eprintln!("[route] Bypass route: {} via {}", node_ip, gw)
            }
            Ok(o) => eprintln!(
                "[route] bypass route failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => eprintln!("[route] bypass route error: {}", e),
        }
    }

    eprintln!(
        "[TIMING][routes] +{}ms add_full_tunnel_routes complete",
        t_rt.elapsed().as_millis()
    );
    Ok(tun_ifindex)
}

/// Re-run `route print` and confirm BOTH /1 default-route halves point to
/// gateway 10.7.0.1.  Returns true only when both are present.  Used for
/// post-install verification and the 30-second route watchdog.
pub fn verify_split_routes_installed(_tun_ifindex: u32) -> bool {
    let out = match std::process::Command::new("route").args(["print"]).output() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[route] verify: failed to run route print: {}", e);
            return false;
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut found_lower = false; // 0.0.0.0   / 128.0.0.0
    let mut found_upper = false; // 128.0.0.0 / 128.0.0.0
                                 // IPv4 route table columns: Network Dest  Netmask  Gateway  Interface  Metric
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[1] == "128.0.0.0" && parts[2] == "10.7.0.1" {
            match parts[0] {
                "0.0.0.0" => found_lower = true,
                "128.0.0.0" => found_upper = true,
                _ => {}
            }
        }
    }
    if !found_lower {
        eprintln!("[route] verify: MISSING lower half (0.0.0.0/128.0.0.0 -> 10.7.0.1)");
    }
    if !found_upper {
        eprintln!("[route] verify: MISSING upper half (128.0.0.0/128.0.0.0 -> 10.7.0.1)");
    }
    found_lower && found_upper
}

pub fn remove_full_tunnel_routes(node_ips: &[&str]) {
    // Remove IPv6 tunnel routes
    {
        use std::os::windows::process::CommandExt;
        for prefix in &["::/1", "8000::/1"] {
            let _ = std::process::Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command",
                       &format!("Remove-NetRoute -DestinationPrefix '{}' -Confirm:$false -ErrorAction SilentlyContinue", prefix)])
                .creation_flags(0x08000000)
                .output();
        }
    }
    let _ = std::process::Command::new("route")
        .args(["delete", "0.0.0.0", "mask", "128.0.0.0"])
        .output();
    let _ = std::process::Command::new("route")
        .args(["delete", "128.0.0.0", "mask", "128.0.0.0"])
        .output();
    for node_ip in node_ips {
        let _ = std::process::Command::new("route")
            .args(["delete", node_ip])
            .output();
    }
    println!("[route] Full tunnel routes removed");
}

pub fn destroy_tun(name: &str) {
    let t_dt = std::time::Instant::now();
    eprintln!("[TIMING][destroy_tun] +0ms start name={}", name);
    // Remove host route first
    eprintln!(
        "[TIMING][destroy_tun] +{}ms route delete 10.7.0.1",
        t_dt.elapsed().as_millis()
    );
    let _ = std::process::Command::new("route")
        .args(["delete", "10.7.0.1"])
        .output();
    eprintln!(
        "[TIMING][destroy_tun] +{}ms route delete finish",
        t_dt.elapsed().as_millis()
    );
    // Disable the adapter via netsh
    eprintln!(
        "[TIMING][destroy_tun] +{}ms netsh adapter disable start",
        t_dt.elapsed().as_millis()
    );
    let out = std::process::Command::new("netsh")
        .args(["interface", "set", "interface", name, "admin=disable"])
        .output();
    match out {
        Ok(o) if o.status.success() => println!("[wintun] Adapter {} disabled", name),
        _ => {} // ignore — adapter may already be gone
    }
    eprintln!(
        "[TIMING][destroy_tun] +{}ms complete",
        t_dt.elapsed().as_millis()
    );
}

const ADAPTER_LIST_PATH: &str = r"C:\Windows\Temp\zp_adapters.txt";

pub fn enable_kill_switch(_iface: &str, _node_ips: &[&str]) {
    let t_ks = std::time::Instant::now();
    eprintln!("[TIMING][ks] +0ms enable_kill_switch start");
    use std::os::windows::process::CommandExt;

    // Step 1: enumerate active non-VPN adapters by exact name.
    eprintln!(
        "[TIMING][ks] +{}ms PS adapter enum start",
        t_ks.elapsed().as_millis()
    );
    let enum_ps = "Get-NetAdapter | \
        Where-Object { \
            $_.Status -eq 'Up' -and \
            $_.Name -notlike '*zp0*' -and \
            $_.Name -notlike '*Loopback*' -and \
            $_.Name -notlike '*WSL*' -and \
            $_.Name -notlike '*Virtual*' \
        } | Select-Object -ExpandProperty Name";

    let enum_out = match std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", enum_ps])
        .creation_flags(0x08000000)
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[killswitch] ERROR: failed to list adapters: {}", e);
            return;
        }
    };

    if !enum_out.stderr.is_empty() {
        eprintln!(
            "[killswitch] adapter list stderr: {}",
            String::from_utf8_lossy(&enum_out.stderr).trim()
        );
    }

    let stdout = String::from_utf8_lossy(&enum_out.stdout);
    let adapters: Vec<String> = stdout
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    eprintln!(
        "[TIMING][ks] +{}ms PS adapter enum finish found={}",
        t_ks.elapsed().as_millis(),
        adapters.len()
    );
    if adapters.is_empty() {
        eprintln!("[killswitch] no active physical adapters found — IPv6 not disabled");
        return;
    }
    eprintln!("[killswitch] found adapters: {:?}", adapters);

    // Step 2: persist the list so disable_kill_switch re-enables exactly these adapters.
    if let Err(e) = std::fs::write(ADAPTER_LIST_PATH, adapters.join("\n")) {
        eprintln!(
            "[killswitch] WARNING: could not write adapter list to {}: {}",
            ADAPTER_LIST_PATH, e
        );
    }

    // Step 3: disable IPv6 on each adapter individually.
    eprintln!(
        "[TIMING][ks] +{}ms PS Disable-NetAdapterBinding IPv6 start",
        t_ks.elapsed().as_millis()
    );
    for name in &adapters {
        let cmd = format!(
            "Disable-NetAdapterBinding -Name '{}' -ComponentID ms_tcpip6 \
             -ErrorAction SilentlyContinue",
            name
        );
        match std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
            .creation_flags(0x08000000)
            .output()
        {
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr);
                if err.trim().is_empty() {
                    eprintln!("[killswitch] IPv6 disabled on '{}'", name);
                } else {
                    eprintln!(
                        "[killswitch] ERROR disabling IPv6 on '{}': {}",
                        name,
                        err.trim()
                    );
                }
            }
            Err(e) => eprintln!(
                "[killswitch] ERROR running powershell for '{}': {}",
                name, e
            ),
        }
    }
}

pub fn disable_kill_switch(_iface: &str, _node_ips: &[&str]) {
    let t_dks = std::time::Instant::now();
    eprintln!("[TIMING][dks] +0ms disable_kill_switch start");
    use std::os::windows::process::CommandExt;

    // Step 1: remove every ZP firewall rule any previous version may have set.
    eprintln!(
        "[TIMING][dks] +{}ms netsh firewall rule delete start",
        t_dks.elapsed().as_millis()
    );
    for rule in &[
        "ZP-Block-All",
        "ZP-Allow-TUN",
        "ZP-Allow-TUN-IP",
        "ZP-Allow-Nodes",
        "ZP-Allow-Local",
        "ZP-Allow-DNS",
        "ZP-Block-IPv6-Out",
        "ZP-Block-IPv6-In",
    ] {
        let _ = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={}", rule),
            ])
            .creation_flags(0x08000000)
            .output();
    }

    eprintln!(
        "[TIMING][dks] +{}ms netsh firewall rule delete finish",
        t_dks.elapsed().as_millis()
    );
    // Step 2: restore outbound policy.
    eprintln!(
        "[TIMING][dks] +{}ms netsh firewallpolicy restore start",
        t_dks.elapsed().as_millis()
    );
    match std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "set",
            "allprofiles",
            "firewallpolicy",
            "allowinbound,allowoutbound",
        ])
        .creation_flags(0x08000000)
        .output()
    {
        Ok(o) => eprintln!(
            "[killswitch] firewall restore: {}",
            String::from_utf8_lossy(&o.stdout).trim()
        ),
        Err(e) => eprintln!("[killswitch] ERROR restoring firewall: {}", e),
    }

    eprintln!(
        "[TIMING][dks] +{}ms netsh firewallpolicy restore finish",
        t_dks.elapsed().as_millis()
    );
    // Step 3: re-enable IPv6 on the exact adapters that were disabled on connect.
    eprintln!(
        "[TIMING][dks] +{}ms PS Enable-NetAdapterBinding IPv6 start",
        t_dks.elapsed().as_millis()
    );
    match std::fs::read_to_string(ADAPTER_LIST_PATH) {
        Ok(contents) => {
            let adapters: Vec<&str> = contents
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .collect();

            eprintln!("[killswitch] re-enabling IPv6 on adapters: {:?}", adapters);

            for name in &adapters {
                let cmd = format!(
                    "Enable-NetAdapterBinding -Name '{}' -ComponentID ms_tcpip6 \
                     -ErrorAction SilentlyContinue",
                    name
                );
                match std::process::Command::new("powershell")
                    .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
                    .creation_flags(0x08000000)
                    .output()
                {
                    Ok(o) => {
                        let err = String::from_utf8_lossy(&o.stderr);
                        if err.trim().is_empty() {
                            eprintln!("[killswitch] IPv6 re-enabled on '{}'", name);
                        } else {
                            eprintln!(
                                "[killswitch] ERROR re-enabling IPv6 on '{}': {}",
                                name,
                                err.trim()
                            );
                        }
                    }
                    Err(e) => eprintln!(
                        "[killswitch] ERROR running powershell for '{}': {}",
                        name, e
                    ),
                }
            }

            if let Err(e) = std::fs::remove_file(ADAPTER_LIST_PATH) {
                eprintln!("[killswitch] WARNING: could not delete adapter list: {}", e);
            }
        }
        Err(_) => {
            eprintln!(
                "[killswitch] no adapter list found at {} — \
                re-enabling IPv6 on all physical adapters (fallback)",
                ADAPTER_LIST_PATH
            );
            let ps = "Get-NetAdapter | \
                Where-Object { \
                    $_.Name -notlike '*zp0*' -and \
                    $_.Name -notlike '*Loopback*' -and \
                    $_.Name -notlike '*WSL*' -and \
                    $_.Name -notlike '*Virtual*' \
                } | Select-Object -ExpandProperty Name";
            match std::process::Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", ps])
                .creation_flags(0x08000000)
                .output()
            {
                Ok(o) => {
                    let names = String::from_utf8_lossy(&o.stdout);
                    for name in names.lines().map(|l| l.trim()).filter(|l| !l.is_empty()) {
                        let cmd = format!(
                            "Enable-NetAdapterBinding -Name '{}' -ComponentID ms_tcpip6 \
                             -ErrorAction SilentlyContinue",
                            name
                        );
                        let _ = std::process::Command::new("powershell")
                            .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
                            .creation_flags(0x08000000)
                            .output();
                        eprintln!("[killswitch] IPv6 re-enabled on '{}' (fallback)", name);
                    }
                }
                Err(e) => eprintln!("[killswitch] ERROR in fallback IPv6 re-enable: {}", e),
            }
        }
    }

    eprintln!(
        "[TIMING][dks] +{}ms disable_kill_switch complete",
        t_dks.elapsed().as_millis()
    );
    eprintln!("[killswitch] disconnect cleanup complete");
}

pub fn check_route(iface: &str) {
    println!("\n-- WinTUN diagnostics --");
    println!("route print {}:", iface);
    let _ = std::process::Command::new("route")
        .args(["print", "10.7.0.*"])
        .status();
    println!("------------------------\n");
}

pub fn print_setup_instructions(iface: &str, client_ip: Ipv4Addr) {
    println!();
    println!("Zero Protocol VPN — Windows Interface Ready");
    println!("  Adapter  : {}", iface);
    println!("  Client IP: {}", client_ip); // privacy-ok: fixed local TUN interface address, not a real client IP
    println!("  Exit IP  : {}", EXIT_TUN_IP);
    println!();
}

// ---------------------------------------------------------------------------
// DNS configuration for the VPN adapter
// ---------------------------------------------------------------------------

/// Point the wintun adapter's DNS server at our local DoH proxy (127.0.0.1).
/// Windows will send DNS queries to 127.0.0.1:53; the daemon's port-53 relay
/// forwards them to the DoH proxy on :5354.
pub fn set_adapter_dns(iface: &str) {
    use std::os::windows::process::CommandExt;
    let cmd = format!(
        "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses '127.0.0.1'",
        iface
    );
    match std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
        .creation_flags(0x08000000)
        .output()
    {
        Ok(o) if o.status.success() => {
            println!("[dns] Adapter {} DNS -> 127.0.0.1 (DoH proxy)", iface)
        }
        Ok(o) => eprintln!(
            "[dns] DNS set warning: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => eprintln!("[dns] DNS set error: {}", e),
    }
}

/// Reset the wintun adapter DNS back to automatic (DHCP) on disconnect.
pub fn clear_adapter_dns(iface: &str) {
    use std::os::windows::process::CommandExt;
    let cmd = format!(
        "Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses",
        iface
    );
    let _ = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
        .creation_flags(0x08000000)
        .output();
    println!("[dns] Adapter {} DNS reset to automatic", iface);
}

/// Snapshot DNS servers on all physical adapters (excluding the TUN), then
/// redirect each one to 127.0.0.1 (the local DoH proxy) so no plaintext DNS
/// can leak while the VPN is up.
///
/// Uses explicit -ServerAddresses '127.0.0.1' rather than -ResetServerAddresses
/// so that DHCP refreshes cannot silently restore the original servers.
///
/// Returns a map of (InterfaceAlias -> original servers) for restore on disconnect.
pub fn snapshot_and_redirect_physical_dns() -> Result<HashMap<String, Vec<String>>, String> {
    let t_dns = std::time::Instant::now();
    eprintln!("[TIMING][dns_snap] +0ms snapshot_and_redirect_physical_dns start");
    use std::os::windows::process::CommandExt;

    // Query DNS configuration for every IPv4-capable adapter
    eprintln!(
        "[TIMING][dns_snap] +{}ms PS Get-DnsClientServerAddress start",
        t_dns.elapsed().as_millis()
    );
    let ps = "Get-DnsClientServerAddress -AddressFamily IPv4 | \
        Where-Object { $_.ServerAddresses } | \
        Select-Object InterfaceAlias, ServerAddresses | \
        ConvertTo-Json -Compress";

    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .creation_flags(0x08000000)
        .output()
        .map_err(|e| format!("snapshot_dns: powershell failed: {}", e))?;

    eprintln!(
        "[TIMING][dns_snap] +{}ms PS Get-DnsClientServerAddress finish",
        t_dns.elapsed().as_millis()
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let text = text.trim();
    if text.is_empty() {
        eprintln!("[dns] snapshot: no adapters with DNS servers found");
        return Ok(HashMap::new());
    }

    // ConvertTo-Json returns a single object when only one adapter matches,
    // or an array when multiple match.
    let parsed: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| format!("snapshot_dns: JSON parse error: {} (input: {})", e, text))?;

    let items: Vec<serde_json::Value> = match parsed {
        serde_json::Value::Array(arr) => arr,
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => return Ok(HashMap::new()),
    };

    let mut snapshot: HashMap<String, Vec<String>> = HashMap::new();

    for item in &items {
        let alias = match item["InterfaceAlias"].as_str() {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => continue,
        };

        // Skip the TUN adapter and loopback/virtual adapters
        if alias.contains("zp0")
            || alias.to_lowercase().contains("zeroprotocol")
            || alias.to_lowercase().contains("loopback")
        {
            continue;
        }

        let servers: Vec<String> = match item["ServerAddresses"].as_array() {
            Some(arr) => arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.to_string())
                .collect(),
            None => continue,
        };
        if servers.is_empty() {
            continue;
        }

        // Redirect DNS on this physical adapter to the local DoH proxy.
        // Using explicit -ServerAddresses rather than -ResetServerAddresses so that
        // DHCP cannot restore the original servers during the session.
        let redirect_cmd = format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses '127.0.0.1'",
            alias
        );
        match std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &redirect_cmd])
            .creation_flags(0x08000000)
            .output()
        {
            Ok(o) if o.status.success() => eprintln!(
                "[dns] Redirected DNS to 127.0.0.1 on physical adapter '{}' (was: {:?})",
                alias, servers
            ),
            Ok(o) => eprintln!(
                "[dns] DNS redirect warning on '{}': {}",
                alias,
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => eprintln!("[dns] DNS redirect error on '{}': {}", alias, e),
        }

        snapshot.insert(alias, servers);
    }

    // Flush stale cached entries that were resolved before the strip
    eprintln!(
        "[TIMING][dns_snap] +{}ms ipconfig /flushdns start",
        t_dns.elapsed().as_millis()
    );
    let _ = std::process::Command::new("ipconfig")
        .args(["/flushdns"])
        .creation_flags(0x08000000)
        .output();
    eprintln!(
        "[TIMING][dns_snap] +{}ms snapshot_and_redirect_physical_dns complete n={}",
        t_dns.elapsed().as_millis(),
        snapshot.len()
    );
    eprintln!("[dns] DNS cache flushed after physical adapter DNS redirect");

    eprintln!(
        "[dns] Snapshotted and redirected DNS on {} physical adapter(s): {:?}",
        snapshot.len(),
        snapshot.keys().collect::<Vec<_>>()
    );
    Ok(snapshot)
}

/// Restore DNS server addresses on all adapters that were cleared by
/// `snapshot_and_clear_physical_dns`.  Called on disconnect (and on the
/// cleanup path if connect fails).
pub fn restore_physical_dns(snapshot: &HashMap<String, Vec<String>>) -> Result<(), String> {
    use std::os::windows::process::CommandExt;

    if snapshot.is_empty() {
        eprintln!("[dns] restore: snapshot is empty — nothing to restore");
        return Ok(());
    }

    for (alias, servers) in snapshot {
        let addrs = servers.join(",");
        let cmd = format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses {}",
            alias, addrs
        );
        match std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
            .creation_flags(0x08000000)
            .output()
        {
            Ok(o) if o.status.success() => {
                eprintln!("[dns] Restored DNS on '{}' -> {:?}", alias, servers)
            }
            Ok(o) => eprintln!(
                "[dns] DNS restore warning on '{}': {}",
                alias,
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => eprintln!("[dns] DNS restore error on '{}': {}", alias, e),
        }
    }

    // Flush DNS cache after restore so stale VPN-era entries are evicted
    let _ = std::process::Command::new("ipconfig")
        .args(["/flushdns"])
        .creation_flags(0x08000000)
        .output();
    eprintln!("[dns] DNS cache flushed after physical adapter DNS restore");

    Ok(())
}

fn detect_default_gateway() -> String {
    if let Ok(out) = std::process::Command::new("powershell")
        .args(["-Command",
            "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop"])
        .output()
    {
        let gw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !gw.is_empty() && gw != "0.0.0.0" {
            return gw;
        }
    }
    "192.168.1.1".to_string()
}
