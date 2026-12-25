//! SOCKS5 proxy (127.0.0.1:1080). CONNECT to IP addresses and host names is
//! carried through the V3 circuit. `.zero` names are refused; hidden services
//! are reached with `zero hs-connect`.
//!
//! The proxy opens an ordinary TCP connection that can only leave through the
//! tunnel device, so the kernel's TCP does the work and the packets take the
//! same path as every other program's (ADR 0053).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

pub const SOCKS5_PORT: u16 = 1080;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Open a TCP connection that leaves through the tunnel device `interface`,
/// or fail. It is bound to the tunnel's own address, and on Linux to the device
/// itself, so without the tunnel there is no connection rather than a direct one.
async fn connect_through_tunnel(interface: &str, to: SocketAddr) -> std::io::Result<TcpStream> {
    let (socket, from) = match to {
        SocketAddr::V4(_) => (TcpSocket::new_v4()?, IpAddr::V4(crate::tun::CLIENT_TUN_IP)),
        SocketAddr::V6(_) => (
            TcpSocket::new_v6()?,
            IpAddr::V6(crate::ip_pkt::CLIENT_TUN_IPV6),
        ),
    };
    #[cfg(target_os = "linux")]
    socket.bind_device(Some(interface.as_bytes()))?;
    #[cfg(not(target_os = "linux"))]
    let _ = interface;
    socket.bind(SocketAddr::new(from, 0))?;
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(to))
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub async fn start_socks5_proxy(cancel: tokio_util::sync::CancellationToken, interface: String) {
    let bind = format!("127.0.0.1:{}", SOCKS5_PORT);
    let listener = match TcpListener::bind(&bind).await {
        Ok(l) => {
            println!("[socks5] listening on {}", bind);
            l
        }
        Err(e) => {
            eprintln!("[socks5] bind failed: {}", e);
            return;
        }
    };
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            result = listener.accept() => {
                match result {
                    Ok((stream, _from)) => {
                        let interface = interface.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_socks5(stream, &interface).await {
                                eprintln!("[socks5] connection failed: {}", e);
                            }
                        });
                    }
                    Err(e) => eprintln!("[socks5] accept error: {}", e),
                }
            }
        }
    }
}

async fn handle_socks5(mut client: TcpStream, interface: &str) -> Result<(), String> {
    let mut buf = [0u8; 256];
    let n = client.read(&mut buf).await.map_err(|e| e.to_string())?;
    if n < 2 || buf[0] != 5 {
        return Err("not socks5".into());
    }

    // AUTH-07: optional SOCKS5 password authentication (RFC 1929).
    // Only active when ZERO_SOCKS5_PASSWORD env var is set.
    // If not set, fall back to no-auth (existing behaviour).
    let require_auth = std::env::var("ZERO_SOCKS5_PASSWORD").ok();
    let nauth = buf[1] as usize;
    let offered = if n >= 2 + nauth {
        &buf[2..2 + nauth]
    } else {
        &buf[2..n]
    };
    let client_offers_userpass = offered.contains(&0x02u8);
    let client_offers_noauth = offered.contains(&0x00u8);

    if require_auth.is_some() && client_offers_userpass {
        // Negotiate username/password sub-authentication (method 0x02).
        client
            .write_all(&[5, 0x02])
            .await
            .map_err(|e| e.to_string())?;

        // Read the RFC 1929 subnegotiation:
        // VER(1) ULEN(1) UNAME(ULEN) PLEN(1) PASSWD(PLEN)
        let mut auth_buf = [0u8; 515]; // max: 1 + 1 + 255 + 1 + 255 = 513, plus margin
        let an = client
            .read(&mut auth_buf)
            .await
            .map_err(|e| e.to_string())?;
        if an < 3 || auth_buf[0] != 0x01 {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return Err("SOCKS5 auth: bad subnegotiation version".into());
        }
        let ulen = auth_buf[1] as usize;
        if an < 2 + ulen + 1 {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return Err("SOCKS5 auth: buffer too short for username".into());
        }
        let plen = auth_buf[2 + ulen] as usize;
        if an < 3 + ulen + plen {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return Err("SOCKS5 auth: buffer too short for password".into());
        }
        let password = std::str::from_utf8(&auth_buf[3 + ulen..3 + ulen + plen]).unwrap_or("");
        let expected = require_auth.as_deref().unwrap_or("");

        // Constant-time password comparison (AUTH-01 style hardening).
        if password.as_bytes().ct_eq(expected.as_bytes()).into() {
            client
                .write_all(&[0x01, 0x00])
                .await
                .map_err(|e| e.to_string())?; // success
        } else {
            let _ = client.write_all(&[0x01, 0x01]).await; // failure
            return Err("SOCKS5 auth: password mismatch".into());
        }
    } else if require_auth.is_none() && client_offers_noauth {
        // No password configured — accept no-auth (existing behaviour).
        client
            .write_all(&[5, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        // No acceptable auth method.
        let _ = client.write_all(&[5, 0xFF]).await;
        return Err("SOCKS5: no acceptable auth method offered".into());
    }

    let n = client.read(&mut buf).await.map_err(|e| e.to_string())?;
    if n < 4 || buf[0] != 5 {
        return Err("bad request".into());
    }
    if buf[1] != 1 {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err("only CONNECT supported".into());
    }

    let (host, port) = match buf[3] {
        1 => {
            if n < 10 {
                return Err("short ipv4".into());
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            (ip.to_string(), port)
        }
        3 => {
            let len = buf[4] as usize;
            if n < 5 + len + 2 {
                return Err("short domain".into());
            }
            let domain = String::from_utf8_lossy(&buf[5..5 + len]).to_string();
            // Reject domains containing whitespace or control chars — they would
            // split or terminate the ZERO_PROXY line sent to the exit node,
            // allowing header injection / SSRF policy bypass.
            if domain.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err("invalid domain: control characters not allowed".into());
            }
            if domain.len() > 253 {
                return Err("domain too long".into());
            }
            let port = u16::from_be_bytes([buf[5 + len], buf[5 + len + 1]]);
            (domain, port)
        }
        4 => {
            let Some(raw) = buf.get(4..20).and_then(|b| <[u8; 16]>::try_from(b).ok()) else {
                return Err("short ipv6".into());
            };
            if n < 22 {
                return Err("short ipv6".into());
            }
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            (std::net::Ipv6Addr::from(raw).to_string(), port)
        }
        t => {
            let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("unsupported atyp {}", t));
        }
    };

    println!("[socks5] CONNECT request received");

    if host.ends_with(".zero") {
        return refuse_zero_domain(&mut client).await;
    }

    let ip = if let Ok(ip) = host.parse::<IpAddr>() {
        ip
    } else {
        // Through the daemon's own DoH proxy, whose queries leave through the
        // tunnel. The system resolver would be a leak, and containment blocks it.
        match crate::socks5_resolve::resolve_a(&host).await {
            Ok(v4) => IpAddr::V4(v4),
            Err(e) => {
                reply(&mut client, 4).await;
                // Never the name: this text reaches the daemon's log.
                return Err(format!("DNS resolution failed: {e:?}"));
            }
        }
    };
    let mut remote = match connect_through_tunnel(interface, SocketAddr::new(ip, port)).await {
        Ok(stream) => stream,
        Err(e) => {
            let refused = e.kind() == std::io::ErrorKind::ConnectionRefused;
            reply(&mut client, if refused { 5 } else { 4 }).await;
            // The kind only, never the destination.
            return Err(format!("no connection through the tunnel: {:?}", e.kind()));
        }
    };
    reply(&mut client, 0).await;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
    Ok(())
}

/// Send the SOCKS5 reply `code` (RFC 1928 section 6).
async fn reply(client: &mut TcpStream, code: u8) {
    let _ = client.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await;
}

/// `.zero` names are not resolvable over SOCKS5 yet; hidden services are
/// reached with `zero hs-connect`. Refused here, never sent to an exit.
async fn refuse_zero_domain(client: &mut TcpStream) -> Result<(), String> {
    reply(client, 4).await; // host unreachable
    Err(".zero is not available over SOCKS5; use `zero hs-connect`".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listener on this machine is reachable without the tunnel, so the only
    /// thing that can stop the connection is the binding.
    #[tokio::test]
    async fn without_the_tunnel_there_is_no_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        assert!(TcpStream::connect(to).await.is_ok());
        assert!(connect_through_tunnel("zp-absent0", to).await.is_err());
    }
}
