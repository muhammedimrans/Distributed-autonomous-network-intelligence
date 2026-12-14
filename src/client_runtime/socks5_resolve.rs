//! Hostname resolution for the SOCKS5 V3 CONNECT path, routed through the daemon's own DoH proxy
//! (`client_runtime::dns`, UDP 127.0.0.1:5354) instead of the host's system resolver.
//!
//! Why: `handle_connect_v3` used `tokio::net::lookup_host`, i.e. the system resolver. Under containment that
//! resolver is blocked, so every hostname CONNECT fails with SOCKS reply 4; without containment it is a DNS leak
//! outside the tunnel. The DoH proxy sends its upstream queries through the tunnel, caches, and also routes
//! `.zero` names to the DHT, so this removes both problems with no new dependency.
//!
//! Declared in main.rs as `#[path = "client_runtime/socks5_resolve.rs"] mod socks5_resolve;`. No `unwrap`/`expect`/indexing on
//! network input outside tests (hot-path rule).

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

use crate::dns::DNS_PROXY_ADDR;
const DNS_MAX_PACKET: usize = 1232; // same bound the proxy uses
const QUERY_TIMEOUT: Duration = Duration::from_secs(6); // proxy's upstream DoH timeout is 8 s; second attempt hits its cache
const ATTEMPTS: usize = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum ResolveError {
    InvalidName,
    NxDomain,
    NoARecord,
    ServerFailure(u8),
    Malformed,
    Timeout,
    Io(std::io::ErrorKind),
}

/// Resolve `host` to an IPv4 address through the daemon's DoH proxy.
pub async fn resolve_a(host: &str) -> Result<Ipv4Addr, ResolveError> {
    let proxy: SocketAddr = DNS_PROXY_ADDR
        .parse()
        .map_err(|_| ResolveError::Malformed)?;
    resolve_a_via(proxy, host, QUERY_TIMEOUT, ATTEMPTS).await
}

pub async fn resolve_a_via(
    proxy: SocketAddr,
    host: &str,
    timeout: Duration,
    attempts: usize,
) -> Result<Ipv4Addr, ResolveError> {
    let id: u16 = rand::random();
    let query = build_query(id, host)?;
    let io = |e: std::io::Error| ResolveError::Io(e.kind());
    let sock = UdpSocket::bind("127.0.0.1:0").await.map_err(io)?;
    // connected UDP socket: the kernel drops datagrams from any other source
    sock.connect(proxy).await.map_err(io)?;
    let mut buf = [0u8; DNS_MAX_PACKET];
    for _ in 0..attempts {
        sock.send(&query).await.map_err(io)?;
        match tokio::time::timeout(timeout, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => match parse_a_response(buf.get(..n).unwrap_or(&[]), id) {
                Err(ResolveError::Malformed) => continue, // wrong id / garbage: ask again
                other => return other,
            },
            Ok(Err(e)) => return Err(io(e)),
            Err(_) => continue, // timed out
        }
    }
    Err(ResolveError::Timeout)
}

/// RFC 1035 query: one question, type A, class IN, RD set.
pub fn build_query(id: u16, host: &str) -> Result<Vec<u8>, ResolveError> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 || host.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(ResolveError::InvalidName);
    }
    let mut q = Vec::with_capacity(18 + host.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // flags: RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QDCOUNT=1, AN/NS/AR=0
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ResolveError::InvalidName);
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]); // QTYPE=A, QCLASS=IN
    Ok(q)
}

fn be16(m: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?]))
}

/// Position just after a (possibly compressed) name starting at `pos`.
fn skip_name(m: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *m.get(pos)? as usize;
        match len & 0xC0 {
            0x00 if len == 0 => return Some(pos + 1),
            0x00 => pos = pos.checked_add(1 + len)?, // plain label; pos strictly increases, so this terminates
            0xC0 => {
                m.get(pos + 1)?; // 2-byte compression pointer ends the name
                return Some(pos + 2);
            }
            _ => return None, // 0x40 / 0x80 label types are not valid
        }
    }
}

/// First A record of a response to `build_query(id, ..)`. Upstream CNAME chains are already flattened by the
/// recursive resolver, so scanning the answer section for type A / class IN is sufficient.
pub fn parse_a_response(m: &[u8], id: u16) -> Result<Ipv4Addr, ResolveError> {
    if be16(m, 0) != Some(id) {
        return Err(ResolveError::Malformed);
    }
    let flags = be16(m, 2).ok_or(ResolveError::Malformed)?;
    if flags & 0x8000 == 0 {
        return Err(ResolveError::Malformed); // not a response
    }
    match (flags & 0x000F) as u8 {
        0 => {}
        3 => return Err(ResolveError::NxDomain),
        rc => return Err(ResolveError::ServerFailure(rc)),
    }
    let qd = be16(m, 4).ok_or(ResolveError::Malformed)?;
    let an = be16(m, 6).ok_or(ResolveError::Malformed)?;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_name(m, pos)
            .ok_or(ResolveError::Malformed)?
            .checked_add(4)
            .ok_or(ResolveError::Malformed)?;
    }
    for _ in 0..an {
        pos = skip_name(m, pos).ok_or(ResolveError::Malformed)?;
        let rtype = be16(m, pos).ok_or(ResolveError::Malformed)?;
        let rclass = be16(m, pos + 2).ok_or(ResolveError::Malformed)?;
        let rdlen = be16(m, pos + 8).ok_or(ResolveError::Malformed)? as usize;
        let rdata = pos + 10;
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let b = m.get(rdata..rdata + 4).ok_or(ResolveError::Malformed)?;
            return Ok(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
        }
        pos = rdata.checked_add(rdlen).ok_or(ResolveError::Malformed)?;
    }
    Err(ResolveError::NoARecord)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Response to `example.com A`: question echoed, answer name is a compression pointer to offset 12.
    fn resp(id: u16, rcode: u8, answers: &[(u16, &[u8])]) -> Vec<u8> {
        let mut r = build_query(id, "example.com").unwrap();
        r[2] = 0x81; // QR + RD
        r[3] = 0x80 | rcode; // RA + RCODE
        r[7] = answers.len() as u8;
        for (t, rdata) in answers {
            r.extend_from_slice(&[0xC0, 0x0C]);
            r.extend_from_slice(&t.to_be_bytes());
            r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            r.extend_from_slice(rdata);
        }
        r
    }

    #[test]
    fn query_wire_format() {
        let q = build_query(0xABCD, "example.com").unwrap();
        assert_eq!(&q[..12], &[0xAB, 0xCD, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
        assert_eq!(
            build_query(1, "example.com.").unwrap(),
            build_query(1, "example.com").unwrap()
        );
    }

    #[test]
    fn rejects_bad_names() {
        for bad in ["", ".", "a..b", "bad name.com", "caf\u{e9}.com"] {
            assert_eq!(
                build_query(1, bad),
                Err(ResolveError::InvalidName),
                "{bad:?}"
            );
        }
        assert_eq!(
            build_query(1, &"a".repeat(64)),
            Err(ResolveError::InvalidName)
        );
        assert_eq!(
            build_query(1, &format!("{0}.{0}.{0}.{0}", "a".repeat(63))),
            Err(ResolveError::InvalidName)
        ); // 255 chars > 253
    }

    #[test]
    fn parses_a_after_cname() {
        let r = resp(
            7,
            0,
            &[
                (5, b"\x03www\x07example\x03com\x00"),
                (1, &[93, 184, 216, 34]),
            ],
        );
        assert_eq!(parse_a_response(&r, 7), Ok(Ipv4Addr::new(93, 184, 216, 34)));
    }

    #[test]
    fn error_paths() {
        assert_eq!(
            parse_a_response(&resp(7, 3, &[]), 7),
            Err(ResolveError::NxDomain)
        );
        assert_eq!(
            parse_a_response(&resp(7, 2, &[]), 7),
            Err(ResolveError::ServerFailure(2))
        );
        assert_eq!(
            parse_a_response(&resp(7, 0, &[]), 7),
            Err(ResolveError::NoARecord)
        );
        assert_eq!(
            parse_a_response(&resp(7, 0, &[(28, &[0; 16])]), 7),
            Err(ResolveError::NoARecord)
        ); // AAAA only
        assert_eq!(
            parse_a_response(&resp(7, 0, &[(1, &[1, 2, 3, 4])]), 8),
            Err(ResolveError::Malformed)
        ); // id mismatch
        let mut q = resp(7, 0, &[(1, &[1, 2, 3, 4])]);
        q[2] &= 0x7F; // QR cleared: a query, not a response
        assert_eq!(parse_a_response(&q, 7), Err(ResolveError::Malformed));
    }

    #[test]
    fn never_panics_on_truncated_or_mutated_input() {
        let good = resp(
            9,
            0,
            &[(5, b"\x03www\x07example\x03com\x00"), (1, &[9, 9, 9, 9])],
        );
        for n in 0..good.len() {
            let _ = parse_a_response(&good[..n], 9);
        }
        let mut seed = 0x1234_5678u32;
        for _ in 0..20000 {
            let mut m = good.clone();
            for _ in 0..3 {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let i = (seed >> 8) as usize % m.len();
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                m[i] = (seed >> 16) as u8;
            }
            let _ = parse_a_response(&m, 9);
        }
        // a compression pointer that points at itself must not loop (we never follow pointers)
        let mut loopy = resp(9, 0, &[]);
        loopy.truncate(12);
        loopy[5] = 1;
        loopy.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        let _ = parse_a_response(&loopy, 9);
    }

    async fn fake_proxy(reply: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = s.recv_from(&mut b).await {
                if let Some(r) = reply(&b[..n]) {
                    let _ = s.send_to(&r, from).await;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn end_to_end_against_a_fake_proxy() {
        let id_of = |q: &[u8]| u16::from_be_bytes([q[0], q[1]]);
        let ok = fake_proxy(move |q| Some(resp(id_of(q), 0, &[(1, &[104, 20, 23, 154])]))).await;
        assert_eq!(
            resolve_a_via(ok, "example.com", Duration::from_secs(1), 1).await,
            Ok(Ipv4Addr::new(104, 20, 23, 154))
        );
        let nx = fake_proxy(move |q| Some(resp(id_of(q), 3, &[]))).await;
        assert_eq!(
            resolve_a_via(nx, "nope.invalid", Duration::from_secs(1), 1).await,
            Err(ResolveError::NxDomain)
        );
        // wrong id first, then correct: the first (spoofed) answer is ignored and the client asks again
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flaky = fake_proxy(move |q| {
            let k = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(resp(
                if k == 0 {
                    id_of(q).wrapping_add(1)
                } else {
                    id_of(q)
                },
                0,
                &[(1, &[1, 2, 3, 4])],
            ))
        })
        .await;
        assert_eq!(
            resolve_a_via(flaky, "example.com", Duration::from_secs(1), 2).await,
            Ok(Ipv4Addr::new(1, 2, 3, 4))
        );
        let silent = fake_proxy(|_| None).await;
        assert_eq!(
            resolve_a_via(silent, "example.com", Duration::from_millis(150), 2).await,
            Err(ResolveError::Timeout)
        );
    }
}
