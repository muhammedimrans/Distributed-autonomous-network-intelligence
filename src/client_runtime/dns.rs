//! DNS over HTTPS proxy — listens on UDP 127.0.0.1:5354 (and relays :53 on Windows).
#![allow(clippy::unnecessary_map_or)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;

pub const DNS_PROXY_ADDR: &str = "127.0.0.1:5354";
const DNS_MAX_PACKET: usize = 1232;
const DNS_MESSAGE: &str = "application/dns-message";
/// A round trip through the circuit is most of a second, and a new TLS
/// connection needs three.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
/// API-02: Maximum concurrent in-flight DoH requests.
/// This limits the proxy to 2 simultaneous upstream DoH queries,
/// preventing abuse of the DoH proxy as an open resolver amplifier.
const MAX_INFLIGHT: usize = 20;

fn doh_urls_from_config() -> Vec<String> {
    let cfg = crate::config::ZeroConfig::load();
    if cfg.doh_servers.is_empty() {
        vec![
            "https://cloudflare-dns.com/dns-query".into(),
            "https://dns.google/dns-query".into(),
            "https://dns.quad9.net/dns-query".into(),
        ]
    } else {
        cfg.doh_servers
    }
}

struct CacheEntry {
    response: Vec<u8>,
    expires: Instant,
}

type DnsCache = Arc<Mutex<HashMap<Vec<u8>, CacheEntry>>>;

pub async fn run_dns_proxy(cancel: CancellationToken) {
    let sock = match UdpSocket::bind(DNS_PROXY_ADDR).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("[dns] Failed to bind {}: {}", DNS_PROXY_ADDR, e);
            return;
        }
    };

    eprintln!("[dns] DoH proxy listening on {}", DNS_PROXY_ADDR);

    let cache: DnsCache = Arc::new(Mutex::new(HashMap::new()));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .resolve("cloudflare-dns.com", "1.1.1.1:443".parse().unwrap())
        .resolve("dns.google", "8.8.8.8:443".parse().unwrap())
        .resolve("dns.quad9.net", "9.9.9.9:443".parse().unwrap())
        .build()
        .unwrap_or_default();
    let client = Arc::new(client);
    let doh_urls = Arc::new(doh_urls_from_config());
    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT));

    let mut buf = vec![0u8; DNS_MAX_PACKET];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                eprintln!("[dns] Proxy shutting down");
                break;
            }
            result = sock.recv_from(&mut buf) => {
                let (len, src) = match result {
                    Ok(r)  => r,
                    Err(e) => { eprintln!("[dns] recv error: {}", e); continue; }
                };
                if len == 0 { continue; }
                let query = buf[..len].to_vec();
                let sock2   = sock.clone();
                let cache2  = cache.clone();
                let client2 = client.clone();
                let urls2   = doh_urls.clone();
                let sem     = inflight.clone();
                tokio::spawn(async move {
                    let _permit = match sem.acquire().await {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    handle_query(query, src, sock2, cache2, client2, urls2).await;
                });
            }
        }
    }
}

pub async fn run_dns_port53_relay(cancel: CancellationToken) {
    let listener = match UdpSocket::bind("127.0.0.1:53").await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!(
                "[dns-bridge] cannot bind 127.0.0.1:53: {} — run as Administrator or free port 53",
                e
            );
            return;
        }
    };
    eprintln!(
        "[dns-bridge] listening on 127.0.0.1:53, forwarding to {}",
        DNS_PROXY_ADDR
    );

    let proxy: SocketAddr = DNS_PROXY_ADDR.parse().unwrap();
    let mut buf = vec![0u8; DNS_MAX_PACKET];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            result = listener.recv_from(&mut buf) => {
                let (n, src) = match result {
                    Ok(r) => r,
                    Err(e) => {
                        #[cfg(target_os = "windows")]
                        if e.raw_os_error() == Some(10054) {
                            continue;
                        }
                        eprintln!("[dns-bridge] recv error: {}", e);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                };
                let query = buf[..n].to_vec();
                let sock  = listener.clone();
                tokio::spawn(async move {
                    let fwd = match UdpSocket::bind("127.0.0.1:0").await {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    if fwd.send_to(&query, proxy).await.is_err() { return; }
                    let mut rbuf = vec![0u8; DNS_MAX_PACKET];
                    match tokio::time::timeout(
                        Duration::from_secs(5),
                        fwd.recv(&mut rbuf),
                    ).await {
                        Ok(Ok(rn)) => { let _ = sock.send_to(&rbuf[..rn], src).await; }
                        _ => {
                            let _ = send_servfail(&sock, &query, src).await;
                        }
                    }
                });
            }
        }
    }
    eprintln!("[dns-bridge] stopped");
}

async fn send_servfail(sock: &UdpSocket, query: &[u8], src: SocketAddr) -> std::io::Result<()> {
    if query.len() < 12 {
        return Ok(());
    }
    let resp = vec![
        query[0], query[1], 0x81, 0x02, // QR=1, RCODE=SERVFAIL
        0, 0, 0, 0, 0, 0, 0, 0,
    ];
    sock.send_to(&resp, src).await.map(|_| ())
}

pub fn is_zero_domain(qname: &str) -> bool {
    qname == "zero" || qname.ends_with(".zero")
}

/// Parse DNS query name starting at byte 12.
/// Returns (name, offset_after_root_label) or None.
pub fn parse_query_name(msg: &[u8]) -> Option<(String, usize)> {
    if msg.len() < 13 {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        if pos >= msg.len() {
            return None;
        }
        let len = msg[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        // No compression support (query messages don't use compression)
        if len & 0xc0 == 0xc0 {
            // Pointer — skip 2 bytes
            pos += 2;
            break;
        }
        pos += 1;
        if pos + len > msg.len() {
            return None;
        }
        let label = std::str::from_utf8(&msg[pos..pos + len]).ok()?;
        labels.push(label.to_string());
        pos += len;
    }
    let name = labels.join(".").to_lowercase();
    Some((name, pos))
}

/// Build an NXDOMAIN (RCODE=3) response.
pub fn build_nxdomain(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return vec![0, 0, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0];
    }
    // Find end of question section
    let question_section = if let Some((_, name_end)) = parse_query_name(query) {
        let end = (name_end + 4).min(query.len());
        query[12..end].to_vec()
    } else {
        vec![]
    };

    let mut resp = vec![
        // ID
        query[0],
        query[1],
        // Flags: QR=1, RA=1, RCODE=3 (NXDOMAIN)
        0x80 | (query[2] & 0x01),
        0x83,
    ];
    // QDCOUNT=1 (if we have a question), ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    if !question_section.is_empty() {
        resp.extend_from_slice(&1u16.to_be_bytes());
    } else {
        resp.extend_from_slice(&0u16.to_be_bytes());
    }
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Echo question section
    resp.extend_from_slice(&question_section);
    resp
}

async fn handle_query(
    query: Vec<u8>,
    src: SocketAddr,
    sock: Arc<UdpSocket>,
    cache: DnsCache,
    client: Arc<reqwest::Client>,
    doh_urls: Arc<Vec<String>>,
) {
    // `.zero` names are private to this network and have no resolver yet
    // (hidden services are reached with `zero hs-connect`). Answer NXDOMAIN
    // here: such a name must never be sent to a public DoH server.
    if let Some((qname, _)) = parse_query_name(&query) {
        if is_zero_domain(&qname) {
            let _ = sock.send_to(&build_nxdomain(&query), src).await;
            return;
        }
    }

    let cache_key = if query.len() > 2 {
        query[2..].to_vec()
    } else {
        query.clone()
    };

    {
        let mut map = cache.lock().await;
        if let Some(entry) = map.get(&cache_key) {
            if entry.expires > Instant::now() {
                let mut resp = entry.response.clone();
                if resp.len() >= 2 && query.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                let _ = sock.send_to(&resp, src).await;
                return;
            }
            map.remove(&cache_key);
        }
    }

    // One resolver sees the name, not all of them; the next is asked only when
    // one fails.
    let mut answer = None;
    for url in doh_urls.iter() {
        match tokio::time::timeout(ATTEMPT_TIMEOUT, ask(&client, url, &query)).await {
            Ok(Ok(bytes)) => {
                answer = Some(bytes);
                break;
            }
            // The resolver and the reason, never the name.
            Ok(Err(why)) => eprintln!("[dns] no answer from {url}: {why}"),
            Err(_) => eprintln!("[dns] no answer from {url}: timed out"),
        }
    }
    let Some(resp_bytes) = answer else {
        let _ = send_servfail(&sock, &query, src).await;
        return;
    };

    let ttl_secs = extract_min_ttl(&resp_bytes).clamp(30, 300);

    {
        let mut map = cache.lock().await;
        map.insert(
            cache_key,
            CacheEntry {
                response: resp_bytes.clone(),
                expires: Instant::now() + Duration::from_secs(ttl_secs as u64),
            },
        );
    }

    let mut resp = resp_bytes;
    if resp.len() >= 2 && query.len() >= 2 {
        resp[0] = query[0];
        resp[1] = query[1];
    }

    let _ = sock.send_to(&resp, src).await;
}

/// Send `query` to the DNS-over-HTTPS resolver at `url` (RFC 8484).
async fn ask(client: &reqwest::Client, url: &str, query: &[u8]) -> Result<Vec<u8>, String> {
    let mut body = query.to_vec();
    if let Some(id) = body.get_mut(..2) {
        id.fill(0);
    }
    let response = client
        .post(url)
        .header("Content-Type", DNS_MESSAGE)
        .header("Accept", DNS_MESSAGE)
        .body(body)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    // An error page has a body too, and must not pass for an answer.
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !answers(query, &bytes) {
        return Err("the reply does not answer the question".into());
    }
    Ok(bytes.to_vec())
}

/// Whether `response` is a DNS response that repeats the question of `query`.
fn answers(query: &[u8], response: &[u8]) -> bool {
    const RESPONSE: u8 = 0x80;
    if !response.get(2).is_some_and(|flags| flags & RESPONSE != 0) {
        return false;
    }
    let Some((name, _)) = parse_query_name(query) else {
        return false;
    };
    parse_query_name(response).is_some_and(|(n, _)| n.eq_ignore_ascii_case(&name))
}

fn extract_min_ttl(resp: &[u8]) -> u32 {
    if resp.len() < 12 {
        return 60;
    }

    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;

    if ancount == 0 {
        return 60;
    }

    let mut pos = 12;

    for _ in 0..qdcount {
        while pos < resp.len() {
            let len = resp[pos] as usize;
            if len == 0 {
                pos += 1;
                break;
            }
            if len & 0xc0 == 0xc0 {
                pos += 2;
                break;
            }
            pos += len + 1;
        }
        pos += 4;
    }

    while pos < resp.len() {
        let len = resp[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            pos += 2;
            break;
        }
        pos += len + 1;
    }

    if pos + 8 > resp.len() {
        return 60;
    }
    pos += 4;
    u32::from_be_bytes([resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn message(flags: u8, name: &[&str]) -> Vec<u8> {
        let mut m = vec![7, 7, flags, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.extend_from_slice(&[0, 0, 1, 0, 1]);
        m
    }

    /// Answers one request with `status` and `body`, over plain HTTP.
    async fn resolver(status: &str, body: Vec<u8>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/dns-query", listener.local_addr().unwrap());
        let head = format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.read(&mut [0; 2048]).await;
            let _ = s.write_all(&[head.as_bytes(), &body].concat()).await;
        });
        url
    }

    /// 25 December testnet: an error page was handed on as the answer, and cached.
    #[tokio::test]
    async fn only_a_real_answer_counts() {
        let client = reqwest::Client::new();
        let query = message(1, &["example", "com"]);
        let good = message(0x81, &["Example", "com"]);
        let page = b"<html>too many requests, try again later</html>".to_vec();
        for (status, body, accepted) in [
            ("200 OK", good.clone(), true),
            ("429 Too Many Requests", page.clone(), false),
            ("200 OK", page, false),
            ("503 Service Unavailable", good, false),
            ("200 OK", message(0x81, &["other", "com"]), false),
            ("200 OK", query.clone(), false),
        ] {
            let url = resolver(status, body).await;
            assert_eq!(
                ask(&client, &url, &query).await.is_ok(),
                accepted,
                "{status}"
            );
        }
    }
}
