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
/// Most questions under way at one time. They share one HTTP/2 connection, and
/// one web page can ask for dozens of names at once.
const MAX_INFLIGHT: usize = 64;
/// Most answers that are kept.
const MAX_CACHED: usize = 4096;
/// The question for the root's name servers. It opens the connection to the
/// resolver before the first real question needs it.
const WARM_UP: [u8; 17] = [0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1];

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
    /// From here on the next use also asks again, so that a name in regular use
    /// never makes anybody wait. Moves on when that has been done.
    renew: Instant,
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
    // A new connection costs two round trips before the first answer, so one
    // is kept, and HTTP/2 carries all questions over it side by side.
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        // A proxy from the environment would see the names, outside the tunnel.
        .no_proxy()
        .pool_idle_timeout(None)
        .http2_keep_alive_interval(Duration::from_secs(45))
        .http2_keep_alive_timeout(Duration::from_secs(10))
        .http2_keep_alive_while_idle(true)
        .resolve("cloudflare-dns.com", "1.1.1.1:443".parse().unwrap())
        .resolve("dns.google", "8.8.8.8:443".parse().unwrap())
        .resolve("dns.quad9.net", "9.9.9.9:443".parse().unwrap())
        .build()
        .unwrap_or_default();
    let client = Arc::new(client);
    let doh_urls = Arc::new(doh_urls_from_config());
    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT));
    {
        let (client, urls) = (client.clone(), doh_urls.clone());
        tokio::spawn(async move { ask_in_turn(&client, &urls, &WARM_UP).await });
    }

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

    let now = Instant::now();
    let known = cache.lock().await.get_mut(&cache_key).and_then(|entry| {
        (entry.expires > now).then(|| {
            let renew = entry.renew <= now;
            if renew {
                entry.renew = entry.expires;
            }
            (entry.response.clone(), renew)
        })
    });
    if let Some((response, renew)) = known {
        let _ = sock.send_to(&with_id_of(&query, response), src).await;
        if !renew {
            return;
        }
        if let Some(response) = ask_in_turn(&client, &doh_urls, &query).await {
            keep(&cache, cache_key, response).await;
        }
        return;
    }
    let Some(response) = ask_in_turn(&client, &doh_urls, &query).await else {
        let _ = send_servfail(&sock, &query, src).await;
        return;
    };
    keep(&cache, cache_key, response.clone()).await;
    let _ = sock.send_to(&with_id_of(&query, response), src).await;
}

fn with_id_of(query: &[u8], mut response: Vec<u8>) -> Vec<u8> {
    if let (Some(to), Some(from)) = (response.get_mut(..2), query.get(..2)) {
        to.copy_from_slice(from);
    }
    response
}

async fn keep(cache: &DnsCache, key: Vec<u8>, response: Vec<u8>) {
    let ttl = Duration::from_secs(extract_min_ttl(&response).clamp(30, 300).into());
    let now = Instant::now();
    let mut map = cache.lock().await;
    if map.len() >= MAX_CACHED {
        map.retain(|_, entry| entry.expires > now);
    }
    if map.len() >= MAX_CACHED {
        map.clear();
    }
    let entry = CacheEntry {
        response,
        expires: now + ttl,
        renew: now + ttl / 2,
    };
    map.insert(key, entry);
}

/// One resolver sees the name, not all of them; the next is asked only when one
/// fails.
async fn ask_in_turn(client: &reqwest::Client, urls: &[String], query: &[u8]) -> Option<Vec<u8>> {
    for url in urls {
        match tokio::time::timeout(ATTEMPT_TIMEOUT, ask(client, url, query)).await {
            Ok(Ok(response)) => return Some(response),
            // The resolver and the reason, never the name.
            Ok(Err(why)) => eprintln!("[dns] no answer from {url}: {why}"),
            Err(_) => eprintln!("[dns] no answer from {url}: timed out"),
        }
    }
    None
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

    /// A name in use is asked for again before its answer runs out, and only once.
    #[tokio::test]
    async fn a_name_in_use_is_renewed_in_time() {
        let query = message(1, &["example", "com"]);
        let mut old = message(0x81, &["example", "com"]);
        let mut new = old.clone();
        (old[3], new[3]) = (1, 2);
        let cache: DnsCache = Arc::default();
        let key = query[2..].to_vec();
        keep(&cache, key.clone(), old.clone()).await;
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let program = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let src = program.local_addr().unwrap();
        // The resolver answers one question and is gone.
        let urls = Arc::new(vec![resolver("200 OK", new.clone()).await]);
        let client = Arc::new(reqwest::Client::new());
        let question = || {
            let (query, sock, cache) = (query.clone(), sock.clone(), cache.clone());
            handle_query(query, src, sock, cache, client.clone(), urls.clone())
        };
        let mut buffer = [0; 512];
        question().await;
        let (n, _) = program.recv_from(&mut buffer).await.unwrap();
        assert_eq!(buffer[..n], old, "fresh");
        assert_eq!(cache.lock().await[&key].response, old, "nobody was asked");
        cache.lock().await.get_mut(&key).unwrap().renew = Instant::now();
        question().await;
        let (n, _) = program.recv_from(&mut buffer).await.unwrap();
        assert_eq!(buffer[..n], old, "the answer does not wait");
        let cached = cache.lock().await;
        assert_eq!(cached[&key].response, new);
        assert!(cached[&key].renew > Instant::now());
    }

    #[test]
    fn the_warm_up_is_a_question() {
        assert_eq!(
            parse_query_name(&WARM_UP).map(|(name, _)| name),
            Some("".into())
        );
    }
}
