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

pub async fn run_dns_proxy(
    cancel: CancellationToken,
    dht: Option<std::sync::Arc<crate::dht::DhtNode>>,
) {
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
                let dht2    = dht.clone();
                tokio::spawn(async move {
                    let _permit = match sem.acquire().await {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    handle_query(query, src, sock2, cache2, client2, urls2, dht2).await;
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

async fn handle_zero_query(
    qname: &str,
    qtype: u16,
    query: &[u8],
    src: SocketAddr,
    sock: Arc<UdpSocket>,
    dht: std::sync::Arc<crate::dht::DhtNode>,
) {
    let key = crate::zero_dns::dht_key_for_domain(qname);
    let all_records = dht.iterative_find_value(key).await;

    // Filter by requested type (QTYPE 255 = ANY returns all)
    let matching: Vec<crate::zero_dns::ZeroDnsRecord> = if qtype == 255 {
        all_records
    } else {
        all_records
            .into_iter()
            .filter(|r| {
                crate::zero_dns::ZeroDnsType::from_dns_qtype(qtype)
                    .map_or(false, |t| t == r.record_type)
            })
            .collect()
    };

    let response = if matching.is_empty() {
        crate::zero_dns::build_nxdomain(query)
    } else {
        crate::zero_dns::build_dns_response(query, &matching)
            .unwrap_or_else(|| crate::zero_dns::build_nxdomain(query))
    };

    let _ = sock.send_to(&response, src).await;
}

async fn handle_query(
    query: Vec<u8>,
    src: SocketAddr,
    sock: Arc<UdpSocket>,
    cache: DnsCache,
    client: Arc<reqwest::Client>,
    doh_urls: Arc<Vec<String>>,
    dht: Option<std::sync::Arc<crate::dht::DhtNode>>,
) {
    // Route .zero domains to DHT
    if query.len() >= 12 {
        if let Some((qname, name_end)) = crate::zero_dns::parse_query_name(&query) {
            if crate::zero_dns::is_zero_domain(&qname) {
                if let Some(ref dht_node) = dht {
                    let qtype = crate::zero_dns::parse_query_type(&query, name_end).unwrap_or(1);
                    handle_zero_query(&qname, qtype, &query, src, sock, dht_node.clone()).await;
                    return;
                }
                // DHT not available — fall through to DoH (will SERVFAIL for .zero)
            }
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

    // Parallel DoH fan-out: race all providers simultaneously.
    // Each task sends its response bytes on the channel only on success (len >= 12).
    // Errors and short responses are logged inside the task as before.
    // The first valid response wins; remaining JoinHandles are aborted.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(doh_urls.len());

    let handles: Vec<tokio::task::JoinHandle<()>> = doh_urls
        .iter()
        .map(|url| {
            let url = url.clone();
            let client = client.clone();
            let body = query.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let result = client
                    .post(&url)
                    .header("Content-Type", "application/dns-message")
                    .header("Accept", "application/dns-message")
                    .body(body)
                    .send()
                    .await;
                match result {
                    Ok(r) => match r.bytes().await {
                        Ok(b) if b.len() >= 12 => {
                            let _ = tx.send(b.to_vec()).await;
                        }
                        Ok(b) => eprintln!(
                            "[dns] DoH short response from {}: {} bytes",
                            url,
                            b.len()
                        ),
                        Err(e) => eprintln!("[dns] DoH read failed ({}): {}", url, e),
                    },
                    Err(e) => eprintln!("[dns] DoH failed ({}): {}", url, e),
                }
            })
        })
        .collect();
    // Drop our sender copy so the channel closes when all tasks finish without success.
    drop(tx);

    let resp_bytes_opt = rx.recv().await;

    // Abort any providers still in-flight — winner has been decided.
    for h in handles {
        h.abort();
    }

    let resp_bytes = match resp_bytes_opt {
        Some(b) => b,
        None => {
            eprintln!("[dns] All DoH servers failed");
            let _ = send_servfail(&sock, &query, src).await;
            return;
        }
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
