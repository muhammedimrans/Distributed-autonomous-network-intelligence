//! Full-tunnel TCP proxy — userspace SYN/SYN-ACK for IPv4 and IPv6 over ZERO_PROXY.
#![allow(clippy::too_many_arguments)]
#![allow(clippy::type_complexity)]

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub async fn run_tun_stack(
    mut pkt_rx: mpsc::Receiver<Vec<u8>>,
    inject_tx: mpsc::Sender<Vec<u8>>,
    exit_proxy: SocketAddr,
    cancel: tokio_util::sync::CancellationToken,
) {
    println!("[tun_stack] started — proxying TCP via {}", exit_proxy);

    let mut conns4: HashMap<(u32, u16, u32, u16), mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut conns6: HashMap<([u8; 16], u16, [u8; 16], u16), mpsc::Sender<Vec<u8>>> = HashMap::new();

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                println!("[tun_stack] stopped");
                break;
            }
            pkt = pkt_rx.recv() => {
                let pkt = match pkt { Some(p) => p, None => break };
                if crate::ip_pkt::is_ipv4(&pkt) {
                    process_tcp_v4(
                        &pkt, &mut conns4, inject_tx.clone(), exit_proxy,
                    ).await;
                } else if crate::ip_pkt::is_ipv6(&pkt) {
                    process_tcp_v6(
                        &pkt, &mut conns6, inject_tx.clone(), exit_proxy,
                    ).await;
                }
            }
        }
        conns4.retain(|_, tx| !tx.is_closed());
        conns6.retain(|_, tx| !tx.is_closed());
    }
}

async fn process_tcp_v4(
    pkt: &[u8],
    conns: &mut HashMap<(u32, u16, u32, u16), mpsc::Sender<Vec<u8>>>,
    inject_tx: mpsc::Sender<Vec<u8>>,
    exit_proxy: SocketAddr,
) {
    if crate::ip_pkt::ip_protocol(pkt) != 6 {
        return;
    }
    let ihl = crate::ip_pkt::ipv4_header_len(pkt);
    if pkt.len() < ihl + 20 {
        return;
    }
    let src_ip = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
    let dst_ip = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let flags = pkt[ihl + 13];
    let is_syn = flags & 0x02 != 0;
    let is_fin = flags & 0x01 != 0;
    let is_rst = flags & 0x04 != 0;
    let tcp_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
    let payload = if pkt.len() > ihl + tcp_off {
        pkt[ihl + tcp_off..].to_vec()
    } else {
        vec![]
    };
    let key = (src_ip, src_port, dst_ip, dst_port);
    if is_rst || is_fin {
        conns.remove(&key);
        return;
    }
    if is_syn && !conns.contains_key(&key) {
        let client_isn =
            u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(64);
        conns.insert(key, data_tx);
        let dst_addr = Ipv4Addr::from(dst_ip);
        let src_addr = Ipv4Addr::from(src_ip);
        let inject = inject_tx.clone();
        let exit = exit_proxy;
        tokio::spawn(async move {
            let _ = proxy_conn_v4(
                src_addr, src_port, dst_addr, dst_port, client_isn, data_rx, inject, exit,
            )
            .await;
        });
    } else if !payload.is_empty() {
        if let Some(tx) = conns.get(&key) {
            let _ = tx.send(payload).await;
        }
    }
}

async fn process_tcp_v6(
    pkt: &[u8],
    conns: &mut HashMap<([u8; 16], u16, [u8; 16], u16), mpsc::Sender<Vec<u8>>>,
    inject_tx: mpsc::Sender<Vec<u8>>,
    exit_proxy: SocketAddr,
) {
    if crate::ip_pkt::ip_protocol(pkt) != 6 {
        return;
    }
    let off = 40;
    if pkt.len() < off + 20 {
        return;
    }
    let mut src_ip = [0u8; 16];
    let mut dst_ip = [0u8; 16];
    src_ip.copy_from_slice(&pkt[8..24]);
    dst_ip.copy_from_slice(&pkt[24..40]);
    let src_port = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let dst_port = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
    let flags = pkt[off + 13];
    let is_syn = flags & 0x02 != 0;
    let is_fin = flags & 0x01 != 0;
    let is_rst = flags & 0x04 != 0;
    let tcp_off = ((pkt[off + 12] >> 4) as usize) * 4;
    let payload = if pkt.len() > off + tcp_off {
        pkt[off + tcp_off..].to_vec()
    } else {
        vec![]
    };
    let key = (src_ip, src_port, dst_ip, dst_port);
    if is_rst || is_fin {
        conns.remove(&key);
        return;
    }
    if is_syn && !conns.contains_key(&key) {
        let client_isn =
            u32::from_be_bytes([pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]]);
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(64);
        conns.insert(key, data_tx);
        let dst_addr = Ipv6Addr::from(dst_ip);
        let src_addr = Ipv6Addr::from(src_ip);
        let inject = inject_tx.clone();
        let exit = exit_proxy;
        tokio::spawn(async move {
            let _ = proxy_conn_v6(
                src_addr, src_port, dst_addr, dst_port, client_isn, data_rx, inject, exit,
            )
            .await;
        });
    } else if !payload.is_empty() {
        if let Some(tx) = conns.get(&key) {
            let _ = tx.send(payload).await;
        }
    }
}

async fn proxy_conn_v4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    client_isn: u32,
    mut data_rx: mpsc::Receiver<Vec<u8>>,
    inject_tx: mpsc::Sender<Vec<u8>>,
    exit_proxy: SocketAddr,
) -> Result<(), String> {
    let mut exit = connect_exit(exit_proxy).await?;
    let req = format!("ZERO_PROXY {} {}\r\n", dst_ip, dst_port);
    exit.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut resp = [0u8; 16];
    let n = tokio::time::timeout(std::time::Duration::from_secs(10), exit.read(&mut resp))
        .await
        .map_err(|_| "resp timeout")?
        .map_err(|e| e.to_string())?;

    if !String::from_utf8_lossy(&resp[..n]).starts_with("OK") {
        return Err("exit refused".into());
    }

    println!(
        "[tun_stack] tunnel open {}:{} -> {}:{}",
        src_ip, src_port, dst_ip, dst_port
    );

    // Our initial sequence number (random-ish)
    let our_isn: u32 = rand::random();
    // SYN-ACK: ack = client_isn + 1, seq = our_isn
    if let Some(pkt) = make_synack(
        dst_ip,
        dst_port,
        src_ip,
        src_port,
        our_isn,
        client_isn.wrapping_add(1),
    ) {
        let _ = inject_tx.send(pkt).await;
        println!(
            "[tun_stack] SYN-ACK sent: seq={} ack={}",
            our_isn,
            client_isn.wrapping_add(1)
        );
    }

    let (mut er, mut ew) = exit.into_split();

    // client_seq: bytes Windows has sent that we have accepted (our ACK toward Windows).
    // server_seq: bytes we have sent toward Windows (our SEQ toward Windows).
    let client_seq = Arc::new(AtomicU32::new(client_isn.wrapping_add(1)));
    let server_seq = Arc::new(AtomicU32::new(our_isn.wrapping_add(1)));

    let client_seq_w = client_seq.clone();
    let server_seq_w = server_seq.clone();
    let inject_ack = inject_tx.clone();

    // Client data → exit.
    // Order: advance client_seq → emit pure ACK → write to exit.
    // Advancing first ensures the ACK number Windows sees equals client_seq
    // after this segment, preventing retransmits regardless of exit latency.
    let write_task = tokio::spawn(async move {
        while let Some(data) = data_rx.recv().await {
            let new_ack = client_seq_w
                .fetch_add(data.len() as u32, Ordering::Relaxed)
                .wrapping_add(data.len() as u32);
            let seq_now = server_seq_w.load(Ordering::Relaxed);
            if let Some(ack_pkt) = make_ack(dst_ip, dst_port, src_ip, src_port, seq_now, new_ack) {
                let _ = inject_ack.send(ack_pkt).await;
            }
            if ew.write_all(&data).await.is_err() {
                break;
            }
        }
    });

    // Exit data → TUN (inject as raw TCP data packets)
    let inject = inject_tx.clone();
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        let mut seq: u32 = our_isn.wrapping_add(1);
        loop {
            match tokio::time::timeout(std::time::Duration::from_secs(300), er.read(&mut buf)).await
            {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    let ack_num = client_seq.load(Ordering::Relaxed);
                    if let Some(pkt) =
                        make_data_pkt(dst_ip, dst_port, src_ip, src_port, &buf[..n], seq, ack_num)
                    {
                        seq = seq.wrapping_add(n as u32);
                        server_seq.store(seq, Ordering::Relaxed);
                        let _ = inject.send(pkt).await;
                    }
                }
                Ok(Err(_)) => break,
            }
        }
        // Send FIN with the current ACK so Windows sees a well-formed FIN+ACK
        let ack_num = client_seq.load(Ordering::Relaxed);
        if let Some(fin) = make_fin(dst_ip, dst_port, src_ip, src_port, seq, ack_num) {
            let _ = inject.send(fin).await;
        }
        println!("[tun_stack] tunnel closed {}:{}", dst_ip, dst_port);
    });

    let _ = tokio::join!(write_task, read_task);
    Ok(())
}

async fn proxy_conn_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    client_isn: u32,
    mut data_rx: mpsc::Receiver<Vec<u8>>,
    inject_tx: mpsc::Sender<Vec<u8>>,
    exit_proxy: SocketAddr,
) -> Result<(), String> {
    let mut exit = connect_exit(exit_proxy).await?;
    let req = format!("ZERO_PROXY [{}] {}\r\n", dst_ip, dst_port);
    exit.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut resp = [0u8; 16];
    let n = tokio::time::timeout(std::time::Duration::from_secs(10), exit.read(&mut resp))
        .await
        .map_err(|_| "resp timeout")?
        .map_err(|e| e.to_string())?;

    if !String::from_utf8_lossy(&resp[..n]).starts_with("OK") {
        return Err("exit refused".into());
    }

    let our_isn: u32 = rand::random();
    if let Some(pkt) = make_synack_v6(
        dst_ip,
        dst_port,
        src_ip,
        src_port,
        our_isn,
        client_isn.wrapping_add(1),
    ) {
        let _ = inject_tx.send(pkt).await;
    }

    let (mut er, mut ew) = exit.into_split();

    let client_seq = Arc::new(AtomicU32::new(client_isn.wrapping_add(1)));
    let server_seq = Arc::new(AtomicU32::new(our_isn.wrapping_add(1)));

    let client_seq_w = client_seq.clone();
    let server_seq_w = server_seq.clone();
    let inject_ack = inject_tx.clone();

    let write_task = tokio::spawn(async move {
        while let Some(data) = data_rx.recv().await {
            let new_ack = client_seq_w
                .fetch_add(data.len() as u32, Ordering::Relaxed)
                .wrapping_add(data.len() as u32);
            let seq_now = server_seq_w.load(Ordering::Relaxed);
            if let Some(ack_pkt) = make_ack_v6(dst_ip, dst_port, src_ip, src_port, seq_now, new_ack)
            {
                let _ = inject_ack.send(ack_pkt).await;
            }
            if ew.write_all(&data).await.is_err() {
                break;
            }
        }
    });

    let inject = inject_tx.clone();
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        let mut seq: u32 = our_isn.wrapping_add(1);
        loop {
            match tokio::time::timeout(std::time::Duration::from_secs(300), er.read(&mut buf)).await
            {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    let ack_num = client_seq.load(Ordering::Relaxed);
                    if let Some(pkt) = make_data_pkt_v6(
                        dst_ip,
                        dst_port,
                        src_ip,
                        src_port,
                        &buf[..n],
                        seq,
                        ack_num,
                    ) {
                        seq = seq.wrapping_add(n as u32);
                        server_seq.store(seq, Ordering::Relaxed);
                        let _ = inject.send(pkt).await;
                    }
                }
                Ok(Err(_)) => break,
            }
        }
        let ack_num = client_seq.load(Ordering::Relaxed);
        if let Some(fin) = make_fin_v6(dst_ip, dst_port, src_ip, src_port, seq, ack_num) {
            let _ = inject.send(fin).await;
        }
    });

    let _ = tokio::join!(write_task, read_task);
    Ok(())
}

async fn connect_exit(exit_proxy: SocketAddr) -> Result<TcpStream, String> {
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect(exit_proxy),
    )
    .await
    {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(format!("exit connect: {}", e)),
        Err(_) => Err("exit connect timeout".into()),
    }
}

// Build a SYN-ACK packet
fn make_synack(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
) -> Option<Vec<u8>> {
    let mut pkt = vec![0u8; 40];
    fill_ip(&mut pkt, src_ip, dst_ip, 40);
    fill_tcp_header(&mut pkt, src_port, dst_port, seq, ack, 0x12); // SYN-ACK
    fix_checksums(&mut pkt);
    Some(pkt)
}

// Build a data packet with PSH+ACK
fn make_data_pkt(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    data: &[u8],
    seq: u32,
    ack: u32,
) -> Option<Vec<u8>> {
    let total = 40 + data.len();
    let mut pkt = vec![0u8; total];
    fill_ip(&mut pkt, src_ip, dst_ip, total);
    fill_tcp_header(&mut pkt, src_port, dst_port, seq, ack, 0x18); // PSH+ACK
    pkt[40..].copy_from_slice(data);
    fix_checksums(&mut pkt);
    Some(pkt)
}

// Build a FIN+ACK packet
fn make_fin(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
) -> Option<Vec<u8>> {
    let mut pkt = vec![0u8; 40];
    fill_ip(&mut pkt, src_ip, dst_ip, 40);
    fill_tcp_header(&mut pkt, src_port, dst_port, seq, ack, 0x11); // FIN+ACK
    fix_checksums(&mut pkt);
    Some(pkt)
}

// Build a pure ACK packet (no data, PSH=0)
fn make_ack(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
) -> Option<Vec<u8>> {
    let mut pkt = vec![0u8; 40];
    fill_ip(&mut pkt, src_ip, dst_ip, 40);
    fill_tcp_header(&mut pkt, src_port, dst_port, seq, ack, 0x10); // ACK
    fix_checksums(&mut pkt);
    Some(pkt)
}

fn fill_ip(pkt: &mut [u8], src: Ipv4Addr, dst: Ipv4Addr, total: usize) {
    pkt[0] = 0x45;
    pkt[2] = (total >> 8) as u8;
    pkt[3] = (total & 0xff) as u8;
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
}

fn fill_tcp_header(pkt: &mut [u8], src_port: u16, dst_port: u16, seq: u32, ack: u32, flags: u8) {
    pkt[20] = (src_port >> 8) as u8;
    pkt[21] = (src_port & 0xff) as u8;
    pkt[22] = (dst_port >> 8) as u8;
    pkt[23] = (dst_port & 0xff) as u8;
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5
    pkt[33] = flags;
    pkt[34] = 0xff;
    pkt[35] = 0xff;
}

fn fix_checksums(pkt: &mut [u8]) {
    // IP checksum
    let ip_ck = internet_checksum(&pkt[..20]);
    pkt[10] = (ip_ck >> 8) as u8;
    pkt[11] = (ip_ck & 0xff) as u8;
    // TCP checksum
    let tcp_ck = tcp_checksum(pkt, 20);
    pkt[36] = (tcp_ck >> 8) as u8;
    pkt[37] = (tcp_ck & 0xff) as u8;
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_checksum(pkt: &[u8], ihl: usize) -> u16 {
    let tcp_len = (pkt.len() - ihl) as u16;
    let mut pseudo = Vec::with_capacity(12 + tcp_len as usize);
    pseudo.extend_from_slice(&pkt[12..16]);
    pseudo.extend_from_slice(&pkt[16..20]);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&tcp_len.to_be_bytes());
    pseudo.extend_from_slice(&pkt[ihl..]);
    internet_checksum(&pseudo)
}

fn make_synack_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
) -> Option<Vec<u8>> {
    let mut pkt = vec![0u8; 60];
    fill_ip_v6(&mut pkt, src_ip, dst_ip, 60, 6);
    fill_tcp_header_at(&mut pkt, 40, src_port, dst_port, seq, ack, 0x12);
    fix_checksums_v6(&mut pkt, 40);
    Some(pkt)
}

fn make_data_pkt_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    data: &[u8],
    seq: u32,
    ack: u32,
) -> Option<Vec<u8>> {
    let total = 60 + data.len();
    let mut pkt = vec![0u8; total];
    fill_ip_v6(&mut pkt, src_ip, dst_ip, total, 6);
    fill_tcp_header_at(&mut pkt, 40, src_port, dst_port, seq, ack, 0x18);
    pkt[60..].copy_from_slice(data);
    fix_checksums_v6(&mut pkt, 40);
    Some(pkt)
}

fn make_fin_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
) -> Option<Vec<u8>> {
    let mut pkt = vec![0u8; 60];
    fill_ip_v6(&mut pkt, src_ip, dst_ip, 60, 6);
    fill_tcp_header_at(&mut pkt, 40, src_port, dst_port, seq, ack, 0x11);
    fix_checksums_v6(&mut pkt, 40);
    Some(pkt)
}

fn make_ack_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
) -> Option<Vec<u8>> {
    let mut pkt = vec![0u8; 60];
    fill_ip_v6(&mut pkt, src_ip, dst_ip, 60, 6);
    fill_tcp_header_at(&mut pkt, 40, src_port, dst_port, seq, ack, 0x10); // ACK
    fix_checksums_v6(&mut pkt, 40);
    Some(pkt)
}

fn fill_ip_v6(pkt: &mut [u8], src: Ipv6Addr, dst: Ipv6Addr, total: usize, proto: u8) {
    pkt[0] = 0x60;
    let plen = total - 40;
    pkt[4] = (plen >> 8) as u8;
    pkt[5] = (plen & 0xff) as u8;
    pkt[6] = proto;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
}

fn fill_tcp_header_at(
    pkt: &mut [u8],
    off: usize,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) {
    pkt[off] = (src_port >> 8) as u8;
    pkt[off + 1] = (src_port & 0xff) as u8;
    pkt[off + 2] = (dst_port >> 8) as u8;
    pkt[off + 3] = (dst_port & 0xff) as u8;
    pkt[off + 4..off + 8].copy_from_slice(&seq.to_be_bytes());
    pkt[off + 8..off + 12].copy_from_slice(&ack.to_be_bytes());
    pkt[off + 12] = 0x50;
    pkt[off + 13] = flags;
    pkt[off + 14] = 0xff;
    pkt[off + 15] = 0xff;
}

fn fix_checksums_v6(pkt: &mut [u8], off: usize) {
    let tcp_ck = tcp_checksum_v6(pkt, off);
    pkt[off + 16] = (tcp_ck >> 8) as u8;
    pkt[off + 17] = (tcp_ck & 0xff) as u8;
}

fn tcp_checksum_v6(pkt: &[u8], off: usize) -> u16 {
    let tcp_len = (pkt.len() - off) as u16;
    let mut pseudo = Vec::with_capacity(40 + (pkt.len() - off));
    pseudo.extend_from_slice(&pkt[8..24]);
    pseudo.extend_from_slice(&pkt[24..40]);
    pseudo.extend_from_slice(&tcp_len.to_be_bytes());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&pkt[off..]);
    internet_checksum(&pseudo)
}
