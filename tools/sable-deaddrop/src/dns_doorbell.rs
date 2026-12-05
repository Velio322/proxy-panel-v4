use anyhow::{bail, Context, Result};
use rand::Rng;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{watch, RwLock};
use tracing::{debug, warn};

pub type DoorbellState = Arc<RwLock<HashMap<String, u64>>>;

/// Spawns a lightweight authoritative UDP DNS doorbell responder.
///
/// Responds to `TXT` queries matching `<nonce>.<session_id>.<domain>` (or `<session_id>.<domain>`)
/// with a `NOERROR` TXT record `"seq=<latest_downlink_seq>"` (`TTL=0`).
pub async fn spawn_doorbell_server(
    bind_addr: &str,
    domain: String,
    state: DoorbellState,
    mut shutdown: watch::Receiver<bool>,
) -> Result<SocketAddr> {
    let socket = UdpSocket::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind DNS doorbell UDP socket on {bind_addr}"))?;
    let local_addr = socket.local_addr()?;
    let domain_labels: Vec<String> = domain
        .trim_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                recv_res = socket.recv_from(&mut buf) => {
                    match recv_res {
                        Ok((n, peer)) => {
                            if let Some(resp) = handle_dns_packet(&buf[..n], &domain_labels, &state).await {
                                if let Err(e) = socket.send_to(&resp, peer).await {
                                    warn!("DNS doorbell send_to {peer} error: {e}");
                                }
                            }
                        }
                        Err(e) => {
                            warn!("DNS doorbell recv error: {e}");
                        }
                    }
                }
            }
        }
    });

    Ok(local_addr)
}

async fn handle_dns_packet(
    pkt: &[u8],
    domain_labels: &[String],
    state: &DoorbellState,
) -> Option<Vec<u8>> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = &pkt[0..2];
    let req_flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }

    let (labels, mut pos) = parse_qname(pkt, 12)?;
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let _qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    pos += 4;
    let question_section = &pkt[12..pos];

    let session_id = extract_session_from_labels(&labels, domain_labels);
    let seq = match session_id {
        Some(ref sid) => state.read().await.get(sid).copied().unwrap_or(0),
        None => 0,
    };

    debug!(?labels, ?session_id, qtype, seq, "DNS doorbell query");

    let mut out = Vec::with_capacity(64 + question_section.len());
    out.extend_from_slice(txid);
    // QR=1, AA=1, copy RD bit, RCODE=0 (NOERROR)
    let rd = req_flags & 0x0100;
    let resp_flags: u16 = 0x8400 | rd;
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1

    if qtype == 16 && session_id.is_some() {
        out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        out.extend_from_slice(question_section);

        let txt = format!("seq={seq}");
        let txt_b = txt.as_bytes();
        // Answer: NAME pointer 0xC00C, TYPE TXT (16), CLASS IN (1), TTL 0
        out.extend_from_slice(&0xC00Cu16.to_be_bytes());
        out.extend_from_slice(&16u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&((1 + txt_b.len()) as u16).to_be_bytes());
        out.push(txt_b.len() as u8);
        out.extend_from_slice(txt_b);
    } else {
        out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
        out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        out.extend_from_slice(question_section);
    }

    Some(out)
}

fn extract_session_from_labels(labels: &[String], domain_labels: &[String]) -> Option<String> {
    if domain_labels.is_empty() || labels.len() <= domain_labels.len() {
        return None;
    }
    let suffix_start = labels.len() - domain_labels.len();
    for (a, b) in labels[suffix_start..].iter().zip(domain_labels.iter()) {
        if !a.eq_ignore_ascii_case(b) {
            return None;
        }
    }
    Some(labels[suffix_start - 1].to_ascii_lowercase())
}

pub async fn query_doorbell_seq(
    resolver_addr: &str,
    domain: &str,
    session_id: &str,
    timeout: Duration,
) -> Result<Option<u64>> {
    let nonce: u32 = rand::thread_rng().gen_range(100_000..999_999);
    let qname = format!("n{nonce}.{session_id}.{}", domain.trim_matches('.'));
    let txid: u16 = rand::thread_rng().gen_range(1000..65000);
    let query_pkt = encode_txt_query(txid, &qname)?;

    let bind_ip = if resolver_addr.starts_with('[') || resolver_addr.matches(':').count() > 1 {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_ip).await?;
    sock.send_to(&query_pkt, resolver_addr)
        .await
        .with_context(|| format!("doorbell UDP send failed to {resolver_addr}"))?;

    let mut buf = [0u8; 2048];
    let recv = tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await;
    let n = match recv {
        Ok(Ok((n, _))) => n,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Ok(None),
    };
    Ok(decode_txt_seq_response(&buf[..n], txid))
}

fn encode_txt_query(txid: u16, qname: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QD=1
    out.extend_from_slice(&0u16.to_be_bytes()); // AN=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NS=0
    out.extend_from_slice(&0u16.to_be_bytes()); // AR=0

    for label in qname.trim_matches('.').split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            bail!("invalid DNS label in {qname}");
        }
        out.push(lb.len() as u8);
        out.extend_from_slice(lb);
    }
    out.push(0);
    out.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(out)
}

fn decode_txt_seq_response(pkt: &[u8], expected_txid: u16) -> Option<u64> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = 12;

    for _ in 0..qdcount {
        let (_, next) = parse_qname(pkt, pos)?;
        pos = next + 4;
        if pos > pkt.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        let (_, next) = parse_qname(pkt, pos)?;
        pos = next;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if rtype == 16 && rdlen >= 2 {
            let txt_len = pkt[pos] as usize;
            if 1 + txt_len <= rdlen {
                let s = std::str::from_utf8(&pkt[pos + 1..pos + 1 + txt_len]).ok()?;
                if let Some(num) = s.strip_prefix("seq=") {
                    if let Ok(seq) = num.parse::<u64>() {
                        return Some(seq);
                    }
                }
            }
        }
        pos += rdlen;
    }
    None
}

fn parse_qname(pkt: &[u8], start: usize) -> Option<(Vec<String>, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = 0;
    let mut steps = 0;

    while pos < pkt.len() && steps < 64 {
        steps += 1;
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            return Some((labels, end_pos));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            pos = ptr;
            continue;
        }
        let l = len as usize;
        pos += 1;
        if pos + l > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + l]).ok()?.to_string();
        labels.push(label);
        pos += l;
    }
    None
}
