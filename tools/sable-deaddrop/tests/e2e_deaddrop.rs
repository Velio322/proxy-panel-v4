use anyhow::{bail, Result};
use chrono::{TimeZone, Utc};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use sable_deaddrop::config::{
    ClientConfig, DnsDoorbellConfig, ExitConfig, S3BucketConfig, TuningConfig,
};
use sable_deaddrop::crypto::Cipher;
use sable_deaddrop::dns_doorbell;
use sable_deaddrop::mock_s3::{self, MockS3State};
use sable_deaddrop::proto::{decode_batch, encode_batch, Frame};
use sable_deaddrop::s3::sign_v4_headers;
use sable_deaddrop::tunnel;

fn mock_bucket_cfg(addr: SocketAddr, bucket: &str) -> S3BucketConfig {
    S3BucketConfig {
        endpoint: format!("http://{addr}"),
        bucket: bucket.to_string(),
        region: "us-east-1".to_string(),
        access_key: "test-access-key".to_string(),
        secret_key: "test-secret-key".to_string(),
        prefix: "assets".to_string(),
        path_style: true,
        object_ext: "bin".to_string(),
        content_type: "application/octet-stream".to_string(),
    }
}

fn fast_tuning() -> TuningConfig {
    TuningConfig {
        batch_window_ms: 10,
        max_batch_bytes: 262_144,
        min_poll_ms: 15,
        max_poll_ms: 100,
        delete_after_read: true,
    }
}

async fn spawn_echo_server(mut shutdown: watch::Receiver<bool>) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    if let Ok((mut stream, _)) = res {
                        tokio::spawn(async move {
                            let (mut r, mut w) = stream.split();
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                            let _ = w.shutdown().await;
                        });
                    }
                }
            }
        }
    });
    Ok(addr)
}

async fn socks5_echo(socks_addr: SocketAddr, target: SocketAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(socks_addr).await?;
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp != [0x05, 0x00] {
        bail!("unexpected SOCKS5 method reply: {:?}", method_resp);
    }

    let SocketAddr::V4(v4) = target else {
        bail!("expected IPv4 target");
    };
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    stream.write_all(&req).await?;

    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x05 || reply[1] != 0x00 {
        bail!("SOCKS5 CONNECT failed with reply code {}", reply[1]);
    }

    let (mut r, mut w) = stream.into_split();
    let payload_owned = payload.to_vec();
    let writer = tokio::spawn(async move {
        w.write_all(&payload_owned).await?;
        w.shutdown().await?;
        Ok::<(), std::io::Error>(())
    });

    let mut echoed = Vec::with_capacity(payload.len());
    r.read_to_end(&mut echoed).await?;
    writer.await??;
    Ok(echoed)
}

async fn wait_empty_bucket(state: &MockS3State, timeout: Duration) -> usize {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let count = state.object_count().await;
        if count == 0 || tokio::time::Instant::now() >= deadline {
            return count;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i % 251) as u8))
        .collect()
}

#[test]
fn crypto_and_proto_roundtrip_and_aad_rejection() {
    let hex_key = Cipher::generate_hex();
    assert_eq!(hex_key.len(), 64);
    let cipher = Cipher::from_hex(&hex_key).expect("valid hex key");

    let plaintext = b"hello object relay payload";
    let mut env = cipher
        .seal("sess-1", "up", 7, plaintext)
        .expect("seal succeeds");

    let opened = cipher
        .open("sess-1", "up", 7, &env)
        .expect("open succeeds with matching AAD");
    assert_eq!(opened, plaintext);

    assert!(cipher.open("sess-2", "up", 7, &env).is_err());
    assert!(cipher.open("sess-1", "down", 7, &env).is_err());
    assert!(cipher.open("sess-1", "up", 8, &env).is_err());

    let last = env.len() - 1;
    env[last] ^= 0x01;
    assert!(cipher.open("sess-1", "up", 7, &env).is_err());

    let frames = vec![
        Frame::Open {
            stream_id: 1,
            target: "127.0.0.1:8080".to_string(),
        },
        Frame::OpenOk { stream_id: 1 },
        Frame::OpenErr {
            stream_id: 2,
            reason: "connection refused".to_string(),
        },
        Frame::Data {
            stream_id: 1,
            data: vec![1, 2, 3, 4, 5],
        },
        Frame::Fin { stream_id: 1 },
        Frame::Rst { stream_id: 2 },
        Frame::Ping(123456),
        Frame::Pong(123456),
    ];

    let batch = encode_batch(&frames, 64).expect("encode_batch");
    let decoded = decode_batch(&batch).expect("decode_batch");
    assert_eq!(decoded, frames);
}

#[test]
fn sigv4_signing_deterministic() {
    let ts = Utc.with_ymd_and_hms(2026, 1, 15, 12, 0, 0).unwrap();
    let sig1 = sign_v4_headers(
        "PUT",
        "/bucket/assets/obj.bin",
        "",
        "s3.example.local",
        "ru-1",
        "AKIAEXAMPLE",
        "SECRETEXAMPLE",
        b"payload-a",
        ts,
    );
    let sig2 = sign_v4_headers(
        "PUT",
        "/bucket/assets/obj.bin",
        "",
        "s3.example.local",
        "ru-1",
        "AKIAEXAMPLE",
        "SECRETEXAMPLE",
        b"payload-a",
        ts,
    );
    assert_eq!(sig1.amz_date, "20260115T120000Z");
    assert_eq!(sig1, sig2);

    let sig_diff_uri = sign_v4_headers(
        "PUT",
        "/bucket/assets/obj2.bin",
        "",
        "s3.example.local",
        "ru-1",
        "AKIAEXAMPLE",
        "SECRETEXAMPLE",
        b"payload-a",
        ts,
    );
    assert_ne!(sig1.authorization, sig_diff_uri.authorization);

    let sig_diff_payload = sign_v4_headers(
        "PUT",
        "/bucket/assets/obj.bin",
        "",
        "s3.example.local",
        "ru-1",
        "AKIAEXAMPLE",
        "SECRETEXAMPLE",
        b"payload-b",
        ts,
    );
    assert_ne!(sig1.authorization, sig_diff_payload.authorization);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_single_s3_socks5_300kb_and_concurrent_streams() -> Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (s3_addr, s3_state) = mock_s3::spawn_mock_s3("127.0.0.1:0", shutdown_rx.clone()).await?;
    let echo_addr = spawn_echo_server(shutdown_rx.clone()).await?;

    let psk = Cipher::generate_hex();
    let bucket_cfg = mock_bucket_cfg(s3_addr, "single-bucket");

    let exit_cfg = ExitConfig {
        psk_hex: psk.clone(),
        session_id: None,
        uplink: bucket_cfg.clone(),
        downlink: None,
        dns_doorbell: None,
        tuning: fast_tuning(),
    };
    let _ = tunnel::run_exit(exit_cfg, shutdown_rx.clone()).await?;

    let client_cfg = ClientConfig {
        listen: "127.0.0.1:0".to_string(),
        psk_hex: psk,
        session_id: None,
        uplink: bucket_cfg,
        downlink: None,
        dns_doorbell: None,
        tuning: fast_tuning(),
    };
    let (socks_addr, _sid) = tunnel::run_client(client_cfg, shutdown_rx).await?;

    let payloads = vec![
        deterministic_bytes(300 * 1024, 17),
        deterministic_bytes(4 * 1024, 33),
        deterministic_bytes(16 * 1024, 59),
        deterministic_bytes(128, 91),
    ];

    let mut handles = Vec::new();
    for p in payloads {
        handles.push(tokio::spawn(async move {
            let echoed = tokio::time::timeout(
                Duration::from_secs(15),
                socks5_echo(socks_addr, echo_addr, &p),
            )
            .await??;
            anyhow::ensure!(
                echoed == p,
                "echo mismatch: sent {} bytes, got {} bytes",
                p.len(),
                echoed.len()
            );
            Ok::<usize, anyhow::Error>(echoed.len())
        }));
    }

    for h in handles {
        h.await??;
    }

    let remaining = wait_empty_bucket(&s3_state, Duration::from_secs(2)).await;
    let st = &s3_state.stats;
    println!(
        "Single-S3 MockS3Stats: puts={}, gets={}, get_hits={}, get_404s={}, deletes={}, lists={}, bytes_put={}, bytes_got={}",
        st.puts.load(Ordering::Relaxed),
        st.gets.load(Ordering::Relaxed),
        st.get_hits.load(Ordering::Relaxed),
        st.get_404s.load(Ordering::Relaxed),
        st.deletes.load(Ordering::Relaxed),
        st.lists.load(Ordering::Relaxed),
        st.bytes_put.load(Ordering::Relaxed),
        st.bytes_got.load(Ordering::Relaxed),
    );
    assert_eq!(remaining, 0, "expected all consumed objects deleted");

    let _ = shutdown_tx.send(true);
    tokio::time::sleep(Duration::from_millis(50)).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_dual_s3_with_dns_notifier() -> Result<()> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (up_addr, up_state) = mock_s3::spawn_mock_s3("127.0.0.1:0", shutdown_rx.clone()).await?;
    let (down_addr, down_state) = mock_s3::spawn_mock_s3("127.0.0.1:0", shutdown_rx.clone()).await?;
    let echo_addr = spawn_echo_server(shutdown_rx.clone()).await?;

    let psk = Cipher::generate_hex();
    let up_cfg = mock_bucket_cfg(up_addr, "uplink-bucket");
    let down_cfg = mock_bucket_cfg(down_addr, "downlink-bucket");

    let exit_cfg = ExitConfig {
        psk_hex: psk.clone(),
        session_id: None,
        uplink: up_cfg.clone(),
        downlink: Some(down_cfg.clone()),
        dns_doorbell: Some(DnsDoorbellConfig {
            domain: "seq.test.local".to_string(),
            listen: Some("127.0.0.1:0".to_string()),
            resolver: None,
            poll_ms: 40,
        }),
        tuning: fast_tuning(),
    };
    let db_addr = tunnel::run_exit(exit_cfg, shutdown_rx.clone())
        .await?
        .expect("DNS notifier must bind UDP socket");

    let initial_seq = dns_doorbell::query_doorbell_seq(
        &db_addr.to_string(),
        "seq.test.local",
        "sess42",
        Duration::from_secs(1),
    )
    .await?;
    assert_eq!(initial_seq, Some(0));

    let client_cfg = ClientConfig {
        listen: "127.0.0.1:0".to_string(),
        psk_hex: psk,
        session_id: Some("sess42".to_string()),
        uplink: up_cfg,
        downlink: Some(down_cfg),
        dns_doorbell: Some(DnsDoorbellConfig {
            domain: "seq.test.local".to_string(),
            listen: None,
            resolver: Some(db_addr.to_string()),
            poll_ms: 40,
        }),
        tuning: fast_tuning(),
    };
    let (socks_addr, sid) = tunnel::run_client(client_cfg, shutdown_rx).await?;
    assert_eq!(sid, "sess42");

    let payload = deterministic_bytes(64 * 1024, 73);
    let echoed = tokio::time::timeout(
        Duration::from_secs(15),
        socks5_echo(socks_addr, echo_addr, &payload),
    )
    .await??;
    assert_eq!(echoed, payload);

    let after_seq = dns_doorbell::query_doorbell_seq(
        &db_addr.to_string(),
        "seq.test.local",
        "sess42",
        Duration::from_secs(1),
    )
    .await?;
    assert!(
        matches!(after_seq, Some(n) if n >= 1),
        "expected doorbell seq >= 1, got {:?}",
        after_seq
    );

    let up_remaining = wait_empty_bucket(&up_state, Duration::from_secs(2)).await;
    let down_remaining = wait_empty_bucket(&down_state, Duration::from_secs(2)).await;

    assert!(up_state.stats.puts.load(Ordering::Relaxed) >= 2);
    assert!(down_state.stats.puts.load(Ordering::Relaxed) >= 1);
    assert_eq!(down_state.stats.lists.load(Ordering::Relaxed), 0);
    assert_eq!(up_remaining, 0, "expected uplink bucket empty after cleanup");
    assert_eq!(
        down_remaining, 0,
        "expected downlink bucket empty after cleanup"
    );

    let _ = shutdown_tx.send(true);
    tokio::time::sleep(Duration::from_millis(50)).await;
    Ok(())
}
