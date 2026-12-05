use anyhow::{Context, Result};
use rand::RngCore;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify, RwLock};
use tracing::{debug, info, warn};

use crate::config::{ClientConfig, DnsDoorbellConfig, ExitConfig, TuningConfig};
use crate::crypto::Cipher;
use crate::dns_doorbell::{self, DoorbellState};
use crate::proto::{decode_batch, encode_batch, Frame};
use crate::s3::S3Client;
use crate::socks5;

const EXIT_READ_CHUNK: usize = 32_768;

#[derive(Clone, Default)]
pub struct ClientStreamRegistry {
    pending_opens: Arc<Mutex<HashMap<u32, oneshot::Sender<std::result::Result<(), String>>>>>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    active_count: Arc<AtomicUsize>,
}

impl ClientStreamRegistry {
    pub async fn register(
        &self,
        stream_id: u32,
        open_tx: oneshot::Sender<std::result::Result<(), String>>,
        data_tx: mpsc::Sender<Vec<u8>>,
    ) {
        self.pending_opens.lock().await.insert(stream_id, open_tx);
        self.streams.lock().await.insert(stream_id, data_tx);
        self.active_count.fetch_add(1, Ordering::Relaxed);
    }

    pub async fn remove(&self, stream_id: u32) {
        self.pending_opens.lock().await.remove(&stream_id);
        if self.streams.lock().await.remove(&stream_id).is_some() {
            let prev = self.active_count.load(Ordering::Relaxed);
            if prev > 0 {
                self.active_count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    pub fn active_streams(&self) -> usize {
        self.active_count.load(Ordering::Relaxed)
    }

    pub async fn dispatch(&self, frame: Frame) {
        match frame {
            Frame::OpenOk { stream_id } => {
                if let Some(tx) = self.pending_opens.lock().await.remove(&stream_id) {
                    let _ = tx.send(Ok(()));
                }
            }
            Frame::OpenErr { stream_id, reason } => {
                if let Some(tx) = self.pending_opens.lock().await.remove(&stream_id) {
                    let _ = tx.send(Err(reason));
                }
                self.remove(stream_id).await;
            }
            Frame::Data { stream_id, data } => {
                let tx = self.streams.lock().await.get(&stream_id).cloned();
                if let Some(tx) = tx {
                    if !data.is_empty() {
                        let _ = tx.send(data).await;
                    }
                }
            }
            Frame::Fin { stream_id } | Frame::Rst { stream_id } => {
                let tx = self.streams.lock().await.get(&stream_id).cloned();
                if let Some(tx) = tx {
                    let _ = tx.send(Vec::new()).await;
                }
            }
            Frame::Ping(_) | Frame::Pong(_) | Frame::Open { .. } => {}
        }
    }
}

pub async fn run_client(
    cfg: ClientConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<(SocketAddr, String)> {
    let cipher = Cipher::from_hex(&cfg.psk_hex)?;
    let uplink = S3Client::new(cfg.uplink.clone())?;
    let downlink = S3Client::new(cfg.effective_downlink().clone())?;

    let session_id = match cfg.session_id.clone() {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => {
            let mut b = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut b);
            hex::encode(b)
        }
    };

    // Announce session via encrypted .init marker so exit auto-discovery verifies PSK
    let init_key = uplink.session_init_key(&session_id);
    let init_env = cipher.seal(&session_id, "init", 0, b"hello")?;
    uplink
        .put_object(&init_key, init_env)
        .await
        .context("failed announcing session init marker to uplink S3")?;
    info!(%session_id, %init_key, "Client session announced");

    let registry = ClientStreamRegistry::default();
    let (outbound_tx, outbound_rx) = mpsc::channel::<Frame>(512);
    let activity_notify = Arc::new(Notify::new());

    // Uplink batch sender (client -> exit on uplink S3)
    spawn_batch_sender(
        session_id.clone(),
        "up".to_string(),
        uplink,
        cipher.clone(),
        cfg.tuning.clone(),
        outbound_rx,
        Some(activity_notify.clone()),
        None,
        shutdown.clone(),
    );

    // Downlink batch poller (exit -> client on downlink S3, optional DNS doorbell idle watch)
    let reg_clone = registry.clone();
    let sid_clone = session_id.clone();
    let dl_tuning = cfg.tuning.clone();
    let doorbell_cfg = cfg.dns_doorbell.clone();
    let active_counter = registry.active_count.clone();
    let notify_clone = activity_notify.clone();
    let shutdown_poll = shutdown.clone();
    tokio::spawn(async move {
        run_batch_poller(
            sid_clone,
            "down",
            downlink,
            cipher,
            dl_tuning,
            doorbell_cfg,
            active_counter,
            notify_clone,
            shutdown_poll,
            move |frames| {
                let reg = reg_clone.clone();
                async move {
                    for f in frames {
                        reg.dispatch(f).await;
                    }
                }
            },
        )
        .await;
    });

    let socks_addr = socks5::serve(&cfg.listen, outbound_tx, registry, shutdown).await?;
    info!(%socks_addr, %session_id, "SOCKS5 listener ready");
    Ok((socks_addr, session_id))
}

pub async fn run_exit(
    cfg: ExitConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<Option<SocketAddr>> {
    let cipher = Cipher::from_hex(&cfg.psk_hex)?;
    let uplink = S3Client::new(cfg.uplink.clone())?;
    let downlink = S3Client::new(cfg.effective_downlink().clone())?;

    let doorbell_state: DoorbellState = Arc::new(RwLock::new(HashMap::new()));
    let mut doorbell_bound: Option<SocketAddr> = None;
    if let Some(ref db) = cfg.dns_doorbell {
        let listen = db.listen.as_deref().unwrap_or("0.0.0.0:5353");
        let addr = dns_doorbell::spawn_doorbell_server(
            listen,
            db.domain.clone(),
            doorbell_state.clone(),
            shutdown.clone(),
        )
        .await?;
        info!(%addr, domain = %db.domain, "DNS doorbell server listening");
        doorbell_bound = Some(addr);
    }

    if let Some(static_sid) = cfg.session_id.clone().filter(|s| !s.trim().is_empty()) {
        spawn_exit_session(
            static_sid,
            uplink,
            downlink,
            cipher,
            cfg.tuning.clone(),
            doorbell_state,
            shutdown,
        );
        return Ok(doorbell_bound);
    }

    // Dynamic session discovery loop via ListObjectsV2 on <prefix>/sessions/
    let mut shutdown_disc = shutdown.clone();
    tokio::spawn(async move {
        let prefix = uplink.sessions_prefix();
        let mut seen: HashSet<String> = HashSet::new();
        loop {
            tokio::select! {
                _ = shutdown_disc.changed() => {
                    if *shutdown_disc.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(150)) => {}
            }
            if *shutdown_disc.borrow() {
                break;
            }
            match uplink.list_keys(&prefix).await {
                Ok(keys) => {
                    for key in keys {
                        let Some(file) = key.strip_prefix(&prefix) else { continue };
                        let Some(sid) = file.strip_suffix(".init") else { continue };
                        if sid.is_empty() || seen.contains(sid) {
                            continue;
                        }
                        match uplink.get_object(&key).await {
                            Ok(Some(env)) => {
                                if cipher.open(sid, "init", 0, &env).is_ok() {
                                    seen.insert(sid.to_string());
                                    info!(session_id = %sid, "Discovered authenticated client session");
                                    spawn_exit_session(
                                        sid.to_string(),
                                        uplink.clone(),
                                        downlink.clone(),
                                        cipher.clone(),
                                        cfg.tuning.clone(),
                                        doorbell_state.clone(),
                                        shutdown.clone(),
                                    );
                                    let up_del = uplink.clone();
                                    let key_del = key.clone();
                                    tokio::spawn(async move {
                                        let _ = up_del.delete_object(&key_del).await;
                                    });
                                } else {
                                    warn!(session_id = %sid, "Ignored session init with invalid PSK/AAD");
                                }
                            }
                            Ok(None) => {}
                            Err(e) => warn!("Failed reading init object {key}: {e}"),
                        }
                    }
                }
                Err(e) => debug!("Exit session discovery list error: {e}"),
            }
        }
    });

    Ok(doorbell_bound)
}

fn spawn_exit_session(
    session_id: String,
    uplink: S3Client,
    downlink: S3Client,
    cipher: Cipher,
    tuning: TuningConfig,
    doorbell_state: DoorbellState,
    shutdown: watch::Receiver<bool>,
) {
    let (outbound_tx, outbound_rx) = mpsc::channel::<Frame>(512);
    let activity_notify = Arc::new(Notify::new());
    let active_streams = Arc::new(AtomicUsize::new(0));
    let target_writers: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Exit -> client sender (on downlink S3)
    spawn_batch_sender(
        session_id.clone(),
        "down".to_string(),
        downlink,
        cipher.clone(),
        tuning.clone(),
        outbound_rx,
        Some(activity_notify.clone()),
        Some(doorbell_state),
        shutdown.clone(),
    );

    // Client -> exit poller (on uplink S3)
    tokio::spawn(async move {
        run_batch_poller(
            session_id,
            "up",
            uplink,
            cipher,
            tuning,
            None,
            active_streams.clone(),
            activity_notify,
            shutdown,
            move |frames| {
                let out_tx = outbound_tx.clone();
                let writers = target_writers.clone();
                let active = active_streams.clone();
                async move {
                    for f in frames {
                        handle_exit_frame(f, &out_tx, &writers, &active).await;
                    }
                }
            },
        )
        .await;
    });
}

async fn handle_exit_frame(
    frame: Frame,
    outbound_tx: &mpsc::Sender<Frame>,
    writers: &Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    active_streams: &Arc<AtomicUsize>,
) {
    match frame {
        Frame::Open { stream_id, target } => {
            let out_tx = outbound_tx.clone();
            let writers_map = writers.clone();
            let active = active_streams.clone();
            active.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&target)).await {
                    Ok(Ok(tcp)) => {
                        let (mut r, mut w) = tcp.into_split();
                        let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(64);
                        writers_map.lock().await.insert(stream_id, data_tx);
                        let _ = out_tx.send(Frame::OpenOk { stream_id }).await;

                        let out_tx_r = out_tx.clone();
                        let read_task = tokio::spawn(async move {
                            let mut buf = vec![0u8; EXIT_READ_CHUNK];
                            loop {
                                match r.read(&mut buf).await {
                                    Ok(0) => {
                                        let _ = out_tx_r.send(Frame::Fin { stream_id }).await;
                                        break;
                                    }
                                    Ok(n) => {
                                        if out_tx_r
                                            .send(Frame::Data {
                                                stream_id,
                                                data: buf[..n].to_vec(),
                                            })
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        let _ = out_tx_r.send(Frame::Rst { stream_id }).await;
                                        break;
                                    }
                                }
                            }
                        });

                        while let Some(chunk) = data_rx.recv().await {
                            if chunk.is_empty() {
                                let _ = w.shutdown().await;
                                break;
                            }
                            if w.write_all(&chunk).await.is_err() {
                                let _ = out_tx.send(Frame::Rst { stream_id }).await;
                                break;
                            }
                        }

                        let _ = read_task.await;
                        writers_map.lock().await.remove(&stream_id);
                    }
                    Ok(Err(e)) => {
                        let _ = out_tx
                            .send(Frame::OpenErr {
                                stream_id,
                                reason: e.to_string(),
                            })
                            .await;
                    }
                    Err(_) => {
                        let _ = out_tx
                            .send(Frame::OpenErr {
                                stream_id,
                                reason: "connect timeout".to_string(),
                            })
                            .await;
                    }
                }
                let prev = active.load(Ordering::Relaxed);
                if prev > 0 {
                    active.fetch_sub(1, Ordering::Relaxed);
                }
            });
        }
        Frame::Data { stream_id, data } => {
            let tx = writers.lock().await.get(&stream_id).cloned();
            if let Some(tx) = tx {
                if !data.is_empty() {
                    let _ = tx.send(data).await;
                }
            }
        }
        Frame::Fin { stream_id } | Frame::Rst { stream_id } => {
            let tx = writers.lock().await.get(&stream_id).cloned();
            if let Some(tx) = tx {
                let _ = tx.send(Vec::new()).await;
            }
        }
        Frame::Ping(ts) => {
            let _ = outbound_tx.send(Frame::Pong(ts)).await;
        }
        Frame::OpenOk { .. } | Frame::OpenErr { .. } | Frame::Pong(_) => {}
    }
}

fn spawn_batch_sender(
    session_id: String,
    direction: String,
    s3: S3Client,
    cipher: Cipher,
    tuning: TuningConfig,
    mut rx: mpsc::Receiver<Frame>,
    activity_notify: Option<Arc<Notify>>,
    doorbell_state: Option<DoorbellState>,
    mut shutdown: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut seq: u64 = 1;
        loop {
            let first = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { break; }
                    continue;
                }
                msg = rx.recv() => {
                    match msg {
                        Some(f) => f,
                        None => break,
                    }
                }
            };

            let mut batch_bytes = first.approx_size();
            let mut batch = vec![first];
            let deadline = tokio::time::Instant::now() + Duration::from_millis(tuning.batch_window_ms);

            while batch_bytes < tuning.max_batch_bytes && batch.len() < 512 {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(next)) => {
                        batch_bytes += next.approx_size();
                        batch.push(next);
                    }
                    Ok(None) | Err(_) => break,
                }
            }

            let raw = match encode_batch(&batch, 96) {
                Ok(b) => b,
                Err(e) => {
                    warn!("encode_batch failed: {e}");
                    continue;
                }
            };
            let env = match cipher.seal(&session_id, &direction, seq, &raw) {
                Ok(b) => b,
                Err(e) => {
                    warn!("cipher.seal failed: {e}");
                    continue;
                }
            };
            let key = s3.object_key(&session_id, &direction, seq);

            let mut ok = false;
            for attempt in 1..=3 {
                match s3.put_object(&key, env.clone()).await {
                    Ok(()) => {
                        ok = true;
                        break;
                    }
                    Err(e) => {
                        warn!(seq, attempt, %key, "S3 PUT retry: {e}");
                        tokio::time::sleep(Duration::from_millis(80 * attempt)).await;
                    }
                }
            }
            if ok {
                debug!(%direction, seq, frames = batch.len(), bytes = env.len(), "Uploaded batch");
                if let Some(ref db) = doorbell_state {
                    db.write().await.insert(session_id.clone(), seq);
                }
                if let Some(ref n) = activity_notify {
                    n.notify_one();
                }
                seq += 1;
            }
        }
    });
}

async fn run_batch_poller<F, Fut>(
    session_id: String,
    direction: &str,
    s3: S3Client,
    cipher: Cipher,
    tuning: TuningConfig,
    doorbell_cfg: Option<DnsDoorbellConfig>,
    active_streams: Arc<AtomicUsize>,
    activity_notify: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
    on_frames: F,
) where
    F: Fn(Vec<Frame>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut seq: u64 = 1;
    let mut poll_ms = tuning.min_poll_ms;
    let mut consecutive_misses: u32 = 0;

    loop {
        if *shutdown.borrow() {
            break;
        }

        // If DNS doorbell is configured and we have no active streams and saw 2+ misses,
        // wait in low-noise DNS mode instead of hitting S3 with idle GET requests.
        if let Some(ref db) = doorbell_cfg {
            if consecutive_misses >= 2 && active_streams.load(Ordering::Relaxed) == 0 {
                if let Some(ref resolver) = db.resolver {
                    match dns_doorbell::query_doorbell_seq(
                        resolver,
                        &db.domain,
                        &session_id,
                        Duration::from_millis(1200),
                    )
                    .await
                    {
                        Ok(Some(remote_seq)) if remote_seq >= seq => {
                            debug!(%session_id, remote_seq, seq, "DNS doorbell wakeup!");
                            consecutive_misses = 0;
                            poll_ms = tuning.min_poll_ms;
                        }
                        _ => {
                            tokio::select! {
                                _ = shutdown.changed() => {
                                    if *shutdown.borrow() { break; }
                                }
                                _ = activity_notify.notified() => {
                                    consecutive_misses = 0;
                                    poll_ms = tuning.min_poll_ms;
                                }
                                _ = tokio::time::sleep(Duration::from_millis(db.poll_ms)) => {}
                            }
                            continue;
                        }
                    }
                }
            }
        }

        let key = s3.object_key(&session_id, direction, seq);
        match s3.get_object(&key).await {
            Ok(Some(env)) => {
                consecutive_misses = 0;
                poll_ms = tuning.min_poll_ms;
                match cipher.open(&session_id, direction, seq, &env) {
                    Ok(plain) => match decode_batch(&plain) {
                        Ok(frames) => {
                            on_frames(frames).await;
                        }
                        Err(e) => warn!(seq, %key, "decode_batch error: {e}"),
                    },
                    Err(e) => warn!(seq, %key, "decrypt error: {e}"),
                }

                if tuning.delete_after_read {
                    let s3_del = s3.clone();
                    let key_del = key;
                    tokio::spawn(async move {
                        if let Err(e) = s3_del.delete_object(&key_del).await {
                            debug!("S3 delete {key_del} failed: {e}");
                        }
                    });
                }
                seq += 1;
            }
            Ok(None) => {
                consecutive_misses = consecutive_misses.saturating_add(1);
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { break; }
                    }
                    _ = activity_notify.notified() => {
                        consecutive_misses = 0;
                        poll_ms = tuning.min_poll_ms;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(poll_ms)) => {
                        poll_ms = ((poll_ms * 3) / 2).clamp(tuning.min_poll_ms, tuning.max_poll_ms);
                    }
                }
            }
            Err(e) => {
                warn!(seq, %key, "S3 GET poll error: {e}");
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { break; }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(tuning.max_poll_ms)) => {}
                }
            }
        }
    }
}
