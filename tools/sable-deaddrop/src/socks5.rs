use anyhow::{bail, Context, Result};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, warn};

use crate::proto::Frame;
use crate::tunnel::ClientStreamRegistry;

const SOCKS_CHUNK_SIZE: usize = 32_768;

pub async fn serve(
    listen_addr: &str,
    outbound_tx: mpsc::Sender<Frame>,
    registry: ClientStreamRegistry,
    mut shutdown: watch::Receiver<bool>,
) -> Result<SocketAddr> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("failed to bind SOCKS5 listener on {listen_addr}"))?;
    let local_addr = listener.local_addr()?;
    let next_id = Arc::new(AtomicU32::new(1));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer)) => {
                            let id = next_id.fetch_add(1, Ordering::Relaxed);
                            let tx = outbound_tx.clone();
                            let reg = registry.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_socks_conn(stream, id, tx, reg).await {
                                    debug!(stream_id = id, %peer, "SOCKS5 conn closed: {e}");
                                }
                            });
                        }
                        Err(e) => {
                            warn!("SOCKS5 accept error: {e}");
                        }
                    }
                }
            }
        }
    });

    Ok(local_addr)
}

async fn handle_socks_conn(
    mut stream: TcpStream,
    stream_id: u32,
    outbound_tx: mpsc::Sender<Frame>,
    registry: ClientStreamRegistry,
) -> Result<()> {
    // 1. Method negotiation
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        bail!("unsupported SOCKS version {}", greeting[0]);
    }
    let nmethods = greeting[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        bail!("client does not support NO_AUTH");
    }
    stream.write_all(&[0x05, 0x00]).await?;

    // 2. Request header
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = send_socks_reply(&mut stream, 0x07).await;
        bail!("unsupported SOCKS cmd {}", req[1]);
    }

    let host = match req[3] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize];
            stream.read_exact(&mut b).await?;
            String::from_utf8(b)?
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            format!("[{}]", Ipv6Addr::from(b))
        }
        atyp => {
            let _ = send_socks_reply(&mut stream, 0x08).await;
            bail!("unsupported ATYP {atyp}");
        }
    };

    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);
    let target = format!("{host}:{port}");

    let (open_tx, open_rx) = oneshot::channel();
    let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(64);
    registry.register(stream_id, open_tx, data_tx).await;

    if outbound_tx
        .send(Frame::Open {
            stream_id,
            target: target.clone(),
        })
        .await
        .is_err()
    {
        registry.remove(stream_id).await;
        let _ = send_socks_reply(&mut stream, 0x01).await;
        bail!("tunnel outbound channel closed");
    }

    match tokio::time::timeout(std::time::Duration::from_secs(20), open_rx).await {
        Ok(Ok(Ok(()))) => {
            send_socks_reply(&mut stream, 0x00).await?;
        }
        Ok(Ok(Err(reason))) => {
            registry.remove(stream_id).await;
            let _ = send_socks_reply(&mut stream, 0x05).await;
            bail!("remote connect to {target} failed: {reason}");
        }
        _ => {
            registry.remove(stream_id).await;
            let _ = send_socks_reply(&mut stream, 0x04).await;
            bail!("remote connect to {target} timed out");
        }
    }

    let (mut tcp_r, mut tcp_w) = stream.into_split();
    let out_tx_r = outbound_tx.clone();
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; SOCKS_CHUNK_SIZE];
        loop {
            match tcp_r.read(&mut buf).await {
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
            let _ = tcp_w.shutdown().await;
            break;
        }
        if tcp_w.write_all(&chunk).await.is_err() {
            let _ = outbound_tx.send(Frame::Rst { stream_id }).await;
            break;
        }
    }

    let _ = read_task.await;
    registry.remove(stream_id).await;
    Ok(())
}

async fn send_socks_reply(stream: &mut TcpStream, rep: u8) -> Result<()> {
    let reply = [0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream.write_all(&reply).await?;
    Ok(())
}
