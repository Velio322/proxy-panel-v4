use anyhow::{bail, Result};
use rand::RngCore;

const MAGIC: &[u8; 2] = b"SD";
const VERSION: u8 = 1;

const KIND_OPEN: u8 = 1;
const KIND_OPEN_OK: u8 = 2;
const KIND_OPEN_ERR: u8 = 3;
const KIND_DATA: u8 = 4;
const KIND_FIN: u8 = 5;
const KIND_RST: u8 = 6;
const KIND_PING: u8 = 7;
const KIND_PONG: u8 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Open { stream_id: u32, target: String },
    OpenOk { stream_id: u32 },
    OpenErr { stream_id: u32, reason: String },
    Data { stream_id: u32, data: Vec<u8> },
    Fin { stream_id: u32 },
    Rst { stream_id: u32 },
    Ping(u64),
    Pong(u64),
}

impl Frame {
    pub fn approx_size(&self) -> usize {
        match self {
            Frame::Open { target, .. } => 7 + target.len(),
            Frame::OpenOk { .. } | Frame::Fin { .. } | Frame::Rst { .. } => 5,
            Frame::OpenErr { reason, .. } => 7 + reason.len(),
            Frame::Data { data, .. } => 9 + data.len(),
            Frame::Ping(_) | Frame::Pong(_) => 9,
        }
    }
}

pub fn encode_batch(frames: &[Frame], max_pad_bytes: usize) -> Result<Vec<u8>> {
    if frames.len() > u16::MAX as usize {
        bail!("too many frames in batch: {}", frames.len());
    }
    let pad_len: usize = if max_pad_bytes > 0 {
        let cap = max_pad_bytes.min(u16::MAX as usize);
        (rand::thread_rng().next_u32() as usize) % (cap + 1)
    } else {
        0
    };

    let body_est: usize = frames.iter().map(Frame::approx_size).sum();
    let mut out = Vec::with_capacity(7 + body_est + pad_len);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&(frames.len() as u16).to_be_bytes());
    out.extend_from_slice(&(pad_len as u16).to_be_bytes());

    for f in frames {
        match f {
            Frame::Open { stream_id, target } => {
                let tb = target.as_bytes();
                if tb.len() > u16::MAX as usize {
                    bail!("target too long");
                }
                out.push(KIND_OPEN);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&(tb.len() as u16).to_be_bytes());
                out.extend_from_slice(tb);
            }
            Frame::OpenOk { stream_id } => {
                out.push(KIND_OPEN_OK);
                out.extend_from_slice(&stream_id.to_be_bytes());
            }
            Frame::OpenErr { stream_id, reason } => {
                let rb = reason.as_bytes();
                let clamped = &rb[..rb.len().min(u16::MAX as usize)];
                out.push(KIND_OPEN_ERR);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&(clamped.len() as u16).to_be_bytes());
                out.extend_from_slice(clamped);
            }
            Frame::Data { stream_id, data } => {
                if data.len() > u32::MAX as usize {
                    bail!("data chunk too large");
                }
                out.push(KIND_DATA);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(data);
            }
            Frame::Fin { stream_id } => {
                out.push(KIND_FIN);
                out.extend_from_slice(&stream_id.to_be_bytes());
            }
            Frame::Rst { stream_id } => {
                out.push(KIND_RST);
                out.extend_from_slice(&stream_id.to_be_bytes());
            }
            Frame::Ping(ts) => {
                out.push(KIND_PING);
                out.extend_from_slice(&ts.to_be_bytes());
            }
            Frame::Pong(ts) => {
                out.push(KIND_PONG);
                out.extend_from_slice(&ts.to_be_bytes());
            }
        }
    }

    if pad_len > 0 {
        let start = out.len();
        out.resize(start + pad_len, 0);
        rand::thread_rng().fill_bytes(&mut out[start..]);
    }
    Ok(out)
}

pub fn decode_batch(buf: &[u8]) -> Result<Vec<Frame>> {
    if buf.len() < 7 {
        bail!("batch too short");
    }
    if &buf[0..2] != MAGIC {
        bail!("invalid batch magic");
    }
    if buf[2] != VERSION {
        bail!("unsupported batch version {}", buf[2]);
    }
    let count = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let pad_len = u16::from_be_bytes([buf[5], buf[6]]) as usize;
    if buf.len() < 7 + pad_len {
        bail!("invalid batch padding length");
    }
    let end = buf.len() - pad_len;
    let mut pos = 7;
    let mut frames = Vec::with_capacity(count);

    for _ in 0..count {
        if pos >= end {
            bail!("truncated frame stream");
        }
        let kind = buf[pos];
        pos += 1;
        match kind {
            KIND_OPEN => {
                let sid = read_u32(buf, &mut pos, end)?;
                let len = read_u16(buf, &mut pos, end)? as usize;
                let s = read_str(buf, &mut pos, len, end)?;
                frames.push(Frame::Open {
                    stream_id: sid,
                    target: s,
                });
            }
            KIND_OPEN_OK => {
                let sid = read_u32(buf, &mut pos, end)?;
                frames.push(Frame::OpenOk { stream_id: sid });
            }
            KIND_OPEN_ERR => {
                let sid = read_u32(buf, &mut pos, end)?;
                let len = read_u16(buf, &mut pos, end)? as usize;
                let s = read_str(buf, &mut pos, len, end)?;
                frames.push(Frame::OpenErr {
                    stream_id: sid,
                    reason: s,
                });
            }
            KIND_DATA => {
                let sid = read_u32(buf, &mut pos, end)?;
                let len = read_u32(buf, &mut pos, end)? as usize;
                if pos + len > end {
                    bail!("truncated DATA frame");
                }
                let data = buf[pos..pos + len].to_vec();
                pos += len;
                frames.push(Frame::Data {
                    stream_id: sid,
                    data,
                });
            }
            KIND_FIN => {
                let sid = read_u32(buf, &mut pos, end)?;
                frames.push(Frame::Fin { stream_id: sid });
            }
            KIND_RST => {
                let sid = read_u32(buf, &mut pos, end)?;
                frames.push(Frame::Rst { stream_id: sid });
            }
            KIND_PING => {
                let ts = read_u64(buf, &mut pos, end)?;
                frames.push(Frame::Ping(ts));
            }
            KIND_PONG => {
                let ts = read_u64(buf, &mut pos, end)?;
                frames.push(Frame::Pong(ts));
            }
            other => bail!("unknown frame kind {other}"),
        }
    }

    Ok(frames)
}

fn read_u16(buf: &[u8], pos: &mut usize, end: usize) -> Result<u16> {
    if *pos + 2 > end {
        bail!("unexpected EOF reading u16");
    }
    let v = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn read_u32(buf: &[u8], pos: &mut usize, end: usize) -> Result<u32> {
    if *pos + 4 > end {
        bail!("unexpected EOF reading u32");
    }
    let v = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

fn read_u64(buf: &[u8], pos: &mut usize, end: usize) -> Result<u64> {
    if *pos + 8 > end {
        bail!("unexpected EOF reading u64");
    }
    let v = u64::from_be_bytes([
        buf[*pos],
        buf[*pos + 1],
        buf[*pos + 2],
        buf[*pos + 3],
        buf[*pos + 4],
        buf[*pos + 5],
        buf[*pos + 6],
        buf[*pos + 7],
    ]);
    *pos += 8;
    Ok(v)
}

fn read_str(buf: &[u8], pos: &mut usize, len: usize, end: usize) -> Result<String> {
    if *pos + len > end {
        bail!("unexpected EOF reading string");
    }
    let s = String::from_utf8(buf[*pos..*pos + len].to_vec())?;
    *pos += len;
    Ok(s)
}
