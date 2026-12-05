use anyhow::{anyhow, bail, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::RngCore;

#[derive(Clone)]
pub struct Cipher {
    key_bytes: [u8; 32],
}

impl Cipher {
    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let raw = hex::decode(hex_str.trim()).map_err(|e| anyhow!("invalid psk_hex: {e}"))?;
        if raw.len() != 32 {
            bail!("psk_hex must decode to exactly 32 bytes, got {}", raw.len());
        }
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&raw);
        Ok(Self { key_bytes })
    }

    pub fn generate_hex() -> String {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        hex::encode(key)
    }

    pub fn seal(&self, session_id: &str, direction: &str, seq: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key_bytes));
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = format!("{session_id}:{direction}:{seq}");
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| anyhow!("encrypt error: {e}"))?;

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open(&self, session_id: &str, direction: &str, seq: u64, envelope: &[u8]) -> Result<Vec<u8>> {
        if envelope.len() < 12 + 16 {
            bail!("ciphertext envelope too short ({} bytes)", envelope.len());
        }
        let (nonce_bytes, ct) = envelope.split_at(12);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key_bytes));
        let nonce = Nonce::from_slice(nonce_bytes);
        let aad = format!("{session_id}:{direction}:{seq}");
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("AEAD authentication failed for {aad}"))
    }
}
