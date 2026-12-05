use serde::{Deserialize, Serialize};

fn default_prefix() -> String {
    "assets".to_string()
}

fn default_true() -> bool {
    true
}

fn default_ext() -> String {
    "bin".to_string()
}

fn default_content_type() -> String {
    "application/octet-stream".to_string()
}

fn default_listen() -> String {
    "127.0.0.1:1080".to_string()
}

fn default_dns_poll_ms() -> u64 {
    150
}

fn default_batch_window_ms() -> u64 {
    25
}

fn default_max_batch_bytes() -> usize {
    262_144
}

fn default_min_poll_ms() -> u64 {
    40
}

fn default_max_poll_ms() -> u64 {
    1200
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3BucketConfig {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    #[serde(default = "default_prefix")]
    pub prefix: String,
    #[serde(default = "default_true")]
    pub path_style: bool,
    #[serde(default = "default_ext")]
    pub object_ext: String,
    #[serde(default = "default_content_type")]
    pub content_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsDoorbellConfig {
    pub domain: String,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub resolver: Option<String>,
    #[serde(default = "default_dns_poll_ms")]
    pub poll_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuningConfig {
    #[serde(default = "default_batch_window_ms")]
    pub batch_window_ms: u64,
    #[serde(default = "default_max_batch_bytes")]
    pub max_batch_bytes: usize,
    #[serde(default = "default_min_poll_ms")]
    pub min_poll_ms: u64,
    #[serde(default = "default_max_poll_ms")]
    pub max_poll_ms: u64,
    #[serde(default = "default_true")]
    pub delete_after_read: bool,
}

impl Default for TuningConfig {
    fn default() -> Self {
        Self {
            batch_window_ms: default_batch_window_ms(),
            max_batch_bytes: default_max_batch_bytes(),
            min_poll_ms: default_min_poll_ms(),
            max_poll_ms: default_max_poll_ms(),
            delete_after_read: default_true(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    pub psk_hex: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub uplink: S3BucketConfig,
    #[serde(default)]
    pub downlink: Option<S3BucketConfig>,
    #[serde(default)]
    pub dns_doorbell: Option<DnsDoorbellConfig>,
    #[serde(default)]
    pub tuning: TuningConfig,
}

impl ClientConfig {
    pub fn effective_downlink(&self) -> &S3BucketConfig {
        self.downlink.as_ref().unwrap_or(&self.uplink)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitConfig {
    pub psk_hex: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub uplink: S3BucketConfig,
    #[serde(default)]
    pub downlink: Option<S3BucketConfig>,
    #[serde(default)]
    pub dns_doorbell: Option<DnsDoorbellConfig>,
    #[serde(default)]
    pub tuning: TuningConfig,
}

impl ExitConfig {
    pub fn effective_downlink(&self) -> &S3BucketConfig {
        self.downlink.as_ref().unwrap_or(&self.uplink)
    }
}
