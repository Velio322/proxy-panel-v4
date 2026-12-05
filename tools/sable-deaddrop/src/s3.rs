use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::Client;
use sha2::{Digest, Sha256};
use std::time::Duration;
use url::Url;

use crate::config::S3BucketConfig;

type HmacSha256 = Hmac<Sha256>;

/// RFC 3986 unreserved characters (everything else percent-encoded for AWS SigV4)
const AWS_QUERY_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const AWS_PATH_SET: &AsciiSet = &AWS_QUERY_SET.remove(b'/');

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Headers {
    pub host: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub authorization: String,
}

#[derive(Clone)]
pub struct S3Client {
    http: Client,
    cfg: S3BucketConfig,
    base_url: Url,
    endpoint_host_header: String,
}

impl S3Client {
    pub fn new(cfg: S3BucketConfig) -> Result<Self> {
        let endpoint = cfg.endpoint.trim_end_matches('/');
        let base_url = Url::parse(endpoint).with_context(|| format!("invalid S3 endpoint: {endpoint}"))?;
        let host = base_url
            .host_str()
            .ok_or_else(|| anyhow!("missing host in S3 endpoint: {endpoint}"))?;
        let endpoint_host_header = match base_url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };

        let http = Client::builder()
            .pool_max_idle_per_host(8)
            .pool_idle_timeout(Duration::from_secs(90))
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(25))
            .build()
            .context("failed to build reqwest client")?;

        Ok(Self {
            http,
            cfg,
            base_url,
            endpoint_host_header,
        })
    }

    pub fn config(&self) -> &S3BucketConfig {
        &self.cfg
    }

    pub fn object_key(&self, session_id: &str, dir: &str, seq: u64) -> String {
        let prefix = self.cfg.prefix.trim_matches('/');
        let ext = self.cfg.object_ext.trim_start_matches('.');
        if prefix.is_empty() {
            format!("{session_id}/{dir}/{seq:010}.{ext}")
        } else {
            format!("{prefix}/{session_id}/{dir}/{seq:010}.{ext}")
        }
    }

    pub fn session_init_key(&self, session_id: &str) -> String {
        let prefix = self.cfg.prefix.trim_matches('/');
        if prefix.is_empty() {
            format!("sessions/{session_id}.init")
        } else {
            format!("{prefix}/sessions/{session_id}.init")
        }
    }

    pub fn sessions_prefix(&self) -> String {
        let prefix = self.cfg.prefix.trim_matches('/');
        if prefix.is_empty() {
            "sessions/".to_string()
        } else {
            format!("{prefix}/sessions/")
        }
    }

    fn build_request_target(&self, key: Option<&str>, query: &[(&str, &str)]) -> (String, String, String) {
        let clean_key = key.unwrap_or("").trim_start_matches('/');
        let encoded_key = aws_encode_path(clean_key);
        let base_path = self.base_url.path().trim_end_matches('/');

        let (host_header, canonical_uri, path_and_root) = if self.cfg.path_style {
            let uri = if clean_key.is_empty() {
                format!("{base_path}/{}", aws_encode_path(&self.cfg.bucket))
            } else {
                format!("{base_path}/{}/{encoded_key}", aws_encode_path(&self.cfg.bucket))
            };
            let full = format!("{}://{}{}", self.base_url.scheme(), self.endpoint_host_header, uri);
            (self.endpoint_host_header.clone(), uri, full)
        } else {
            let vhost = format!("{}.{}", self.cfg.bucket, self.endpoint_host_header);
            let uri = if clean_key.is_empty() {
                format!("{base_path}/")
            } else {
                format!("{base_path}/{encoded_key}")
            };
            let full = format!("{}://{}{}", self.base_url.scheme(), vhost, uri);
            (vhost, uri, full)
        };

        let mut pairs: Vec<(String, String)> = query
            .iter()
            .map(|(k, v)| (aws_encode_query(k), aws_encode_query(v)))
            .collect();
        pairs.sort();
        let canonical_query = pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");

        let full_url = if canonical_query.is_empty() {
            path_and_root
        } else {
            format!("{path_and_root}?{canonical_query}")
        };

        (full_url, host_header, canonical_uri)
    }

    pub async fn put_object(&self, key: &str, body: Vec<u8>) -> Result<()> {
        let (url, host, canonical_uri) = self.build_request_target(Some(key), &[]);
        let sig = sign_v4_headers(
            "PUT",
            &canonical_uri,
            "",
            &host,
            &self.cfg.region,
            &self.cfg.access_key,
            &self.cfg.secret_key,
            &body,
            Utc::now(),
        );

        let resp = self
            .http
            .put(&url)
            .header("Host", &sig.host)
            .header("x-amz-date", &sig.amz_date)
            .header("x-amz-content-sha256", &sig.content_sha256)
            .header("Authorization", &sig.authorization)
            .header("Content-Type", &self.cfg.content_type)
            .body(body)
            .send()
            .await
            .with_context(|| format!("S3 PUT failed for {key}"))?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 PUT {key} returned {status}: {}", truncate_err(&text));
        }
        Ok(())
    }

    pub async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let (url, host, canonical_uri) = self.build_request_target(Some(key), &[]);
        let sig = sign_v4_headers(
            "GET",
            &canonical_uri,
            "",
            &host,
            &self.cfg.region,
            &self.cfg.access_key,
            &self.cfg.secret_key,
            b"",
            Utc::now(),
        );

        let resp = self
            .http
            .get(&url)
            .header("Host", &sig.host)
            .header("x-amz-date", &sig.amz_date)
            .header("x-amz-content-sha256", &sig.content_sha256)
            .header("Authorization", &sig.authorization)
            .send()
            .await
            .with_context(|| format!("S3 GET failed for {key}"))?;

        let status = resp.status();
        if status.as_u16() == 404 {
            return Ok(None);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 GET {key} returned {status}: {}", truncate_err(&text));
        }
        let bytes = resp.bytes().await.context("failed reading S3 GET body")?;
        Ok(Some(bytes.to_vec()))
    }

    pub async fn delete_object(&self, key: &str) -> Result<()> {
        let (url, host, canonical_uri) = self.build_request_target(Some(key), &[]);
        let sig = sign_v4_headers(
            "DELETE",
            &canonical_uri,
            "",
            &host,
            &self.cfg.region,
            &self.cfg.access_key,
            &self.cfg.secret_key,
            b"",
            Utc::now(),
        );

        let resp = self
            .http
            .delete(&url)
            .header("Host", &sig.host)
            .header("x-amz-date", &sig.amz_date)
            .header("x-amz-content-sha256", &sig.content_sha256)
            .header("Authorization", &sig.authorization)
            .send()
            .await
            .with_context(|| format!("S3 DELETE failed for {key}"))?;

        let status = resp.status();
        if status.as_u16() == 404 || status.is_success() {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        bail!("S3 DELETE {key} returned {status}: {}", truncate_err(&text));
    }

    pub async fn list_keys(&self, prefix: &str) -> Result<Vec<String>> {
        let query = [("list-type", "2"), ("prefix", prefix)];
        let (url, host, canonical_uri) = self.build_request_target(None, &query);
        let canonical_query = format!(
            "list-type=2&prefix={}",
            aws_encode_query(prefix)
        );
        let sig = sign_v4_headers(
            "GET",
            &canonical_uri,
            &canonical_query,
            &host,
            &self.cfg.region,
            &self.cfg.access_key,
            &self.cfg.secret_key,
            b"",
            Utc::now(),
        );

        let resp = self
            .http
            .get(&url)
            .header("Host", &sig.host)
            .header("x-amz-date", &sig.amz_date)
            .header("x-amz-content-sha256", &sig.content_sha256)
            .header("Authorization", &sig.authorization)
            .send()
            .await
            .with_context(|| format!("S3 ListObjectsV2 failed for {prefix}"))?;

        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("S3 LIST returned {status}: {}", truncate_err(&xml));
        }
        Ok(extract_xml_keys(&xml))
    }
}

pub fn sign_v4_headers(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    payload: &[u8],
    now: DateTime<Utc>,
) -> SigV4Headers {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let content_sha256 = sha256_hex(payload);

    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{content_sha256}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{content_sha256}"
    );
    let canonical_hash = sha256_hex(canonical_request.as_bytes());

    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}"
    );

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    SigV4Headers {
        host: host.to_string(),
        amz_date,
        content_sha256,
        authorization,
    }
}

fn extract_xml_keys(xml: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Key>") {
        let after = &rest[start + 5..];
        if let Some(end) = after.find("</Key>") {
            keys.push(xml_unescape(&after[..end]));
            rest = &after[end + 6..];
        } else {
            break;
        }
    }
    keys
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn aws_encode_path(s: &str) -> String {
    utf8_percent_encode(s, AWS_PATH_SET).to_string()
}

fn aws_encode_query(s: &str) -> String {
    utf8_percent_encode(s, AWS_QUERY_SET).to_string()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key length always valid");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn truncate_err(s: &str) -> &str {
    let max = s.len().min(200);
    &s[..max]
}
