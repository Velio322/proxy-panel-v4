use crate::error::{AppError, AppResult};
use crate::net::is_private_or_loopback_ip;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, ProtocolVersion, SignatureScheme};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SniProbeResult {
    pub target: String,
    pub sni: String,
    pub resolved_ip: Option<String>,
    pub reachable: bool,
    pub tls13: bool,
    pub tls_version: Option<String>,
    pub alpn: Option<String>,
    pub h2: bool,
    pub cert_valid_time: bool,
    pub sni_matches_cert: bool,
    pub cert_subject: Option<String>,
    pub cert_issuer: Option<String>,
    pub cert_san: Vec<String>,
    pub cert_not_after: Option<String>,
    pub latency_ms: u64,
    pub suitable: bool,
    pub issues: Vec<String>,
}

#[derive(Debug)]
struct InspectingCertVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InspectingCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Inspection verifier allows the TLS handshake to complete so we can inspect
        // TLS version, ALPN, validity timestamps, and SAN/CN matching directly.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Parses `"example.com:443"`, `"example.com"`, or `"[2606:4700::1]:443"` into `(host, port)`.
pub fn parse_target_host_port(raw: &str) -> AppResult<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) || trimmed.contains("://") {
        return Err(AppError::validation(
            "target",
            "Target must look like 'example.com:443' or 'example.com'",
        ));
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(AppError::validation("target", "Invalid IPv6 bracket target"));
        };
        if host.is_empty() {
            return Err(AppError::validation("target", "Empty target host"));
        }
        let port = if after.is_empty() {
            443
        } else if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| AppError::validation("target", "Invalid target port"))?
        } else {
            return Err(AppError::validation("target", "Invalid target suffix"));
        };
        return Ok((host.to_string(), port));
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        // Distinguish host:port from bare IPv6 literal
        if !host.contains(':') {
            let h = host.trim();
            if h.is_empty() {
                return Err(AppError::validation("target", "Empty target host"));
            }
            let port = port_str
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| AppError::validation("target", "Invalid target port"))?;
            return Ok((h.to_string(), port));
        }
    }

    Ok((trimmed.to_string(), 443))
}

fn match_dns_pattern(sni: &str, pattern: &str) -> bool {
    let s = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || p.is_empty() {
        return false;
    }
    if s == p {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if let Some((_, rest)) = s.split_once('.') {
            return rest == suffix;
        }
    }
    false
}

/// Checks whether `sni` matches either a SAN DNS entry or (fallback) the certificate CN.
pub fn hostname_matches_cert(sni: &str, cn: Option<&str>, sans: &[String]) -> bool {
    if sans.iter().any(|san| match_dns_pattern(sni, san)) {
        return true;
    }
    if sans.is_empty() {
        if let Some(cn_val) = cn {
            return match_dns_pattern(sni, cn_val);
        }
    }
    false
}

pub async fn probe_reality_target(
    target: &str,
    sni_override: Option<&str>,
) -> AppResult<SniProbeResult> {
    let (host, port) = parse_target_host_port(target)?;
    let sni = sni_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host)
        .to_string();

    let resolved: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| AppError::validation("target", "DNS lookup timed out"))?
    .map_err(|e| AppError::validation("target", format!("DNS lookup failed: {e}")))?
    .collect();

    if resolved.is_empty() {
        return Err(AppError::validation(
            "target",
            "Target resolved to zero addresses",
        ));
    }

    let public_addr = resolved
        .into_iter()
        .find(|addr| !is_private_or_loopback_ip(&addr.ip()))
        .ok_or_else(|| {
            AppError::validation(
                "target",
                "Refusing to probe private or loopback address",
            )
        })?;

    let resolved_ip = Some(public_addr.ip().to_string());
    let fail_result = |msg: String, elapsed: u64| -> SniProbeResult {
        SniProbeResult {
            target: format!("{host}:{port}"),
            sni: sni.clone(),
            resolved_ip: resolved_ip.clone(),
            reachable: false,
            tls13: false,
            tls_version: None,
            alpn: None,
            h2: false,
            cert_valid_time: false,
            sni_matches_cert: false,
            cert_subject: None,
            cert_issuer: None,
            cert_san: Vec::new(),
            cert_not_after: None,
            latency_ms: elapsed,
            suitable: false,
            issues: vec![msg],
        }
    };

    let server_name = ServerName::try_from(sni.clone())
        .map_err(|_| AppError::validation("sni", "SNI must be a valid DNS hostname or IP"))?;

    let started = Instant::now();
    let tcp = match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(public_addr)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return Ok(fail_result(
                format!("TCP connect failed: {e}"),
                started.elapsed().as_millis() as u64,
            ));
        }
        Err(_) => {
            return Ok(fail_result(
                "TCP connect timed out (5s)".to_string(),
                started.elapsed().as_millis() as u64,
            ));
        }
    };

    let provider = rustls::crypto::ring::default_provider();
    let algs = provider.signature_verification_algorithms;
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| AppError::internal(format!("rustls init: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InspectingCertVerifier { algs }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let connector = TlsConnector::from(Arc::new(cfg));
    let tls_stream = match tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Ok(fail_result(
                format!("TLS handshake failed: {e}"),
                started.elapsed().as_millis() as u64,
            ));
        }
        Err(_) => {
            return Ok(fail_result(
                "TLS handshake timed out (5s)".to_string(),
                started.elapsed().as_millis() as u64,
            ));
        }
    };

    let latency_ms = started.elapsed().as_millis() as u64;
    let (_, conn) = tls_stream.get_ref();

    let proto_ver = conn.protocol_version();
    let tls13 = proto_ver == Some(ProtocolVersion::TLSv1_3);
    let tls_version = proto_ver.map(|v| format!("{v:?}"));

    let alpn = conn
        .alpn_protocol()
        .map(|a| String::from_utf8_lossy(a).to_string());
    let h2 = alpn.as_deref() == Some("h2");

    let mut cert_valid_time = false;
    let mut sni_matches_cert = false;
    let mut cert_subject = None;
    let mut cert_issuer = None;
    let mut cert_san = Vec::new();
    let mut cert_not_after = None;
    let mut issues = Vec::new();

    if let Some(leaf) = conn.peer_certificates().and_then(|c| c.first()) {
        if let Ok((_, x509)) = parse_x509_certificate(leaf.as_ref()) {
            cert_subject = Some(x509.subject().to_string());
            cert_issuer = Some(x509.issuer().to_string());
            cert_valid_time = x509.validity().is_valid();
            cert_not_after = x509.validity().not_after.to_rfc2822().ok();
            let cn = x509
                .subject()
                .iter_common_name()
                .next()
                .and_then(|attr| attr.as_str().ok())
                .map(ToString::to_string);
            if let Ok(Some(san_ext)) = x509.subject_alternative_name() {
                for gn in &san_ext.value.general_names {
                    if let GeneralName::DNSName(dns) = gn {
                        cert_san.push((*dns).to_string());
                    }
                }
            }
            sni_matches_cert = hostname_matches_cert(&sni, cn.as_deref(), &cert_san);
        } else {
            issues.push("Failed to parse leaf X.509 certificate".to_string());
        }
    } else {
        issues.push("Server returned no certificate".to_string());
    }

    if !tls13 {
        issues.push(format!(
            "Target did not negotiate TLS 1.3 (got {})",
            tls_version.as_deref().unwrap_or("none")
        ));
    }
    if !h2 {
        issues.push(format!(
            "Target did not negotiate HTTP/2 ALPN (got {})",
            alpn.as_deref().unwrap_or("none")
        ));
    }
    if !cert_valid_time {
        issues.push("Server certificate is expired or not yet valid".to_string());
    }
    if !sni_matches_cert {
        issues.push(format!("Certificate SAN/CN does not match SNI '{sni}'"));
    }

    let suitable = tls13 && h2 && cert_valid_time && sni_matches_cert;

    Ok(SniProbeResult {
        target: format!("{host}:{port}"),
        sni,
        resolved_ip,
        reachable: true,
        tls13,
        tls_version,
        alpn,
        h2,
        cert_valid_time,
        sni_matches_cert,
        cert_subject,
        cert_issuer,
        cert_san,
        cert_not_after,
        latency_ms,
        suitable,
        issues,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_supports_host_port_and_ipv6() {
        assert_eq!(
            parse_target_host_port("www.microsoft.com:443").unwrap(),
            ("www.microsoft.com".into(), 443)
        );
        assert_eq!(
            parse_target_host_port("www.google.com").unwrap(),
            ("www.google.com".into(), 443)
        );
        assert_eq!(
            parse_target_host_port("[2606:4700::1]:8443").unwrap(),
            ("2606:4700::1".into(), 8443)
        );
        assert!(parse_target_host_port("https://example.com").is_err());
        assert!(parse_target_host_port("example.com:0").is_err());
        assert!(parse_target_host_port("").is_err());
    }

    #[test]
    fn hostname_matches_exact_and_wildcard_sans() {
        let sans = vec!["*.twitch.tv".to_string(), "example.com".to_string()];
        assert!(hostname_matches_cert("www.twitch.tv", None, &sans));
        assert!(hostname_matches_cert("EXAMPLE.COM", None, &sans));
        assert!(!hostname_matches_cert("a.b.twitch.tv", None, &sans));
        assert!(!hostname_matches_cert("evil.com", None, &sans));
        assert!(hostname_matches_cert(
            "fallback.local",
            Some("fallback.local"),
            &[]
        ));
    }

    #[tokio::test]
    async fn ssrf_blocks_loopback_and_link_local() {
        assert!(probe_reality_target("127.0.0.1:443", None).await.is_err());
        assert!(probe_reality_target("169.254.169.254:443", None)
            .await
            .is_err());
    }
}
