use super::{dedup_tag, net, split_alpn, vmess_cipher};
use crate::links::{apply_vless_route, format_ss2022_key, SubEntry, SubError};
use crate::wire::Protocol;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

fn xray_stream_settings(e: &SubEntry) -> Value {
    let network = net(e);
    let security = e.security.as_deref().unwrap_or("none");
    let mut stream = Map::new();
    stream.insert("network".into(), json!(network));
    stream.insert("security".into(), json!(security));

    if security == "tls" {
        let mut tls = Map::new();
        if let Some(ref sni) = e.sni {
            tls.insert("serverName".into(), json!(sni));
        }
        if let Some(ref fp) = e.fingerprint {
            tls.insert("fingerprint".into(), json!(fp));
        }
        let alpn = split_alpn(e.alpn.as_ref());
        if !alpn.is_empty() {
            tls.insert("alpn".into(), json!(alpn));
        }
        // Xray 26 removed `allowInsecure`; use `pinnedPeerCertSha256` / `verifyPeerCertByName`
        if let Some(ref pcs) = e.pinned_peer_sha256 {
            tls.insert("pinnedPeerCertSha256".into(), json!(pcs));
        }
        if let Some(ref vcn) = e.verify_peer_cert_by_name {
            tls.insert("verifyPeerCertByName".into(), json!(vcn));
        }
        if let Some(ref ech) = e.ech_config {
            tls.insert("echConfigList".into(), json!(ech));
        }
        stream.insert("tlsSettings".into(), Value::Object(tls));
    } else if security == "reality" {
        let mut reality = Map::new();
        if let Some(ref sni) = e.sni {
            reality.insert("serverName".into(), json!(sni));
        }
        if let Some(ref fp) = e.fingerprint {
            reality.insert("fingerprint".into(), json!(fp));
        }
        reality.insert(
            "publicKey".into(),
            json!(e.public_key.clone().unwrap_or_default()),
        );
        reality.insert(
            "shortId".into(),
            json!(e.short_id.clone().unwrap_or_default()),
        );
        reality.insert(
            "spiderX".into(),
            json!(e.spider_x.clone().unwrap_or_default()),
        );
        if let Some(pqv) = e
            .mldsa65_verify
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            reality.insert("mldsa65Verify".into(), json!(pqv));
        }
        stream.insert("realitySettings".into(), Value::Object(reality));
    }

    match network {
        "ws" => {
            let mut ws = Map::new();
            ws.insert(
                "path".into(),
                json!(e
                    .ws_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .unwrap_or_else(|| "/".into())),
            );
            if let Some(ref h) = e.ws_host {
                ws.insert("host".into(), json!(h));
            }
            stream.insert("wsSettings".into(), Value::Object(ws));
        }
        "grpc" => {
            stream.insert(
                "grpcSettings".into(),
                json!({
                    "serviceName": e.grpc_service_name.clone().unwrap_or_default(),
                    "multiMode": e.grpc_multi_mode,
                }),
            );
        }
        "httpupgrade" => {
            let mut hu = Map::new();
            hu.insert(
                "path".into(),
                json!(e
                    .httpupgrade_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .unwrap_or_else(|| "/".into())),
            );
            if let Some(ref h) = e.httpupgrade_host {
                hu.insert("host".into(), json!(h));
            }
            stream.insert("httpupgradeSettings".into(), Value::Object(hu));
        }
        "xhttp" => {
            let mut xh = Map::new();
            xh.insert(
                "path".into(),
                json!(e
                    .xhttp_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "/".into())),
            );
            if let Some(ref h) = e.xhttp_host {
                xh.insert("host".into(), json!(h));
            }
            if let Some(ref m) = e.xhttp_mode {
                xh.insert("mode".into(), json!(m));
            }
            if let Some(ref extra) = e.xhttp_extra {
                xh.insert("extra".into(), extra.clone());
            }
            stream.insert("xhttpSettings".into(), Value::Object(xh));
        }
        "h2" => {
            let mut h2 = Map::new();
            h2.insert(
                "path".into(),
                json!(e
                    .h2_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .unwrap_or_else(|| "/".into())),
            );
            if let Some(ref h) = e.h2_host {
                h2.insert("host".into(), json!([h]));
            }
            stream.insert("httpSettings".into(), Value::Object(h2));
        }
        "kcp" => {
            let mut kcp = Map::new();
            kcp.insert(
                "header".into(),
                json!({ "type": e.kcp_header_type.as_deref().unwrap_or("none") }),
            );
            if let Some(ref seed) = e.kcp_seed {
                if !seed.is_empty() {
                    kcp.insert("seed".into(), json!(seed));
                }
            }
            stream.insert("kcpSettings".into(), Value::Object(kcp));
        }
        "tcp" | "raw" if e.tcp_header_type.as_deref() == Some("http") => {
            let mut headers = Map::new();
            if let Some(ref h) = e.tcp_header_host {
                headers.insert("Host".into(), json!([h]));
            }
            stream.insert(
                "tcpSettings".into(),
                json!({
                    "header": {
                        "type": "http",
                        "request": {
                            "path": [e.tcp_header_path.as_deref().unwrap_or("/")],
                            "headers": headers
                        }
                    }
                }),
            );
        }
        _ => {}
    }

    if e.fragment.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        stream.insert("sockopt".into(), json!({ "dialerProxy": "fragment" }));
    }

    if let Some(ref fm) = e.final_mask {
        stream.insert("finalmask".into(), fm.clone());
    }
    Value::Object(stream)
}

pub(super) fn xray_outbounds_list(entries: &[SubEntry]) -> Result<Vec<Value>, SubError> {
    let mut outbounds = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();

    for e in entries {
        let tag = dedup_tag(&mut seen, &e.tag);
        match e.protocol {
            Protocol::Vless => {
                let uuid = if let Some(ref rid) = e.vless_route_id {
                    apply_vless_route(&e.uuid, rid)?
                } else {
                    e.uuid.clone()
                };
                outbounds.push(json!({
                    "tag": tag,
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": e.host,
                            "port": e.port,
                            "users": [{
                                "id": uuid,
                                "encryption": e.vless_enc.as_deref().unwrap_or("none"),
                                "flow": e.flow.clone().unwrap_or_default(),
                            }]
                        }]
                    },
                    "streamSettings": xray_stream_settings(e),
                }));
            }
            Protocol::Vmess => {
                outbounds.push(json!({
                    "tag": tag,
                    "protocol": "vmess",
                    "settings": {
                        "vnext": [{
                            "address": e.host,
                            "port": e.port,
                            "users": [{
                                "id": e.uuid,
                                "alterId": e.alter_id,
                                "security": vmess_cipher(e),
                            }]
                        }]
                    },
                    "streamSettings": xray_stream_settings(e),
                }));
            }
            Protocol::Trojan => {
                outbounds.push(json!({
                    "tag": tag,
                    "protocol": "trojan",
                    "settings": {
                        "servers": [{
                            "address": e.host,
                            "port": e.port,
                            "password": e.password,
                        }]
                    },
                    "streamSettings": xray_stream_settings(e),
                }));
            }
            Protocol::Shadowsocks => {
                outbounds.push(json!({
                    "tag": tag,
                    "protocol": "shadowsocks",
                    "settings": {
                        "servers": [{
                            "address": e.host,
                            "port": e.port,
                            "method": e.method.as_deref().unwrap_or("aes-256-gcm"),
                            "password": format_ss2022_key(e),
                        }]
                    },
                }));
            }
            Protocol::Hysteria2 => {
                let mut tls = Map::new();
                tls.insert("serverName".into(), json!(e.sni.clone().unwrap_or_default()));
                if let Some(ref pcs) = e.pinned_peer_sha256 {
                    tls.insert("pinnedPeerCertSha256".into(), json!(pcs));
                }
                if let Some(ref vcn) = e.verify_peer_cert_by_name {
                    tls.insert("verifyPeerCertByName".into(), json!(vcn));
                }
                outbounds.push(json!({
                    "tag": tag,
                    "protocol": "hysteria",
                    "settings": {
                        "version": 2,
                        "address": e.host,
                        "port": e.port,
                    },
                    "streamSettings": {
                        "network": "hysteria",
                        "hysteriaSettings": {
                            "version": 2,
                            "auth": e.password,
                        },
                        "security": "tls",
                        "tlsSettings": tls
                    }
                }));
            }
            _ => {}
        }
    }
    Ok(outbounds)
}

/// Renders standard V2Ray/Xray JSON configuration (`SubFormat::Original`).
pub fn render_original(entries: &[SubEntry]) -> Result<String, SubError> {
    let mut outbounds = xray_outbounds_list(entries)?;
    if !entries.is_empty() && outbounds.is_empty() {
        return Err(SubError::Unsupported(
            "No Xray-compatible entries available for original JSON export".into(),
        ));
    }
    outbounds.push(json!({ "protocol": "freedom", "tag": "direct" }));
    outbounds.push(json!({ "protocol": "blackhole", "tag": "block" }));

    if let Some(frag_spec) = entries
        .iter()
        .find_map(|e| e.fragment.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    {
        let mut parts = frag_spec.split(',').map(str::trim);
        let packets = parts.next().filter(|s| !s.is_empty()).unwrap_or("tlshello");
        let length = parts.next().filter(|s| !s.is_empty()).unwrap_or("10-20");
        let interval = parts.next().filter(|s| !s.is_empty()).unwrap_or("10-20");
        outbounds.push(json!({
            "tag": "fragment",
            "protocol": "freedom",
            "settings": {
                "fragment": {
                    "packets": packets,
                    "length": length,
                    "interval": interval
                }
            }
        }));
    }

    let doc = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "port": 10808,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": { "udp": true },
        }],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [],
        }
    });

    serde_json::to_string_pretty(&doc)
        .map_err(|err| SubError::Invalid(format!("Original Xray JSON serialization failed: {err}")))
}
