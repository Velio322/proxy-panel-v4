use super::{dedup_tag, default_true, net, split_alpn, vless_encryption_value, vmess_cipher};
use crate::links::{
    apply_vless_route, format_ss2022_key, is_ip_literal, parse_port_range, SubEntry, SubError,
};
use crate::wire::Protocol;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// Remote or local `.srs` rule set entry for Sing-box 1.14+ `route.rule_set`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SrsRuleSet {
    pub tag: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_detour: Option<String>,
}

/// Options controlling Sing-box 1.14+ rendering.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SingboxRenderOptions {
    #[serde(default)]
    pub srs_rule_sets: Vec<SrsRuleSet>,
    #[serde(default = "default_true")]
    pub enable_dns_114: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_dns_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_dns_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_preset: Option<String>,
}

impl Default for SingboxRenderOptions {
    fn default() -> Self {
        Self {
            srs_rule_sets: Vec::new(),
            enable_dns_114: true,
            remote_dns_server: None,
            remote_dns_type: None,
            routing_preset: None,
        }
    }
}

fn is_xhttp_net(e: &SubEntry) -> bool {
    matches!(net(e), "xhttp" | "splithttp")
}

fn singbox_server(e: &SubEntry) -> &str {
    if let Some(ip) = e
        .resolved_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !e.is_cdn || e.security.as_deref() == Some("reality") {
            return ip;
        }
    }
    &e.host
}

fn is_valid_sni_host(candidate: &str) -> bool {
    !candidate.is_empty() && !is_ip_literal(candidate)
}

fn singbox_sni(e: &SubEntry) -> Option<String> {
    let raw = e
        .sni
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_sni_host(s));
    if e.security.as_deref() == Some("reality") {
        return Some(raw.unwrap_or("www.google.com").to_string());
    }
    raw.map(ToString::to_string)
}

fn singbox_utls_fingerprint(e: &SubEntry) -> Option<String> {
    let raw = e
        .fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_reality_or_xhttp = e.security.as_deref() == Some("reality") || is_xhttp_net(e);
    if is_reality_or_xhttp {
        // Keep the fingerprint configured on the inbound (`fp` in share links) verbatim
        // so every format carries the same TLS/Reality identity; fall back to Xray's
        // default `chrome` only when the inbound stores no fingerprint.
        return Some(raw.unwrap_or("chrome").to_string());
    }
    raw.map(ToString::to_string)
}

fn extract_xhttp_padding(e: &SubEntry) -> String {
    if let Some(Value::Object(extra)) = e.xhttp_extra.as_ref() {
        if let Some(val) = extra
            .get("xPaddingBytes")
            .or_else(|| extra.get("x_padding_bytes"))
        {
            if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return s.to_string();
            }
            if let Some(n) = val.as_u64() {
                return n.to_string();
            }
        }
    }
    "100-1000".to_string()
}

fn format_singbox_ech_config_pem(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("-----BEGIN ECH CONFIGS-----") {
        trimmed.to_string()
    } else {
        format!("-----BEGIN ECH CONFIGS-----\n{trimmed}\n-----END ECH CONFIGS-----")
    }
}

fn singbox_naive_tls(e: &SubEntry) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    if let Some(sni) = singbox_sni(e).or_else(|| {
        let h = e.host.trim();
        (!h.is_empty()).then(|| h.to_string())
    }) {
        tls.insert("server_name".into(), json!(sni));
    }
    if e.allow_insecure {
        tls.insert("insecure".into(), json!(true));
    }
    if let Some(ref ech) = e.ech_config {
        if !ech.trim().is_empty() {
            tls.insert(
                "ech".into(),
                json!({
                    "enabled": true,
                    "config": [format_singbox_ech_config_pem(ech)],
                }),
            );
        }
    }
    Value::Object(tls)
}

fn singbox_tls(e: &SubEntry) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    if let Some(sni) = singbox_sni(e) {
        tls.insert("server_name".into(), json!(sni));
    }
    if e.allow_insecure && e.security.as_deref() != Some("reality") {
        tls.insert("insecure".into(), json!(true));
    }
    let alpn = split_alpn(e.alpn.as_ref());
    if !alpn.is_empty() {
        tls.insert("alpn".into(), json!(alpn));
    } else if is_xhttp_net(e) {
        tls.insert("alpn".into(), json!(["h2", "http/1.1"]));
    }
    if e.security.as_deref() == Some("reality") {
        tls.insert(
            "reality".into(),
            json!({
                "enabled": true,
                "public_key": e.public_key.clone().unwrap_or_default(),
                "short_id": e.short_id.clone().unwrap_or_default(),
            }),
        );
    }
    if let Some(fp) = singbox_utls_fingerprint(e) {
        tls.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": fp,
            }),
        );
    }
    if let Some(ref ech) = e.ech_config {
        if !ech.trim().is_empty() {
            tls.insert(
                "ech".into(),
                json!({
                    "enabled": true,
                    "config": [format_singbox_ech_config_pem(ech)],
                }),
            );
        }
    }
    Value::Object(tls)
}

fn singbox_transport(e: &SubEntry) -> Option<Value> {
    match net(e) {
        "ws" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("ws"));
            t.insert(
                "path".into(),
                json!(e
                    .ws_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .unwrap_or_else(|| "/".into())),
            );
            if let Some(ref h) = e.ws_host {
                t.insert("headers".into(), json!({ "Host": h }));
            }
            Some(Value::Object(t))
        }
        "grpc" => Some(json!({
            "type": "grpc",
            "service_name": e.grpc_service_name.clone().unwrap_or_default(),
        })),
        "httpupgrade" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("httpupgrade"));
            t.insert(
                "path".into(),
                json!(e
                    .httpupgrade_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .unwrap_or_else(|| "/".into())),
            );
            if let Some(ref h) = e.httpupgrade_host {
                t.insert("host".into(), json!(h));
            }
            Some(Value::Object(t))
        }
        "xhttp" | "splithttp" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("xhttp"));
            let path = e
                .xhttp_path
                .as_deref()
                .or(e.stream_path.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/");
            t.insert("path".into(), json!(path));
            let mode = match e.xhttp_mode.as_deref().map(str::trim) {
                Some("packet-up") => "packet-up",
                Some("stream-up") => "stream-up",
                Some("stream-one") => "stream-one",
                _ => "packet-up",
            };
            t.insert("mode".into(), json!(mode));
            t.insert("x_padding_bytes".into(), json!(extract_xhttp_padding(e)));
            let host = if e.security.as_deref() == Some("reality") {
                e.xhttp_host
                    .as_deref()
                    .map(str::trim)
                    .filter(|h| is_valid_sni_host(h))
                    .map(ToString::to_string)
                    .or_else(|| singbox_sni(e))
            } else {
                e.xhttp_host
                    .as_deref()
                    .map(str::trim)
                    .filter(|h| !h.is_empty())
                    .map(ToString::to_string)
            };
            if let Some(h) = host {
                t.insert("host".into(), json!(h));
            }
            if let Some(Value::Object(extra)) = e.xhttp_extra.as_ref() {
                if let Some(hdrs) = extra.get("headers").and_then(Value::as_object) {
                    if !hdrs.is_empty() {
                        t.insert("headers".into(), Value::Object(hdrs.clone()));
                    }
                }
                if extra
                    .get("noGRPCHeader")
                    .or_else(|| extra.get("no_grpc_header"))
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    t.insert("no_grpc_header".into(), json!(true));
                }
            }
            Some(Value::Object(t))
        }
        "h2" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("http"));
            t.insert(
                "path".into(),
                json!(e
                    .h2_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .unwrap_or_else(|| "/".into())),
            );
            if let Some(ref h) = e.h2_host {
                t.insert("host".into(), json!([h]));
            }
            Some(Value::Object(t))
        }
        _ => None,
    }
}

fn contiguous_singbox_port_ranges(ports: &[u16]) -> Vec<String> {
    if ports.is_empty() {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut start = ports[0];
    let mut prev = ports[0];
    for &p in &ports[1..] {
        if p == prev + 1 {
            prev = p;
        } else {
            ranges.push(format!("{start}:{prev}"));
            start = p;
            prev = p;
        }
    }
    ranges.push(format!("{start}:{prev}"));
    ranges
}

pub(crate) fn singbox_outbound(e: &SubEntry, uname: &str) -> Result<Option<Value>, SubError> {
    let mut out = Map::new();
    let server = singbox_server(e);
    match e.protocol {
        Protocol::Vless => {
            // Sing-box 1.14 rejects `encryption` on VLESS outbounds; skip VLESS-PQ entries cleanly.
            if vless_encryption_value(e).is_some() {
                return Ok(None);
            }
            let uuid = if let Some(ref rid) = e.vless_route_id {
                apply_vless_route(&e.uuid, rid)?
            } else {
                e.uuid.clone()
            };
            out.insert("type".into(), json!("vless"));
            out.insert("tag".into(), json!(uname));
            out.insert("server".into(), json!(server));
            out.insert("server_port".into(), json!(e.port));
            out.insert("uuid".into(), json!(uuid));
            if !is_xhttp_net(e) {
                out.insert("packet_encoding".into(), json!("xudp"));
                if let Some(ref flow) = e.flow {
                    let trimmed = flow.trim();
                    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
                        out.insert("flow".into(), json!(trimmed));
                    }
                }
            }
            if e.is_tls() {
                out.insert("tls".into(), singbox_tls(e));
            }
            if let Some(tr) = singbox_transport(e) {
                out.insert("transport".into(), tr);
            }
            Ok(Some(Value::Object(out)))
        }
        Protocol::Vmess => {
            out.insert("type".into(), json!("vmess"));
            out.insert("tag".into(), json!(uname));
            out.insert("server".into(), json!(server));
            out.insert("server_port".into(), json!(e.port));
            out.insert("uuid".into(), json!(e.uuid));
            out.insert("security".into(), json!(vmess_cipher(e)));
            out.insert("alter_id".into(), json!(e.alter_id));
            out.insert("packet_encoding".into(), json!("xudp"));
            if e.is_tls() {
                out.insert("tls".into(), singbox_tls(e));
            }
            if let Some(tr) = singbox_transport(e) {
                out.insert("transport".into(), tr);
            }
            Ok(Some(Value::Object(out)))
        }
        Protocol::Trojan => {
            out.insert("type".into(), json!("trojan"));
            out.insert("tag".into(), json!(uname));
            out.insert("server".into(), json!(server));
            out.insert("server_port".into(), json!(e.port));
            out.insert("password".into(), json!(e.password));
            out.insert("tls".into(), singbox_tls(e));
            if let Some(tr) = singbox_transport(e) {
                out.insert("transport".into(), tr);
            }
            Ok(Some(Value::Object(out)))
        }
        Protocol::Shadowsocks => {
            out.insert("type".into(), json!("shadowsocks"));
            out.insert("tag".into(), json!(uname));
            out.insert("server".into(), json!(server));
            out.insert("server_port".into(), json!(e.port));
            out.insert(
                "method".into(),
                json!(e.method.as_deref().unwrap_or("aes-256-gcm")),
            );
            out.insert("password".into(), json!(format_ss2022_key(e)));
            Ok(Some(Value::Object(out)))
        }
        Protocol::Hysteria2 => {
            out.insert("type".into(), json!("hysteria2"));
            out.insert("tag".into(), json!(uname));
            out.insert("server".into(), json!(server));
            if let Some(ref pr) = e.port_range {
                let ports = parse_port_range(pr)?;
                if ports.len() > 1 {
                    out.insert(
                        "server_ports".into(),
                        json!(contiguous_singbox_port_ranges(&ports)),
                    );
                    out.insert("hop_interval".into(), json!("30s"));
                } else if ports.len() == 1 {
                    out.insert("server_port".into(), json!(ports[0]));
                } else {
                    out.insert("server_port".into(), json!(e.port));
                }
            } else {
                out.insert("server_port".into(), json!(e.port));
            }
            out.insert("password".into(), json!(e.password));
            if let Some(up) = e.upload_mbps {
                out.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = e.download_mbps {
                out.insert("down_mbps".into(), json!(down));
            }
            if let Some(ref obfs) = e.obfs_type {
                if obfs != "none" && !obfs.is_empty() {
                    out.insert(
                        "obfs".into(),
                        json!({
                            "type": obfs,
                            "password": e.obfs_password.clone().unwrap_or_default(),
                        }),
                    );
                }
            }
            out.insert("tls".into(), singbox_tls(e));
            Ok(Some(Value::Object(out)))
        }
        Protocol::Tuic => {
            out.insert("type".into(), json!("tuic"));
            out.insert("tag".into(), json!(uname));
            out.insert("server".into(), json!(server));
            out.insert("server_port".into(), json!(e.port));
            out.insert("uuid".into(), json!(e.uuid));
            out.insert("password".into(), json!(e.password));
            out.insert(
                "congestion_control".into(),
                json!(e.congestion_control.as_deref().unwrap_or("bbr")),
            );
            out.insert(
                "udp_relay_mode".into(),
                json!(e.tuic_udp_relay_mode.as_deref().unwrap_or("native")),
            );
            out.insert("zero_rtt_handshake".into(), json!(e.zero_rtt));
            if let Some(ref at) = e.tuic_auth_timeout {
                if !at.trim().is_empty() {
                    out.insert("auth_timeout".into(), json!(at));
                }
            }
            if let Some(ref hb) = e.tuic_heartbeat {
                if !hb.trim().is_empty() {
                    out.insert("heartbeat".into(), json!(hb));
                }
            }
            out.insert("tls".into(), singbox_tls(e));
            Ok(Some(Value::Object(out)))
        }
        Protocol::Anytls => {
            out.insert("type".into(), json!("anytls"));
            out.insert("tag".into(), json!(uname));
            out.insert("server".into(), json!(server));
            out.insert("server_port".into(), json!(e.port));
            out.insert("password".into(), json!(e.password));
            out.insert("udp_over_tcp".into(), json!(true));
            if let Some(ref chk) = e.anytls_idle_check {
                if !chk.trim().is_empty() {
                    out.insert("idle_session_check_interval".into(), json!(chk));
                }
            }
            if let Some(ref to) = e.anytls_idle_timeout {
                if !to.trim().is_empty() {
                    out.insert("idle_session_timeout".into(), json!(to));
                }
            }
            if let Some(min) = e.anytls_min_idle {
                out.insert("min_idle_session".into(), json!(min));
            }
            out.insert("tls".into(), singbox_tls(e));
            Ok(Some(Value::Object(out)))
        }
        Protocol::Shadowtls => {
            out.insert("type".into(), json!("shadowtls"));
            out.insert("tag".into(), json!(uname));
            out.insert("server".into(), json!(server));
            out.insert("server_port".into(), json!(e.port));
            out.insert("version".into(), json!(e.shadowtls_version.unwrap_or(3)));
            out.insert(
                "password".into(),
                json!(e.shadowtls_password.as_deref().unwrap_or(&e.password)),
            );
            if let Some(ref detour) = e.shadowtls_detour {
                if !detour.trim().is_empty() {
                    out.insert("detour".into(), json!(detour));
                }
            }
            out.insert("tls".into(), singbox_tls(e));
            Ok(Some(Value::Object(out)))
        }
        Protocol::Naiveproxy => {
            out.insert("type".into(), json!("naive"));
            out.insert("tag".into(), json!(uname));
            out.insert("server".into(), json!(server));
            out.insert("server_port".into(), json!(e.port));
            out.insert("username".into(), json!(e.username));
            out.insert("password".into(), json!(e.password));
            out.insert(
                "udp_over_tcp".into(),
                json!({
                    "enabled": true,
                    "version": 2
                }),
            );
            if e.naive_proto
                .as_deref()
                .is_some_and(|np| matches!(np.trim().to_ascii_lowercase().as_str(), "quic" | "h3"))
            {
                out.insert("quic".into(), json!(true));
                out.insert("quic_congestion_control".into(), json!("bbr"));
            }
            if let Some(n) = e.naive_concurrency.filter(|n| *n > 0) {
                out.insert("insecure_concurrency".into(), json!(n));
            }
            out.insert("tls".into(), singbox_naive_tls(e));
            Ok(Some(Value::Object(out)))
        }
        Protocol::Mieru | Protocol::Tgweb => Ok(None),
    }
}

/// Renders an outbounds-only Sing-box JSON document (`{"outbounds": [...]}`) for OpenWrt/Podkop.
pub fn render_singbox_outbounds(entries: &[SubEntry]) -> Result<String, SubError> {
    let mut outbounds = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for e in entries {
        let uname = dedup_tag(&mut seen, &e.tag);
        if let Some(ob) = singbox_outbound(e, &uname)? {
            outbounds.push(ob);
        }
    }
    serde_json::to_string_pretty(&json!({ "outbounds": outbounds }))
        .map_err(|err| SubError::Invalid(format!("Sing-box JSON serialization failed: {err}")))
}

/// Renders Sing-box 1.14+ JSON with default options.
pub fn render_singbox(entries: &[SubEntry]) -> Result<String, SubError> {
    render_singbox_with_options(entries, &SingboxRenderOptions::default())
}

/// Renders Sing-box 1.14+ JSON with optional `.srs` rule sets and DNS `evaluate`/`match_response`.
pub fn render_singbox_with_options(
    entries: &[SubEntry],
    opts: &SingboxRenderOptions,
) -> Result<String, SubError> {
    let mut proxy_outbounds: Vec<Value> = Vec::new();
    let mut tags: Vec<Value> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();

    for e in entries {
        let candidate = dedup_tag(&mut seen, &e.tag);
        if let Some(ob) = singbox_outbound(e, &candidate)? {
            tags.push(json!(candidate));
            proxy_outbounds.push(ob);
        }
    }

    if !entries.is_empty() && proxy_outbounds.is_empty() {
        return Err(SubError::Unsupported(
            "Mieru/TGWEB/VLESS-PQ require dedicated clients; request native JSON or Mihomo/Xray instead".into(),
        ));
    }

    let auto_outbounds = if tags.is_empty() {
        vec![json!("direct")]
    } else {
        tags.clone()
    };
    let selector_outbounds = if tags.is_empty() {
        vec![json!("direct")]
    } else {
        let mut s = vec![json!("auto")];
        s.extend(tags);
        s.push(json!("direct"));
        s
    };

    let mut outbounds = vec![
        json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": selector_outbounds,
            "default": if proxy_outbounds.is_empty() { "direct" } else { "auto" },
        }),
        json!({
            "type": "urltest",
            "tag": "auto",
            "outbounds": auto_outbounds,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "3m",
        }),
    ];
    outbounds.extend(proxy_outbounds);
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let rule_sets: Vec<Value> = opts
        .srs_rule_sets
        .iter()
        .map(|rs| {
            json!({
                "tag": rs.tag,
                "type": "remote",
                "format": "binary",
                "url": rs.url,
                "download_detour": rs.download_detour.as_deref().unwrap_or("proxy"),
            })
        })
        .collect();

    let preset = opts
        .routing_preset
        .as_deref()
        .map(str::trim)
        .unwrap_or("default")
        .to_ascii_lowercase();
    let is_all_proxy = preset == "all-proxy";
    let is_ru_bypass = preset == "ru-bypass";

    let mut route_rules = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": "direct" }),
    ];
    let geoip_tags: Vec<String> = opts
        .srs_rule_sets
        .iter()
        .filter(|rs| rs.tag.contains("geoip"))
        .map(|rs| rs.tag.clone())
        .collect();
    let geosite_tags: Vec<String> = opts
        .srs_rule_sets
        .iter()
        .filter(|rs| rs.tag.contains("geosite"))
        .map(|rs| rs.tag.clone())
        .collect();
    if !is_all_proxy && (!geoip_tags.is_empty() || !geosite_tags.is_empty()) {
        let mut combined = geosite_tags.clone();
        combined.extend(geoip_tags.clone());
        route_rules.push(json!({
            "rule_set": combined,
            "outbound": "direct",
        }));
    }
    if is_ru_bypass {
        route_rules.push(json!({
            "domain_suffix": [".ru", ".su", ".xn--p1ai", ".by", ".kz"],
            "outbound": "direct",
        }));
    }

    let remote_dns_server = opts
        .remote_dns_server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1.1.1.1");
    let remote_dns_type = match opts
        .remote_dns_type
        .as_deref()
        .map(str::trim)
        .unwrap_or("https")
        .to_ascii_lowercase()
        .as_str()
    {
        "tls" | "dot" => "tls",
        "udp" => "udp",
        _ => "https",
    };

    let dns_block = if opts.enable_dns_114 {
        let mut dns_rules: Vec<Value> = Vec::new();
        if !is_all_proxy {
            if !geoip_tags.is_empty() {
                dns_rules.push(json!({
                    "rule_set": geoip_tags,
                    "action": "evaluate",
                    "server": "remote-dns",
                }));
                dns_rules.push(json!({
                    "match_response": true,
                    "rule_set": geoip_tags,
                    "action": "route",
                    "server": "local-dns",
                }));
            }
            if !geosite_tags.is_empty() {
                dns_rules.push(json!({
                    "rule_set": geosite_tags,
                    "action": "route",
                    "server": "local-dns",
                }));
            }
            if is_ru_bypass || dns_rules.is_empty() {
                dns_rules.push(json!({
                    "domain_suffix": [".cn", ".ir", ".ru", ".su", ".xn--p1ai"],
                    "action": "route",
                    "server": "local-dns",
                }));
            }
        }
        json!({
            "servers": [
                {
                    "tag": "remote-dns",
                    "type": remote_dns_type,
                    "server": remote_dns_server,
                    "detour": "proxy",
                },
                {
                    "tag": "local-dns",
                    "type": "local",
                }
            ],
            "rules": dns_rules,
        })
    } else {
        json!({})
    };

    let mut route_obj = Map::new();
    if !rule_sets.is_empty() {
        route_obj.insert("rule_set".into(), Value::Array(rule_sets));
    }
    route_obj.insert("rules".into(), Value::Array(route_rules));
    route_obj.insert("auto_detect_interface".into(), json!(true));
    if opts.enable_dns_114 {
        route_obj.insert("default_domain_resolver".into(), json!("local-dns"));
    }

    let mut root = Map::new();
    if opts.enable_dns_114 {
        root.insert("dns".into(), dns_block);
    }
    root.insert("outbounds".into(), Value::Array(outbounds));
    root.insert("route".into(), Value::Object(route_obj));

    serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|err| SubError::Invalid(format!("Sing-box JSON serialization failed: {err}")))
}
