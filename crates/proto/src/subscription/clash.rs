use super::{dedup_tag, net, split_alpn, vless_encryption_value, vmess_cipher};
use crate::links::{apply_vless_route, format_ss2022_key, parse_port_range, SubEntry, SubError};
use crate::wire::Protocol;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

fn parse_duration_ms(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Some(v) = s.strip_suffix("ms") {
        return v.trim().parse::<u64>().ok();
    }
    if let Some(v) = s.strip_suffix('s') {
        return v.trim().parse::<u64>().ok().map(|n| n.saturating_mul(1000));
    }
    if let Some(v) = s.strip_suffix('m') {
        return v.trim().parse::<u64>().ok().map(|n| n.saturating_mul(60_000));
    }
    s.parse::<u64>().ok()
}

fn parse_duration_secs(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Some(v) = s.strip_suffix("ms") {
        return v.trim().parse::<u64>().ok().map(|n| (n / 1000).max(1));
    }
    if let Some(v) = s.strip_suffix('s') {
        return v.trim().parse::<u64>().ok();
    }
    if let Some(v) = s.strip_suffix('m') {
        return v.trim().parse::<u64>().ok().map(|n| n.saturating_mul(60));
    }
    s.parse::<u64>().ok()
}

fn insert_clash_transport(p: &mut Map<String, Value>, e: &SubEntry) {
    let network = net(e);
    match network {
        "ws" => {
            p.insert("network".into(), json!("ws"));
            let mut ws_opts = Map::new();
            ws_opts.insert(
                "path".into(),
                json!(e
                    .ws_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .unwrap_or_else(|| "/".into())),
            );
            if let Some(ref h) = e.ws_host {
                ws_opts.insert("headers".into(), json!({ "Host": h }));
            }
            p.insert("ws-opts".into(), Value::Object(ws_opts));
        }
        "httpupgrade" => {
            // Mihomo represents HTTPUpgrade via ws-opts + v2ray-http-upgrade: true
            p.insert("network".into(), json!("ws"));
            let mut ws_opts = Map::new();
            ws_opts.insert(
                "path".into(),
                json!(e
                    .httpupgrade_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .unwrap_or_else(|| "/".into())),
            );
            ws_opts.insert("v2ray-http-upgrade".into(), json!(true));
            if let Some(ref h) = e.httpupgrade_host {
                ws_opts.insert("headers".into(), json!({ "Host": h }));
            }
            p.insert("ws-opts".into(), Value::Object(ws_opts));
        }
        "grpc" => {
            p.insert("network".into(), json!("grpc"));
            p.insert(
                "grpc-opts".into(),
                json!({
                    "grpc-service-name": e.grpc_service_name.clone().unwrap_or_default(),
                }),
            );
        }
        "h2" => {
            p.insert("network".into(), json!("h2"));
            let mut h2_opts = Map::new();
            h2_opts.insert(
                "path".into(),
                json!(e
                    .h2_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .unwrap_or_else(|| "/".into())),
            );
            if let Some(ref h) = e.h2_host {
                h2_opts.insert("host".into(), json!([h]));
            }
            p.insert("h2-opts".into(), Value::Object(h2_opts));
        }
        "xhttp" => {
            p.insert("network".into(), json!("xhttp"));
            let mut xh_opts = Map::new();
            xh_opts.insert(
                "path".into(),
                json!(e
                    .xhttp_path
                    .clone()
                    .or_else(|| e.stream_path.clone())
                    .unwrap_or_else(|| "/".into())),
            );
            if let Some(ref h) = e.xhttp_host {
                xh_opts.insert("host".into(), json!(h));
            }
            if let Some(ref m) = e.xhttp_mode {
                xh_opts.insert("mode".into(), json!(m));
            }
            if let Some(Value::Object(extra)) = e.xhttp_extra.as_ref() {
                if let Some(hdrs) = extra.get("headers").filter(|v| v.is_object()) {
                    xh_opts.insert("headers".into(), hdrs.clone());
                }
                if let Some(v) = extra.get("noGRPCHeader").filter(|v| !v.is_null()) {
                    xh_opts.insert("no-grpc-header".into(), v.clone());
                }
                if let Some(v) = extra.get("xPaddingBytes").filter(|v| !v.is_null()) {
                    xh_opts.insert("x-padding-bytes".into(), v.clone());
                }
                if let Some(v) = extra.get("scMaxEachPostBytes").filter(|v| !v.is_null()) {
                    xh_opts.insert("sc-max-each-post-bytes".into(), v.clone());
                }
                if let Some(v) = extra.get("scMinPostsIntervalMs").filter(|v| !v.is_null()) {
                    xh_opts.insert("sc-min-posts-interval-ms".into(), v.clone());
                }
                if let Some(xmux) = extra.get("xmux").filter(|v| v.is_object()) {
                    xh_opts.insert("xmux".into(), xmux.clone());
                }
            }
            p.insert("xhttp-opts".into(), Value::Object(xh_opts));
        }
        "tcp" | "raw" if e.tcp_header_type.as_deref() == Some("http") => {
            p.insert("network".into(), json!("http"));
            let mut http_opts = Map::new();
            http_opts.insert(
                "path".into(),
                json!([e.tcp_header_path.as_deref().unwrap_or("/")]),
            );
            if let Some(ref h) = e.tcp_header_host {
                http_opts.insert("headers".into(), json!({ "Host": [h] }));
            }
            p.insert("http-opts".into(), Value::Object(http_opts));
        }
        other => {
            p.insert("network".into(), json!(other));
        }
    }
}

fn clash_mieru_proxy(e: &SubEntry, uname: &str, transport: &str) -> Value {
    let mut p = Map::new();
    p.insert("name".into(), json!(uname));
    p.insert("type".into(), json!("mieru"));
    p.insert("server".into(), json!(e.host));
    if let Some(ref pr) = e.mieru_port_range {
        let trimmed = pr.trim();
        if !trimmed.is_empty() {
            p.insert("port-range".into(), json!(trimmed));
        } else {
            p.insert("port".into(), json!(e.port));
        }
    } else {
        p.insert("port".into(), json!(e.port));
    }
    p.insert("transport".into(), json!(transport));
    p.insert("username".into(), json!(e.username));
    p.insert("password".into(), json!(e.password));
    let mux = e
        .mieru_multiplexing
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("MULTIPLEXING_LOW");
    p.insert("multiplexing".into(), json!(mux));
    if let Some(ref hm) = e.mieru_handshake_mode {
        let h = hm.trim();
        if !h.is_empty() {
            p.insert("handshake-mode".into(), json!(h));
        }
    }
    Value::Object(p)
}

fn clash_apply_tls_extras(p: &mut Map<String, Value>, e: &SubEntry) {
    if let Some(ref ip_ver) = e.mihomo_ip_version {
        if !ip_ver.trim().is_empty() {
            p.insert("ip-version".into(), json!(ip_ver.trim()));
        }
    }
    if let Some(ref pcs) = e.pinned_peer_sha256 {
        if !pcs.trim().is_empty() {
            p.insert("fingerprint".into(), json!(pcs.trim()));
        }
    }
    if let Some(ref ech) = e.ech_config {
        if !ech.trim().is_empty() {
            p.insert(
                "ech-opts".into(),
                json!({ "enable": true, "config": ech.trim() }),
            );
        }
    }
}

fn clash_proxy(e: &SubEntry, uname: &str) -> Result<Option<Value>, SubError> {
    let mut p = Map::new();
    match e.protocol {
        Protocol::Vless => {
            if net(e) == "kcp" {
                return Ok(None);
            }
            let uuid = if let Some(ref rid) = e.vless_route_id {
                apply_vless_route(&e.uuid, rid)?
            } else {
                e.uuid.clone()
            };
            p.insert("name".into(), json!(uname));
            p.insert("type".into(), json!("vless"));
            p.insert("server".into(), json!(e.host));
            p.insert("port".into(), json!(e.port));
            p.insert("uuid".into(), json!(uuid));
            p.insert("udp".into(), json!(true));
            p.insert("packet-encoding".into(), json!("xudp"));
            if let Some(ref flow) = e.flow {
                if !flow.is_empty() {
                    p.insert("flow".into(), json!(flow));
                }
            }
            if let Some(enc) = vless_encryption_value(e) {
                p.insert("encryption".into(), json!(enc));
            }
            p.insert("tls".into(), json!(e.is_tls()));
            p.insert("skip-cert-verify".into(), json!(e.allow_insecure));
            if let Some(ref sni) = e.sni {
                p.insert("servername".into(), json!(sni));
            }
            if let Some(ref fp) = e.fingerprint {
                p.insert("client-fingerprint".into(), json!(fp));
            }
            let alpn = split_alpn(e.alpn.as_ref());
            if !alpn.is_empty() {
                p.insert("alpn".into(), json!(alpn));
            }
            if e.security.as_deref() == Some("reality") {
                p.insert(
                    "reality-opts".into(),
                    json!({
                        "public-key": e.public_key.clone().unwrap_or_default(),
                        "short-id": e.short_id.clone().unwrap_or_default(),
                    }),
                );
            }
            clash_apply_tls_extras(&mut p, e);
            insert_clash_transport(&mut p, e);
            Ok(Some(Value::Object(p)))
        }
        Protocol::Vmess => {
            if net(e) == "kcp" {
                return Ok(None);
            }
            p.insert("name".into(), json!(uname));
            p.insert("type".into(), json!("vmess"));
            p.insert("server".into(), json!(e.host));
            p.insert("port".into(), json!(e.port));
            p.insert("uuid".into(), json!(e.uuid));
            p.insert("alterId".into(), json!(e.alter_id));
            p.insert("cipher".into(), json!(vmess_cipher(e)));
            p.insert("udp".into(), json!(true));
            p.insert("packet-encoding".into(), json!("xudp"));
            p.insert("tls".into(), json!(e.is_tls()));
            p.insert("skip-cert-verify".into(), json!(e.allow_insecure));
            if let Some(ref sni) = e.sni {
                p.insert("servername".into(), json!(sni));
            }
            if let Some(ref fp) = e.fingerprint {
                p.insert("client-fingerprint".into(), json!(fp));
            }
            let alpn = split_alpn(e.alpn.as_ref());
            if !alpn.is_empty() {
                p.insert("alpn".into(), json!(alpn));
            }
            clash_apply_tls_extras(&mut p, e);
            insert_clash_transport(&mut p, e);
            Ok(Some(Value::Object(p)))
        }
        Protocol::Trojan => {
            if net(e) == "kcp" {
                return Ok(None);
            }
            p.insert("name".into(), json!(uname));
            p.insert("type".into(), json!("trojan"));
            p.insert("server".into(), json!(e.host));
            p.insert("port".into(), json!(e.port));
            p.insert("password".into(), json!(e.password));
            p.insert("udp".into(), json!(true));
            p.insert("skip-cert-verify".into(), json!(e.allow_insecure));
            if let Some(ref sni) = e.sni {
                p.insert("sni".into(), json!(sni));
            }
            if let Some(ref fp) = e.fingerprint {
                p.insert("client-fingerprint".into(), json!(fp));
            }
            let alpn = split_alpn(e.alpn.as_ref());
            if !alpn.is_empty() {
                p.insert("alpn".into(), json!(alpn));
            }
            if e.security.as_deref() == Some("reality") {
                p.insert(
                    "reality-opts".into(),
                    json!({
                        "public-key": e.public_key.clone().unwrap_or_default(),
                        "short-id": e.short_id.clone().unwrap_or_default(),
                    }),
                );
            }
            clash_apply_tls_extras(&mut p, e);
            insert_clash_transport(&mut p, e);
            Ok(Some(Value::Object(p)))
        }
        Protocol::Shadowsocks => {
            p.insert("name".into(), json!(uname));
            p.insert("type".into(), json!("ss"));
            p.insert("server".into(), json!(e.host));
            p.insert("port".into(), json!(e.port));
            p.insert(
                "cipher".into(),
                json!(e.method.as_deref().unwrap_or("aes-256-gcm")),
            );
            p.insert("password".into(), json!(format_ss2022_key(e)));
            p.insert("udp".into(), json!(true));
            if let Some(ref st_pw) = e.shadowtls_password {
                p.insert("plugin".into(), json!("shadow-tls"));
                p.insert(
                    "plugin-opts".into(),
                    json!({
                        "host": e.sni.as_deref().unwrap_or(&e.host),
                        "password": st_pw,
                        "version": e.shadowtls_version.unwrap_or(3),
                    }),
                );
            }
            clash_apply_tls_extras(&mut p, e);
            Ok(Some(Value::Object(p)))
        }
        Protocol::Hysteria2 => {
            p.insert("name".into(), json!(uname));
            p.insert("type".into(), json!("hysteria2"));
            p.insert("server".into(), json!(e.host));
            p.insert("port".into(), json!(e.port));
            if let Some(ref pr) = e.port_range {
                parse_port_range(pr)?;
                p.insert("ports".into(), json!(pr));
                p.insert("hop-interval".into(), json!(30));
            }
            p.insert("password".into(), json!(e.password));
            if let Some(ref sni) = e.sni {
                p.insert("sni".into(), json!(sni));
            }
            p.insert("skip-cert-verify".into(), json!(e.allow_insecure));
            let alpn = split_alpn(e.alpn.as_ref());
            if !alpn.is_empty() {
                p.insert("alpn".into(), json!(alpn));
            }
            if let Some(ref obfs) = e.obfs_type {
                if obfs.eq_ignore_ascii_case("salamander") {
                    p.insert("obfs".into(), json!("salamander"));
                    p.insert(
                        "obfs-password".into(),
                        json!(e.obfs_password.clone().unwrap_or_default()),
                    );
                }
            }
            if let Some(up) = e.upload_mbps {
                p.insert("up".into(), json!(format!("{up} Mbps")));
            }
            if let Some(down) = e.download_mbps {
                p.insert("down".into(), json!(format!("{down} Mbps")));
            }
            clash_apply_tls_extras(&mut p, e);
            Ok(Some(Value::Object(p)))
        }
        Protocol::Tuic => {
            p.insert("name".into(), json!(uname));
            p.insert("type".into(), json!("tuic"));
            p.insert("server".into(), json!(e.host));
            p.insert("port".into(), json!(e.port));
            p.insert("uuid".into(), json!(e.uuid));
            p.insert("password".into(), json!(e.password));
            p.insert(
                "congestion-controller".into(),
                json!(e.congestion_control.as_deref().unwrap_or("bbr")),
            );
            p.insert(
                "udp-relay-mode".into(),
                json!(e.tuic_udp_relay_mode.as_deref().unwrap_or("native")),
            );
            p.insert("disable-sni".into(), json!(false));
            p.insert("skip-cert-verify".into(), json!(e.allow_insecure));
            if e.zero_rtt {
                p.insert("reduce-rtt".into(), json!(true));
            }
            if let Some(ref hb) = e.tuic_heartbeat {
                if let Some(ms) = parse_duration_ms(hb) {
                    p.insert("heartbeat-interval".into(), json!(ms));
                }
            }
            if let Some(ref sni) = e.sni {
                p.insert("sni".into(), json!(sni));
            }
            let alpn = split_alpn(e.alpn.as_ref());
            if !alpn.is_empty() {
                p.insert("alpn".into(), json!(alpn));
            }
            clash_apply_tls_extras(&mut p, e);
            Ok(Some(Value::Object(p)))
        }
        Protocol::Anytls => {
            p.insert("name".into(), json!(uname));
            p.insert("type".into(), json!("anytls"));
            p.insert("server".into(), json!(e.host));
            p.insert("port".into(), json!(e.port));
            p.insert("password".into(), json!(e.password));
            p.insert("udp".into(), json!(true));
            p.insert("skip-cert-verify".into(), json!(e.allow_insecure));
            if let Some(ref sni) = e.sni {
                p.insert("sni".into(), json!(sni));
            }
            if let Some(ref fp) = e.fingerprint {
                p.insert("client-fingerprint".into(), json!(fp));
            }
            let alpn = split_alpn(e.alpn.as_ref());
            if !alpn.is_empty() {
                p.insert("alpn".into(), json!(alpn));
            }
            if let Some(ref chk) = e.anytls_idle_check {
                if let Some(secs) = parse_duration_secs(chk) {
                    p.insert("idle-session-check-interval".into(), json!(secs));
                }
            }
            if let Some(ref to) = e.anytls_idle_timeout {
                if let Some(secs) = parse_duration_secs(to) {
                    p.insert("idle-session-timeout".into(), json!(secs));
                }
            }
            if let Some(min) = e.anytls_min_idle {
                p.insert("min-idle-session".into(), json!(min));
            }
            clash_apply_tls_extras(&mut p, e);
            Ok(Some(Value::Object(p)))
        }
        Protocol::Mieru => {
            let transport = match e
                .mieru_transport
                .as_deref()
                .unwrap_or("tcp")
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "udp" => "UDP",
                _ => "TCP",
            };
            Ok(Some(clash_mieru_proxy(e, uname, transport)))
        }
        Protocol::Naiveproxy => {
            p.insert("name".into(), json!(uname));
            p.insert("type".into(), json!("naive"));
            p.insert("server".into(), json!(e.host));
            p.insert("port".into(), json!(e.port));
            p.insert("username".into(), json!(e.username));
            p.insert("password".into(), json!(e.password));
            p.insert("udp".into(), json!(true));
            p.insert("udp-over-tcp".into(), json!(true));
            p.insert("skip-cert-verify".into(), json!(e.allow_insecure));
            if let Some(ref sni) = e.sni {
                if !sni.trim().is_empty() {
                    p.insert("sni".into(), json!(sni.trim()));
                }
            }
            if e.naive_proto
                .as_deref()
                .is_some_and(|np| matches!(np.trim().to_ascii_lowercase().as_str(), "quic" | "h3"))
            {
                p.insert("quic".into(), json!(true));
                p.insert("quic-congestion-control".into(), json!("bbr"));
            }
            if let Some(n) = e.naive_concurrency.filter(|n| *n > 0) {
                p.insert("insecure-concurrency".into(), json!(n));
            }
            clash_apply_tls_extras(&mut p, e);
            Ok(Some(Value::Object(p)))
        }
        Protocol::Shadowtls | Protocol::Tgweb => Ok(None),
    }
}

pub(super) fn clash_proxies(
    e: &SubEntry,
    seen: &mut HashMap<String, usize>,
) -> Result<Vec<(String, Value)>, SubError> {
    if e.protocol == Protocol::Mieru {
        let raw = e
            .mieru_transport
            .as_deref()
            .unwrap_or("tcp")
            .trim()
            .to_ascii_lowercase();
        if matches!(raw.as_str(), "both" | "tcp,udp") {
            let tcp_name = dedup_tag(seen, &format!("{} [TCP]", e.tag));
            let udp_name = dedup_tag(seen, &format!("{} [UDP]", e.tag));
            return Ok(vec![
                (tcp_name.clone(), clash_mieru_proxy(e, &tcp_name, "TCP")),
                (udp_name.clone(), clash_mieru_proxy(e, &udp_name, "UDP")),
            ]);
        }
    }
    let candidate = dedup_tag(seen, &e.tag);
    Ok(clash_proxy(e, &candidate)?
        .into_iter()
        .map(|p| (candidate.clone(), p))
        .collect())
}

/// Renders Mihomo / Clash Meta YAML (with tag dedup and `["DIRECT"]` fallback).
pub fn render_clash(entries: &[SubEntry]) -> Result<String, SubError> {
    let mut proxies: Vec<Value> = Vec::new();
    let mut names: Vec<Value> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();

    for e in entries {
        for (candidate, proxy) in clash_proxies(e, &mut seen)? {
            names.push(json!(candidate));
            proxies.push(proxy);
        }
    }

    if !entries.is_empty() && proxies.is_empty() {
        return Err(SubError::Unsupported(
            "This Clash export does not support ShadowTLS/TGWEB; request native JSON instead".into(),
        ));
    }

    let auto_proxies = if names.is_empty() {
        vec![json!("DIRECT")]
    } else {
        names.clone()
    };
    let select_proxies = if names.is_empty() {
        vec![json!("DIRECT")]
    } else {
        let mut s = vec![json!("AUTO")];
        s.extend(names);
        s.push(json!("DIRECT"));
        s
    };

    let doc = json!({
        "mixed-port": 7890,
        "allow-lan": false,
        "mode": "rule",
        "log-level": "info",
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "PROXY",
                "type": "select",
                "proxies": select_proxies,
            },
            {
                "name": "AUTO",
                "type": "url-test",
                "proxies": auto_proxies,
                "url": "https://www.gstatic.com/generate_204",
                "interval": 300,
            }
        ],
        "rules": [
            "GEOIP,CN,DIRECT",
            "GEOIP,RU,DIRECT",
            "MATCH,PROXY"
        ]
    });

    serde_yaml::to_string(&doc)
        .map_err(|err| SubError::Invalid(format!("Clash YAML serialization failed: {err}")))
}
