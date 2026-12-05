pub mod clash;
pub mod happ;
pub mod singbox;
pub mod xray;

pub use clash::render_clash;
pub use happ::{
    apply_template, build_happ_crypt4, build_happ_crypt5, decrypt_happ_crypt4,
    decrypt_happ_crypt5, encrypt_age, evaluate_srr, render_happ, AgeEncryptionConfig, SrrAction,
    SrrCondition, SrrContext, SrrDecision, SrrOperator, SrrRule, SubscriptionTemplate, TemplateType,
};
pub use singbox::{
    render_singbox, render_singbox_outbounds, render_singbox_with_options, SingboxRenderOptions,
    SrsRuleSet,
};
pub(crate) use singbox::singbox_outbound;
pub use xray::render_original;

use crate::links::{build_uri, encode_uri_component, share_link, SubEntry, SubError};
use crate::wire::Protocol;
use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

pub(super) const STANDARD: general_purpose::GeneralPurpose = general_purpose::STANDARD;

pub(super) const fn default_true() -> bool {
    true
}

pub(super) fn vless_encryption_value(e: &SubEntry) -> Option<&str> {
    e.vless_enc
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
}

/// Subscription output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SubFormat {
    Base64,
    Json,
    Clash,
    Singbox,
    Original,
    Happ,
}

impl SubFormat {
    /// Parses `?flag=` query parameter (case-insensitive).
    pub fn from_flag(flag: &str) -> Result<Self, SubError> {
        match flag.trim().to_ascii_lowercase().as_str() {
            "base64" => Ok(Self::Base64),
            "json" => Ok(Self::Json),
            "clash" => Ok(Self::Clash),
            "singbox" | "sing-box" => Ok(Self::Singbox),
            "original" => Ok(Self::Original),
            "happ" => Ok(Self::Happ),
            _ => Err(SubError::Invalid("Invalid subscription format".into())),
        }
    }

    /// Resolves subscription format from explicit `?flag=` or User-Agent header sniffing.
    pub fn detect(flag: Option<&str>, user_agent: Option<&str>) -> Result<Self, SubError> {
        if let Some(f) = flag {
            return Self::from_flag(f);
        }
        Ok(detect_client_from_ua(user_agent.unwrap_or("")).0)
    }

    /// Canonical HTTP `Content-Type` header for this format.
    pub const fn content_type(&self) -> &'static str {
        match self {
            Self::Base64 | Self::Happ => "text/plain; charset=utf-8",
            Self::Json | Self::Singbox | Self::Original => "application/json; charset=utf-8",
            Self::Clash => "application/yaml; charset=utf-8",
        }
    }
}

/// Detected client profile derived from HTTP `User-Agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientProfile {
    Generic,
    Clash,
    Mihomo,
    Stash,
    FlClashX,
    Singbox,
    Hiddify,
    Karing,
    Happ,
    Throne,
    Streisand,
}

/// Detects both [`SubFormat`] and [`ClientProfile`] from a client `User-Agent` string.
pub fn detect_client_from_ua(ua: &str) -> (SubFormat, ClientProfile) {
    let lower = ua.to_ascii_lowercase();
    if lower.contains("happ") {
        return (SubFormat::Happ, ClientProfile::Happ);
    }
    if lower.contains("flclashx") || lower.contains("flclash") {
        return (SubFormat::Clash, ClientProfile::FlClashX);
    }
    if lower.contains("mihomo") {
        return (SubFormat::Clash, ClientProfile::Mihomo);
    }
    if lower.contains("stash") {
        return (SubFormat::Clash, ClientProfile::Stash);
    }
    if lower.contains("clash") {
        return (SubFormat::Clash, ClientProfile::Clash);
    }
    if lower.contains("karing") {
        return (SubFormat::Singbox, ClientProfile::Karing);
    }
    if lower.contains("hiddify") {
        return (SubFormat::Singbox, ClientProfile::Hiddify);
    }
    if lower.contains("sing-box")
        || lower.contains("podkop")
        || lower.contains("sfa")
        || lower.contains("sfi")
        || lower.contains("sfm")
        || lower.contains("sft")
    {
        return (SubFormat::Singbox, ClientProfile::Singbox);
    }
    if lower.contains("throne") {
        return (SubFormat::Base64, ClientProfile::Throne);
    }
    if lower.contains("streisand") {
        return (SubFormat::Base64, ClientProfile::Streisand);
    }
    (SubFormat::Base64, ClientProfile::Generic)
}

/// Subscriber traffic/quota metadata emitted in HTTP subscription headers and JSON payloads.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UserInfo {
    pub username: String,
    pub uuid: String,
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_web_page_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_url: Option<String>,
}

/// Builds HTTP response headers including RFC 5987 `Content-Disposition` and Happ metadata.
pub fn headers(
    info: &UserInfo,
    format: SubFormat,
    profile: ClientProfile,
) -> Vec<(String, String)> {
    let interval = info.update_interval.unwrap_or(12);
    let title = info
        .profile_title
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&info.username);

    let clean_username: String = info
        .username
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    let ascii_filename: String = clean_username
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ascii_fallback = if ascii_filename.is_empty() {
        "subscription".to_string()
    } else {
        ascii_filename
    };

    let mut hdrs = vec![
        ("Profile-Update-Interval".into(), interval.to_string()),
        (
            "Subscription-Userinfo".into(),
            format!(
                "upload={}; download={}; total={}; expire={}",
                info.upload, info.download, info.total, info.expire
            ),
        ),
        (
            "Profile-Title".into(),
            format!("base64:{}", STANDARD.encode(title.as_bytes())),
        ),
        (
            "Content-Disposition".into(),
            format!(
                "attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{}",
                encode_uri_component(&clean_username)
            ),
        ),
    ];

    if format == SubFormat::Happ || profile == ClientProfile::Happ {
        if let Some(sup) = info.support_url.as_deref().filter(|s| !s.is_empty()) {
            hdrs.push(("Support-Url".into(), sup.to_string()));
        }
        if let Some(web) = info
            .profile_web_page_url
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            hdrs.push(("Profile-Web-Page-Url".into(), web.to_string()));
        }
        if let Some(ann) = info.announce.as_deref().filter(|s| !s.is_empty()) {
            hdrs.push((
                "Announce".into(),
                format!("base64:{}", STANDARD.encode(ann.as_bytes())),
            ));
        }
        if let Some(r_url) = info.routing_url.as_deref().filter(|s| !s.is_empty()) {
            hdrs.push(("Routing".into(), r_url.to_string()));
        }
    }

    hdrs
}

/// Deduplicates node tags deterministically: `"tag"`, `"tag (2)"`, `"tag (3)"`, ....
pub fn dedup_tag(seen: &mut HashMap<String, usize>, raw_tag: &str) -> String {
    let base = if raw_tag.is_empty() { "node" } else { raw_tag };
    let count = seen.entry(base.to_string()).or_insert(0);
    *count += 1;
    if *count == 1 {
        base.to_string()
    } else {
        format!("{base} ({})", *count)
    }
}

pub(super) fn net(e: &SubEntry) -> &str {
    e.normalized_net()
}

pub(super) fn vmess_cipher(e: &SubEntry) -> &'static str {
    match e.vmess_cipher.as_deref() {
        Some("aes-128-gcm") => "aes-128-gcm",
        Some("chacha20-poly1305") => "chacha20-poly1305",
        Some("none") => "none",
        Some("zero") => "zero",
        _ => "auto",
    }
}

pub(super) fn split_alpn(alpn: Option<&String>) -> Vec<String> {
    alpn.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(ToString::to_string)
            .collect()
    })
    .unwrap_or_default()
}

/// Renders Base64 subscription (`base64std(links.join('\n'))`) via canonical [`share_link`].
pub fn render_base64(entries: &[SubEntry]) -> Result<String, SubError> {
    let mut lines = Vec::with_capacity(entries.len());
    for e in entries {
        lines.push(share_link(e)?);
    }
    Ok(STANDARD.encode(lines.join("\n").as_bytes()))
}

/// Renders `flag=json` payload matching `02-http-api.md` §5.1 plus structured `entries` for UI rendering.
pub fn render_json(entries: &[SubEntry], info: &UserInfo) -> Result<String, SubError> {
    let mut proxies: Vec<Value> = Vec::with_capacity(entries.len());
    let mut links: Vec<String> = Vec::with_capacity(entries.len());
    let mut structured: Vec<Value> = Vec::with_capacity(entries.len());

    for e in entries {
        let share = share_link(e)?;
        let raw = if e.raw.is_empty() {
            build_uri(e)?
        } else {
            e.raw.clone()
        };
        match e.protocol {
            Protocol::Mieru => {
                let parsed: Value = serde_json::from_str(&raw).map_err(|err| {
                    SubError::Invalid(format!("Invalid Mieru JSON configuration: {err}"))
                })?;
                proxies.push(parsed.clone());
                links.push(share.clone());
                structured.push(json!({
                    "protocol": e.protocol.as_str(),
                    "tag": e.tag,
                    "host": e.host,
                    "port": e.port,
                    "link": share,
                    "rawUri": share,
                    "config": parsed,
                }));
            }
            Protocol::Naiveproxy => {
                let proxy_no_frag = raw.split('#').next().unwrap_or(&raw);
                let mut naive_cfg = json!({
                    "listen": "socks://127.0.0.1:1080",
                    "proxy": proxy_no_frag,
                });
                if let Some(n) = e.naive_concurrency {
                    naive_cfg["insecure-concurrency"] = json!(n);
                }
                proxies.push(naive_cfg.clone());
                links.push(share.clone());
                structured.push(json!({
                    "protocol": e.protocol.as_str(),
                    "tag": e.tag,
                    "host": e.host,
                    "port": e.port,
                    "link": share,
                    "rawUri": raw,
                    "config": naive_cfg,
                }));
            }
            _ => {
                proxies.push(Value::String(share.clone()));
                links.push(share.clone());
                structured.push(json!({
                    "protocol": e.protocol.as_str(),
                    "tag": e.tag,
                    "host": e.host,
                    "port": e.port,
                    "link": share,
                    "rawUri": raw,
                    "config": Value::Null,
                }));
            }
        }
    }

    let payload = json!({
        "client": {
            "username": info.username,
            "uuid": info.uuid,
            "upload": info.upload,
            "download": info.download,
            "total": info.total,
            "expire": info.expire,
        },
        "proxies": proxies,
        "links": links,
        "entries": structured,
    });

    serde_json::to_string_pretty(&payload)
        .map_err(|err| SubError::Invalid(format!("JSON serialization failed: {err}")))
}

/// Complete rendered HTTP subscription response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedSubscription {
    pub body: String,
    pub body_bytes: Vec<u8>,
    pub content_type: &'static str,
    pub headers: Vec<(String, String)>,
    pub format: SubFormat,
    pub early_status: Option<u16>,
}

/// Top-level subscription renderer coordinating SRR rules, templates, format renderers, headers, and `age` encryption.
pub struct SubscriptionRenderer;

impl SubscriptionRenderer {
    /// Renders entries into a complete [`RenderedSubscription`].
    pub fn render(
        entries: &[SubEntry],
        info: &UserInfo,
        format: SubFormat,
        template_opt: Option<&SubscriptionTemplate>,
        srr_ctx: Option<(&SrrContext, &[SrrRule])>,
    ) -> Result<RenderedSubscription, SubError> {
        Self::render_with_options(
            entries,
            info,
            format,
            template_opt,
            srr_ctx,
            &SingboxRenderOptions::default(),
        )
    }

    /// Renders entries with explicit Sing-box 1.14+ `.srs`/DNS options.
    pub fn render_with_options(
        entries: &[SubEntry],
        info: &UserInfo,
        format: SubFormat,
        template_opt: Option<&SubscriptionTemplate>,
        srr_ctx: Option<(&SrrContext, &[SrrRule])>,
        singbox_opts: &SingboxRenderOptions,
    ) -> Result<RenderedSubscription, SubError> {
        let mut effective_format = format;
        let mut profile = ClientProfile::Generic;
        let mut age_cfg: Option<AgeEncryptionConfig> = None;

        if let Some((ctx, rules)) = srr_ctx {
            profile = detect_client_from_ua(&ctx.user_agent).1;
            let decision = evaluate_srr(ctx, rules);
            if decision.socket_drop {
                return Err(SubError::Unsupported("Subscription request dropped by SRR".into()));
            }
            if let Some(code) = decision.early_status {
                return Ok(RenderedSubscription {
                    body: String::new(),
                    body_bytes: Vec::new(),
                    content_type: "text/plain; charset=utf-8",
                    headers: Vec::new(),
                    format: effective_format,
                    early_status: Some(code),
                });
            }
            if let Some(remarks) = decision.remarks {
                let text = remarks.join("\n");
                let body = STANDARD.encode(text.as_bytes());
                return Ok(RenderedSubscription {
                    body_bytes: body.as_bytes().to_vec(),
                    body,
                    content_type: "text/plain; charset=utf-8",
                    headers: headers(info, SubFormat::Base64, profile),
                    format: SubFormat::Base64,
                    early_status: None,
                });
            }
            if let Some(fmt) = decision.override_format {
                effective_format = fmt;
            }
            age_cfg = decision.age_config;
        }

        let mut rendered = if let Some(tpl) = template_opt {
            apply_template(tpl, entries, info)?
        } else {
            let body = match effective_format {
                SubFormat::Base64 => render_base64(entries)?,
                SubFormat::Json => render_json(entries, info)?,
                SubFormat::Clash => render_clash(entries)?,
                SubFormat::Singbox => render_singbox_with_options(entries, singbox_opts)?,
                SubFormat::Original => render_original(entries)?,
                SubFormat::Happ => render_happ(entries)?,
            };
            RenderedSubscription {
                body_bytes: body.as_bytes().to_vec(),
                body,
                content_type: effective_format.content_type(),
                headers: headers(info, effective_format, profile),
                format: effective_format,
                early_status: None,
            }
        };

        if let Some(ref cfg) = age_cfg {
            let encrypted = encrypt_age(&rendered.body_bytes, cfg, true)?;
            let armored_str = String::from_utf8(encrypted)
                .map_err(|e| SubError::Invalid(format!("Invalid UTF-8 in age armor: {e}")))?;
            rendered.body_bytes = armored_str.as_bytes().to_vec();
            rendered.body = armored_str;
            rendered.content_type = "text/plain; charset=utf-8";
        }

        Ok(rendered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::singbox::singbox_outbound;
    use crate::links::{build_entry, EntryContext};
    use std::collections::BTreeMap;

    #[test]
    fn podkop_ua_detects_singbox_format() {
        assert_eq!(
            detect_client_from_ua("podkop/1.0"),
            (SubFormat::Singbox, ClientProfile::Singbox)
        );
    }

    /// Exact `VLESS + XHTTP + Reality` inbound from the reference Remnawave node config.
    fn remnawave_reference_stream() -> Value {
        json!({
            "network": "xhttp",
            "sockopt": {
                "mark": 0,
                "V6Only": false,
                "tproxy": "off",
                "tcpMptcp": false,
                "interface": "",
                "penetrate": false,
                "tcpMaxSeg": 1440,
                "dialerProxy": "",
                "tcpFastOpen": true,
                "tcpcongestion": "bbr",
                "domainStrategy": "UseIP",
                "tcpUserTimeout": 10000,
                "tcpWindowClamp": 600,
                "tcpKeepAliveIdle": 300,
                "acceptProxyProtocol": false,
                "tcpKeepAliveInterval": 0
            },
            "security": "reality",
            "xhttpSettings": {
                "host": "www.twitch.tv",
                "mode": "packet-up",
                "path": "/"
            },
            "realitySettings": {
                "show": false,
                "xver": 0,
                "target": "www.twitch.tv:443",
                "shortIds": [""],
                "privateKey": "L-y1ZTWHuRgg09Bv0JJOYqQkly9jMcsmD7D97O2093o",
                "publicKey": "YSia7kbg9eXUatxAQ5e2nbmKkFNgormAPs27SsWeJXg",
                "fingerprint": "firefox",
                "serverNames": ["www.twitch.tv"]
            }
        })
    }

    /// Builds the reference Remnawave `Finland` entry (client UUID/address from the
    /// reference outbound) and proves every network & TLS/Reality parameter of the
    /// generated subscription matches the reference client config.
    #[test]
    fn remnawave_reference_vless_xhttp_reality_matches_all_formats() {
        let settings = json!({ "clients": [], "decryption": "none" });
        let ctx = EntryContext {
            node_host: "95.85.251.177".into(),
            port: 443,
            client_uuid: "3a8a4cc5-c756-41a3-9961-3789079074a7".into(),
            client_id: "finland-user".into(),
            secret: String::new(),
        };

        let entry = build_entry(
            Protocol::Vless,
            "Finland",
            &settings,
            &remnawave_reference_stream(),
            &ctx,
        )
        .unwrap()
        .unwrap();

        let expected_link = "vless://3a8a4cc5-c756-41a3-9961-3789079074a7@95.85.251.177:443\
?type=xhttp&encryption=none&security=reality\
&sni=www.twitch.tv&fp=firefox&pbk=YSia7kbg9eXUatxAQ5e2nbmKkFNgormAPs27SsWeJXg&sid=\
&path=%2F&host=www.twitch.tv&mode=packet-up#Finland";
        assert_eq!(entry.raw, expected_link);

        // Base64 (v2rayNG / Happ) decode to the same canonical URI.
        let b64_decoded = String::from_utf8(
            STANDARD
                .decode(render_base64(std::slice::from_ref(&entry)).unwrap())
                .unwrap(),
        )
        .unwrap();
        let happ_decoded = String::from_utf8(
            STANDARD
                .decode(render_happ(std::slice::from_ref(&entry)).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(b64_decoded, expected_link);
        assert_eq!(happ_decoded, expected_link);

        // Sing-box JSON (podkop / routers) — matches the reference client outbound.
        let sb: Value =
            serde_json::from_str(&render_singbox(std::slice::from_ref(&entry)).unwrap()).unwrap();
        let vless = sb["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["type"] == "vless")
            .expect("vless outbound present")
            .clone();
        assert_eq!(
            vless,
            json!({
                "type": "vless",
                "tag": "Finland",
                "server": "95.85.251.177",
                "server_port": 443,
                "uuid": "3a8a4cc5-c756-41a3-9961-3789079074a7",
                "tls": {
                    "enabled": true,
                    "server_name": "www.twitch.tv",
                    "alpn": ["h2", "http/1.1"],
                    "reality": {
                        "enabled": true,
                        "public_key": "YSia7kbg9eXUatxAQ5e2nbmKkFNgormAPs27SsWeJXg",
                        "short_id": ""
                    },
                    "utls": {
                        "enabled": true,
                        "fingerprint": "firefox"
                    }
                },
                "transport": {
                    "type": "xhttp",
                    "path": "/",
                    "mode": "packet-up",
                    "x_padding_bytes": "100-1000",
                    "host": "www.twitch.tv"
                }
            })
        );
        assert!(vless.get("flow").is_none());
        assert!(vless.get("packet_encoding").is_none());

        // Xray JSON (`flag=original`) — matches the reference `Finland` client outbound.
        let orig: Value =
            serde_json::from_str(&render_original(std::slice::from_ref(&entry)).unwrap()).unwrap();
        assert_eq!(
            orig["outbounds"][0],
            json!({
                "tag": "Finland",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "95.85.251.177",
                        "port": 443,
                        "users": [{
                            "id": "3a8a4cc5-c756-41a3-9961-3789079074a7",
                            "encryption": "none",
                            "flow": ""
                        }]
                    }]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "www.twitch.tv",
                        "fingerprint": "firefox",
                        "publicKey": "YSia7kbg9eXUatxAQ5e2nbmKkFNgormAPs27SsWeJXg",
                        "shortId": "",
                        "spiderX": ""
                    },
                    "xhttpSettings": {
                        "path": "/",
                        "host": "www.twitch.tv",
                        "mode": "packet-up"
                    }
                }
            })
        );

        // Clash / Mihomo keeps the same TLS/Reality identity.
        let clash_yaml: serde_yaml::Value =
            serde_yaml::from_str(&render_clash(std::slice::from_ref(&entry)).unwrap()).unwrap();
        let proxy = &clash_yaml["proxies"][0];
        assert_eq!(proxy["server"].as_str(), Some("95.85.251.177"));
        assert_eq!(proxy["port"].as_i64(), Some(443));
        assert_eq!(proxy["servername"].as_str(), Some("www.twitch.tv"));
        assert_eq!(proxy["client-fingerprint"].as_str(), Some("firefox"));
        assert_eq!(
            proxy["reality-opts"]["public-key"].as_str(),
            Some("YSia7kbg9eXUatxAQ5e2nbmKkFNgormAPs27SsWeJXg")
        );
        assert_eq!(proxy["reality-opts"]["short-id"].as_str(), Some(""));
        assert_eq!(proxy["xhttp-opts"]["mode"].as_str(), Some("packet-up"));
        assert_eq!(proxy["xhttp-opts"]["path"].as_str(), Some("/"));
        assert_eq!(proxy["xhttp-opts"]["host"].as_str(), Some("www.twitch.tv"));

        println!("=== /sub/:token (Base64 / Happ — v2rayNG, Happ) ===\n{b64_decoded}\n");
        println!(
            "=== /sub/:token (Sing-box JSON) ===\n{}\n",
            render_singbox(std::slice::from_ref(&entry)).unwrap()
        );
        println!(
            "=== /sub/:token (Xray JSON) ===\n{}\n",
            render_original(std::slice::from_ref(&entry)).unwrap()
        );
    }

    /// When the inbound stores only `privateKey` (raw imports), `pbk` is derived
    /// from the X25519 scalar so subscriptions stay complete.
    #[test]
    fn reality_public_key_is_derived_from_private_key_when_missing() {
        let settings = json!({ "clients": [], "decryption": "none" });
        let mut stream = remnawave_reference_stream();
        stream["realitySettings"]
            .as_object_mut()
            .unwrap()
            .remove("publicKey");
        let ctx = EntryContext {
            node_host: "95.85.251.177".into(),
            port: 443,
            client_uuid: "3a8a4cc5-c756-41a3-9961-3789079074a7".into(),
            client_id: "finland-user".into(),
            secret: String::new(),
        };

        let entry = build_entry(Protocol::Vless, "Finland", &settings, &stream, &ctx)
            .unwrap()
            .unwrap();
        assert_eq!(
            entry.public_key.as_deref(),
            Some("Zc3_kRpdUZYYx9xCtRtV7GhlS3V4JF6RGdTE1CXLdis")
        );
        assert!(entry
            .raw
            .contains("pbk=Zc3_kRpdUZYYx9xCtRtV7GhlS3V4JF6RGdTE1CXLdis"));
    }

    #[test]
    fn vless_xhttp_reality_matches_podkop_reference_config() {
        let settings = json!({ "decryption": "none", "flow": "none" });
        let stream = json!({
            "network": "xhttp",
            "security": "reality",
            "sni": "finland.example.com",
            "fingerprint": "firefox",
            "realitySettings": {
                "dest": "www.twitch.tv:443",
                "serverNames": ["www.twitch.tv"],
                "publicKey": "YSia7kbg9eXUatxAQ5e2nbmKkFNgormAPs27SsWeJXg",
                "shortIds": [""],
                "fingerprint": "firefox"
            },
            "xhttpSettings": {
                "path": "/",
                "mode": "auto",
                "host": "finland.example.com"
            }
        });
        let ctx = EntryContext {
            node_host: "finland.example.com".into(),
            port: 443,
            client_uuid: "682e693a-33b4-4563-9ca4-f11f54fae2da".into(),
            client_id: "rostislav".into(),
            secret: String::new(),
        };

        let mut entry = build_entry(Protocol::Vless, "Finland Rostislav", &settings, &stream, &ctx)
            .unwrap()
            .unwrap();
        entry.resolved_ip = Some("178.104.166.22".into());

        for rendered in [
            render_singbox(&[entry.clone()]).unwrap(),
            render_singbox_outbounds(&[entry]).unwrap(),
        ] {
            let parsed: Value = serde_json::from_str(&rendered).unwrap();
            let vless = parsed["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["type"] == "vless")
                .expect("vless outbound present")
                .clone();
            assert_eq!(
                vless,
                json!({
                    "type": "vless",
                    "tag": "Finland Rostislav",
                    "server": "178.104.166.22",
                    "server_port": 443,
                    "uuid": "682e693a-33b4-4563-9ca4-f11f54fae2da",
                    "tls": {
                        "enabled": true,
                        "server_name": "www.twitch.tv",
                        "alpn": ["h2", "http/1.1"],
                        "reality": {
                            "enabled": true,
                            "public_key": "YSia7kbg9eXUatxAQ5e2nbmKkFNgormAPs27SsWeJXg",
                            "short_id": ""
                        },
                        "utls": {
                            "enabled": true,
                            "fingerprint": "firefox"
                        }
                    },
                    "transport": {
                        "type": "xhttp",
                        "path": "/",
                        "mode": "packet-up",
                        "x_padding_bytes": "100-1000",
                        "host": "www.twitch.tv"
                    }
                })
            );
            assert!(vless.get("flow").is_none());
            assert!(vless.get("packet_encoding").is_none());
        }
    }

    #[test]
    fn vless_xhttp_reality_falls_back_to_dest_and_respects_explicit_values() {
        let settings = json!({ "decryption": "none" });
        let stream = json!({
            "network": "xhttp",
            "security": "reality",
            "fingerprint": "chrome",
            "realitySettings": {
                "dest": "www.twitch.tv:443",
                "publicKey": "PUBKEY",
                "shortIds": ["ab12"]
            },
            "xhttpSettings": {
                "path": "/xh",
                "mode": "stream-up",
                "xPaddingBytes": "200-500"
            }
        });
        let ctx = EntryContext {
            node_host: "edge.example.com".into(),
            port: 443,
            client_uuid: "682e693a-33b4-4563-9ca4-f11f54fae2da".into(),
            client_id: "u1".into(),
            secret: String::new(),
        };

        let entry = build_entry(Protocol::Vless, "Explicit", &settings, &stream, &ctx)
            .unwrap()
            .unwrap();
        let out = singbox_outbound(&entry, "Explicit").unwrap().unwrap();
        assert_eq!(out["server"], json!("edge.example.com"));
        assert_eq!(out["tls"]["server_name"], json!("www.twitch.tv"));
        assert_eq!(out["tls"]["utls"]["fingerprint"], json!("chrome"));
        assert_eq!(out["transport"]["path"], json!("/xh"));
        assert_eq!(out["transport"]["mode"], json!("stream-up"));
        assert_eq!(out["transport"]["x_padding_bytes"], json!("200-500"));
        assert_eq!(out["transport"]["host"], json!("www.twitch.tv"));
    }

    #[test]
    fn vless_tcp_vision_reality_keeps_flow_and_packet_encoding() {
        let settings = json!({ "decryption": "none", "flow": "xtls-rprx-vision" });
        let stream = json!({
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "dest": "www.apple.com:443",
                "serverNames": ["www.apple.com"],
                "publicKey": "PUBKEY",
                "shortId": "1122"
            }
        });
        let ctx = EntryContext {
            node_host: "node.example.com".into(),
            port: 443,
            client_uuid: "682e693a-33b4-4563-9ca4-f11f54fae2da".into(),
            client_id: "u1".into(),
            secret: String::new(),
        };
        let mut entry = build_entry(Protocol::Vless, "Vision", &settings, &stream, &ctx)
            .unwrap()
            .unwrap();
        entry.resolved_ip = Some("198.51.100.10".into());

        let out = singbox_outbound(&entry, "Vision").unwrap().unwrap();
        assert_eq!(out["server"], json!("198.51.100.10"));
        assert_eq!(out["flow"], json!("xtls-rprx-vision"));
        assert_eq!(out["packet_encoding"], json!("xudp"));
        assert_eq!(out["tls"]["server_name"], json!("www.apple.com"));
        assert_eq!(out["tls"]["utls"]["fingerprint"], json!("chrome"));
        assert!(out.get("transport").is_none());
    }

    #[test]
    fn vless_xhttp_self_steal_reality_preserves_server_name_across_all_formats() {
        let settings = json!({ "decryption": "none" });
        let stream = json!({
            "network": "xhttp",
            "security": "reality",
            "sni": "pisos.fenrir322.pro",
            "fingerprint": "firefox",
            "dest": "127.0.0.1:9443",
            "serverNames": ["pisos.fenrir322.pro"],
            "publicKey": "JMTb7MWN1VTRpoZsUKWyai47TyRy3Qq1KtT9TK5pA1c",
            "shortId": "6228e0d3caec8e12",
            "spiderX": "/",
            "realitySettings": {
                "dest": "127.0.0.1:9443",
                "target": "127.0.0.1:9443",
                "serverNames": ["pisos.fenrir322.pro"],
                "publicKey": "JMTb7MWN1VTRpoZsUKWyai47TyRy3Qq1KtT9TK5pA1c",
                "shortIds": ["6228e0d3caec8e12"],
                "spiderX": "/",
                "fingerprint": "chrome"
            },
            "xhttpSettings": {
                "host": "",
                "mode": "auto",
                "path": "/xh"
            }
        });
        let ctx = EntryContext {
            node_host: "pisos.fenrir322.pro".into(),
            port: 443,
            client_uuid: "ec19a5ce-f140-47d4-891b-903354fbb52c".into(),
            client_id: "b5120507".into(),
            secret: String::new(),
        };

        let mut entry = build_entry(
            Protocol::Vless,
            "vless-xhttp-reality-443",
            &settings,
            &stream,
            &ctx,
        )
        .unwrap()
        .unwrap();
        entry.resolved_ip = Some("13.143.132.68".into());

        assert_eq!(entry.sni.as_deref(), Some("pisos.fenrir322.pro"));
        assert_eq!(entry.xhttp_host, None);
        assert!(entry.raw.contains("sni=pisos.fenrir322.pro"));
        assert!(entry.raw.contains("pbk=JMTb7MWN1VTRpoZsUKWyai47TyRy3Qq1KtT9TK5pA1c"));
        assert!(entry.raw.contains("sid=6228e0d3caec8e12"));
        assert!(entry.raw.contains("path=%2Fxh"));
        assert!(entry.raw.contains("mode=auto"));
        assert!(entry.raw.contains("encryption=none"));
        assert!(!entry.raw.contains("www.google.com"));
        assert!(!entry.raw.contains("&host="));

        let info = UserInfo {
            username: "Velio".into(),
            uuid: "ec19a5ce-f140-47d4-891b-903354fbb52c".into(),
            ..Default::default()
        };

        let b64_decoded = String::from_utf8(
            STANDARD
                .decode(render_base64(std::slice::from_ref(&entry)).unwrap())
                .unwrap(),
        )
        .unwrap();
        let happ_decoded = String::from_utf8(
            STANDARD
                .decode(render_happ(std::slice::from_ref(&entry)).unwrap())
                .unwrap(),
        )
        .unwrap();
        let json_val: Value =
            serde_json::from_str(&render_json(std::slice::from_ref(&entry), &info).unwrap())
                .unwrap();
        let json_link = json_val["entries"][0]["link"].as_str().unwrap();

        assert_eq!(b64_decoded, entry.raw);
        assert_eq!(happ_decoded, entry.raw);
        assert_eq!(json_link, entry.raw);

        let sb: Value =
            serde_json::from_str(&render_singbox(std::slice::from_ref(&entry)).unwrap()).unwrap();
        let sb_vless = sb["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["type"] == "vless")
            .unwrap();
        assert_eq!(sb_vless["server"], json!("13.143.132.68"));
        assert_eq!(sb_vless["tls"]["server_name"], json!("pisos.fenrir322.pro"));
        assert_eq!(sb_vless["transport"]["host"], json!("pisos.fenrir322.pro"));
        assert_eq!(sb_vless["transport"]["mode"], json!("packet-up"));

        let clash_yaml: serde_yaml::Value =
            serde_yaml::from_str(&render_clash(std::slice::from_ref(&entry)).unwrap()).unwrap();
        assert_eq!(
            clash_yaml["proxies"][0]["servername"].as_str(),
            Some("pisos.fenrir322.pro")
        );

        let orig: Value =
            serde_json::from_str(&render_original(std::slice::from_ref(&entry)).unwrap()).unwrap();
        assert_eq!(
            orig["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"],
            json!("pisos.fenrir322.pro")
        );
    }

    #[test]
    fn empty_srr_conditions_do_not_match_globally() {
        let ctx = SrrContext {
            user_agent: "Clash/1.0".into(),
            headers: BTreeMap::new(),
            client_ip: Some("198.51.100.10".into()),
            hwid: None,
        };
        let rule = SrrRule {
            id: "r1".into(),
            name: "empty".into(),
            priority: 1,
            enabled: true,
            conditions: Vec::new(),
            action: SrrAction::RejectStatus(451),
            age_config: None,
        };
        let decision = evaluate_srr(&ctx, &[rule]);
        assert!(decision.matched_rule_ids.is_empty());
        assert_eq!(decision.early_status, None);
    }

    #[test]
    fn singbox_hy2_uses_contiguous_server_ports_without_server_port() {
        let e = SubEntry {
            protocol: Protocol::Hysteria2,
            tag: "hy2-hop".into(),
            host: "hy2.example.com".into(),
            port: 443,
            password: "pw".into(),
            port_range: Some("443,8443-8445".into()),
            bbr_profile: Some("standard".into()),
            disable_chrome_parrot: true,
            security: Some("tls".into()),
            sni: Some("hy2.example.com".into()),
            ..Default::default()
        };
        let ob = singbox_outbound(&e, "hy2-hop").unwrap().unwrap();
        assert!(ob.get("server_port").is_none());
        assert_eq!(ob["server_ports"], json!(["443:443", "8443:8445"]));
        assert_eq!(ob["hop_interval"], json!("30s"));
        assert!(ob.get("bbr_profile").is_none());
        assert!(ob.get("disable_chrome_parrot").is_none());
    }

    #[test]
    fn apply_template_is_single_pass_and_uses_format_specific_proxy_names() {
        let st_entry = SubEntry {
            protocol: Protocol::Shadowtls,
            tag: "st-only".into(),
            host: "st.example.com".into(),
            port: 443,
            password: "secret".into(),
            shadowtls_password: Some("secret".into()),
            shadowtls_version: Some(3),
            security: Some("tls".into()),
            sni: Some("st.example.com".into()),
            ..Default::default()
        };
        let info = UserInfo {
            username: "a\"b {{UUID}}".into(),
            uuid: "550e8400-e29b-41d4-a716-446655440000".into(),
            ..Default::default()
        };
        let tpl = SubscriptionTemplate {
            id: "t1".into(),
            name: "sb-tpl".into(),
            template_type: TemplateType::Singbox,
            content: r#"{"user":"{{USERNAME}}","names":{{PROXY_NAMES}},"outbounds":{{PROXIES}}}"#.into(),
        };
        let rendered = apply_template(&tpl, &[st_entry], &info).unwrap();
        let val: Value = serde_json::from_str(&rendered.body).unwrap();
        assert_eq!(val["user"], json!("a\"b {{UUID}}"));
        assert_eq!(val["names"], json!(["st-only"]));
    }

    #[test]
    fn naiveproxy_renders_in_mihomo_and_singbox() {
        let entry = SubEntry {
            protocol: Protocol::Naiveproxy,
            tag: "naive-fi".into(),
            host: "naivecdn.example.com".into(),
            port: 443,
            username: "u1".into(),
            password: "p1".into(),
            sni: Some("naivecdn.example.com".into()),
            naive_proto: Some("quic".into()),
            naive_concurrency: Some(2),
            ech_config: Some("AgA=".into()),
            ..Default::default()
        };

        let yaml: serde_yaml::Value =
            serde_yaml::from_str(&render_clash(std::slice::from_ref(&entry)).unwrap()).unwrap();
        let p = &yaml["proxies"][0];
        assert_eq!(p["type"].as_str(), Some("naive"));
        assert_eq!(p["server"].as_str(), Some("naivecdn.example.com"));
        assert_eq!(p["port"].as_u64(), Some(443));
        assert_eq!(p["quic"].as_bool(), Some(true));
        assert_eq!(p["udp-over-tcp"].as_bool(), Some(true));
        assert_eq!(p["insecure-concurrency"].as_u64(), Some(2));
        assert_eq!(p["ech-opts"]["enable"].as_bool(), Some(true));

        let sb: Value =
            serde_json::from_str(&render_singbox(std::slice::from_ref(&entry)).unwrap()).unwrap();
        let ob = sb["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["type"] == "naive")
            .unwrap();
        assert_eq!(ob["quic"], json!(true));
        assert_eq!(ob["quic_congestion_control"], json!("bbr"));
        assert_eq!(ob["udp_over_tcp"]["enabled"], json!(true));
        assert_eq!(ob["insecure_concurrency"], json!(2));
        assert!(ob["tls"].get("utls").is_none());
        let ech_cfg = ob["tls"]["ech"]["config"][0].as_str().unwrap();
        assert!(ech_cfg.starts_with("-----BEGIN ECH CONFIGS-----"));
    }

    #[test]
    fn vless_pq_emits_encryption_in_mihomo_and_xray_and_skips_singbox() {
        let enc_str = "mlkem768x25519plus.native.0rtt.testkey";
        let entry = SubEntry {
            protocol: Protocol::Vless,
            tag: "vless-pq".into(),
            host: "198.51.100.1".into(),
            port: 443,
            uuid: "550e8400-e29b-41d4-a716-446655440000".into(),
            vless_enc: Some(enc_str.into()),
            security: Some("none".into()),
            ..Default::default()
        };

        assert!(singbox_outbound(&entry, "vless-pq").unwrap().is_none());

        let yaml: serde_yaml::Value =
            serde_yaml::from_str(&render_clash(std::slice::from_ref(&entry)).unwrap()).unwrap();
        assert_eq!(yaml["proxies"][0]["encryption"].as_str(), Some(enc_str));

        let orig: Value =
            serde_json::from_str(&render_original(std::slice::from_ref(&entry)).unwrap()).unwrap();
        assert_eq!(
            orig["outbounds"][0]["settings"]["vnext"][0]["users"][0]["encryption"],
            json!(enc_str)
        );
    }

    #[test]
    fn mieru_both_emits_tcp_and_udp_in_mihomo_and_link() {
        let entry = SubEntry {
            protocol: Protocol::Mieru,
            tag: "mieru-fi".into(),
            host: "198.51.100.2".into(),
            port: 8444,
            username: "u1".into(),
            password: "p1".into(),
            mieru_transport: Some("both".into()),
            mieru_multiplexing: Some("MULTIPLEXING_HIGH".into()),
            mieru_handshake_mode: Some("HANDSHAKE_NO_WAIT".into()),
            ..Default::default()
        };

        let yaml: serde_yaml::Value =
            serde_yaml::from_str(&render_clash(std::slice::from_ref(&entry)).unwrap()).unwrap();
        let proxies = yaml["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[0]["name"].as_str(), Some("mieru-fi [TCP]"));
        assert_eq!(proxies[0]["transport"].as_str(), Some("TCP"));
        assert_eq!(proxies[0]["multiplexing"].as_str(), Some("MULTIPLEXING_HIGH"));
        assert_eq!(proxies[0]["handshake-mode"].as_str(), Some("HANDSHAKE_NO_WAIT"));
        assert_eq!(proxies[1]["name"].as_str(), Some("mieru-fi [UDP]"));
        assert_eq!(proxies[1]["transport"].as_str(), Some("UDP"));

        let link = crate::links::mieru_link(&entry).unwrap();
        assert!(link.contains("multiplexing=MULTIPLEXING_HIGH"));
        assert!(link.contains("handshake-mode=HANDSHAKE_NO_WAIT"));
        assert!(link.contains("protocol=TCP"));
        assert!(link.contains("protocol=UDP"));
    }

    #[test]
    fn finalmask_tcp_array_preserved_in_xray_original() {
        let fm = json!({
            "tcp": [{
                "type": "fragment",
                "settings": { "packets": "tlshello", "lengths": ["10-20"], "delays": ["10-20"] }
            }]
        });
        let entry = SubEntry {
            protocol: Protocol::Vless,
            tag: "vless-fm".into(),
            host: "example.com".into(),
            port: 443,
            uuid: "550e8400-e29b-41d4-a716-446655440000".into(),
            security: Some("tls".into()),
            final_mask: Some(fm.clone()),
            ..Default::default()
        };
        let orig: Value =
            serde_json::from_str(&render_original(std::slice::from_ref(&entry)).unwrap()).unwrap();
        assert_eq!(orig["outbounds"][0]["streamSettings"]["finalmask"], fm);
    }

    #[test]
    fn singbox_routing_presets_and_custom_dns() {
        let entry = SubEntry {
            protocol: Protocol::Vless,
            tag: "v1".into(),
            host: "198.51.100.5".into(),
            port: 443,
            uuid: "550e8400-e29b-41d4-a716-446655440000".into(),
            security: Some("tls".into()),
            ..Default::default()
        };
        let ru_opts = SingboxRenderOptions {
            srs_rule_sets: vec![
                SrsRuleSet {
                    tag: "geosite-category-ru".into(),
                    url: "https://panel.example.com/assets/rules/geosite-category-ru.srs".into(),
                    download_detour: Some("direct".into()),
                },
                SrsRuleSet {
                    tag: "geoip-ru".into(),
                    url: "https://panel.example.com/assets/rules/geoip-ru.srs".into(),
                    download_detour: Some("direct".into()),
                },
            ],
            enable_dns_114: true,
            remote_dns_server: Some("9.9.9.9".into()),
            remote_dns_type: Some("tls".into()),
            routing_preset: Some("ru-bypass".into()),
        };
        let sb: Value = serde_json::from_str(
            &render_singbox_with_options(std::slice::from_ref(&entry), &ru_opts).unwrap(),
        )
        .unwrap();
        assert_eq!(sb["dns"]["servers"][0]["server"], json!("9.9.9.9"));
        assert_eq!(sb["dns"]["servers"][0]["type"], json!("tls"));
        assert_eq!(
            sb["route"]["rule_set"][0]["url"],
            json!("https://panel.example.com/assets/rules/geosite-category-ru.srs")
        );
        assert!(sb["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.get("domain_suffix").is_some() && r["outbound"] == "direct"));

        let all_proxy_opts = SingboxRenderOptions {
            routing_preset: Some("all-proxy".into()),
            ..ru_opts
        };
        let sb2: Value = serde_json::from_str(
            &render_singbox_with_options(&[entry], &all_proxy_opts).unwrap(),
        )
        .unwrap();
        assert!(!sb2["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.get("rule_set").is_some() || r.get("domain_suffix").is_some()));
    }

    #[test]
    fn singbox_and_mihomo_modern_field_compatibility() {
        let ctx = EntryContext::default();

        // AnyTLS + TUIC + VLESS-UDP443 in Sing-box 1.14
        let anytls = build_entry(
            Protocol::Anytls,
            "ANY",
            &json!({
                "idleSessionCheckInterval": "30s",
                "idleSessionTimeout": "120s",
                "minIdleSession": 2
            }),
            &json!({ "sni": "any.example.com" }),
            &ctx,
        )
        .unwrap()
        .unwrap();
        let tuic = build_entry(
            Protocol::Tuic,
            "TUIC",
            &json!({
                "authTimeout": "3s",
                "heartbeat": "10s",
                "congestionControl": "bbr",
                "zeroRttHandshake": true
            }),
            &json!({ "sni": "tuic.example.com" }),
            &ctx,
        )
        .unwrap()
        .unwrap();
        let vless_udp443 = build_entry(
            Protocol::Vless,
            "VL443",
            &json!({ "decryption": "none", "flow": "xtls-rprx-vision-udp443" }),
            &json!({ "network": "tcp", "security": "tls", "sni": "vl.example.com", "allowInsecure": true }),
            &ctx,
        )
        .unwrap()
        .unwrap();

        let sb: Value = serde_json::from_str(
            &render_singbox(&[anytls.clone(), tuic.clone(), vless_udp443.clone()]).unwrap(),
        )
        .unwrap();
        let outs = sb["outbounds"].as_array().unwrap();
        let sb_any = outs.iter().find(|o| o["type"] == "anytls").unwrap();
        assert!(sb_any.get("udp_over_tcp").is_none());
        let sb_tuic = outs.iter().find(|o| o["type"] == "tuic").unwrap();
        assert!(sb_tuic.get("auth_timeout").is_none());
        let sb_vl = outs.iter().find(|o| o["type"] == "vless").unwrap();
        assert_eq!(sb_vl["flow"], json!("xtls-rprx-vision"));

        // Xray 26 client JSON omits removed `allowInsecure`
        let orig: Value = serde_json::from_str(&render_original(&[vless_udp443]).unwrap()).unwrap();
        assert!(orig["outbounds"][0]["streamSettings"]["tlsSettings"].get("allowInsecure").is_none());

        // Mihomo emits integer heartbeat-interval (ms) and idle-session-* (secs), filters gecko & kcp
        let hy2_gecko = build_entry(
            Protocol::Hysteria2,
            "HY_GECKO",
            &json!({ "obfs": { "type": "gecko", "password": "abc" } }),
            &json!({ "sni": "hy.example.com" }),
            &ctx,
        )
        .unwrap()
        .unwrap();
        let vless_kcp = build_entry(
            Protocol::Vless,
            "VL_KCP",
            &json!({ "decryption": "none" }),
            &json!({ "network": "kcp", "security": "none" }),
            &ctx,
        )
        .unwrap()
        .unwrap();

        let clash_yaml: serde_yaml::Value =
            serde_yaml::from_str(&render_clash(&[anytls, tuic, hy2_gecko, vless_kcp]).unwrap())
                .unwrap();
        let proxies = clash_yaml["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 3, "kcp proxy must be skipped for Mihomo");
        let m_any = proxies.iter().find(|p| p["type"] == "anytls").unwrap();
        assert_eq!(m_any["idle-session-check-interval"].as_u64(), Some(30));
        assert_eq!(m_any["idle-session-timeout"].as_u64(), Some(120));
        let m_tuic = proxies.iter().find(|p| p["type"] == "tuic").unwrap();
        assert_eq!(m_tuic["heartbeat-interval"].as_u64(), Some(10000));
        let m_hy2 = proxies.iter().find(|p| p["type"] == "hysteria2").unwrap();
        assert!(m_hy2.get("obfs").is_none(), "gecko obfs must be omitted in Mihomo");
    }
}
