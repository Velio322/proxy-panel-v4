use super::clash::clash_proxies;
use super::singbox::singbox_outbound;
use super::xray::xray_outbounds_list;
use super::{
    dedup_tag, default_true, headers, render_base64, ClientProfile, RenderedSubscription,
    SubFormat, UserInfo, STANDARD,
};
use crate::links::{share_link, SubEntry, SubError};
use age::armor::{ArmoredWriter, Format as ArmorFormat};
use age::secrecy::SecretString;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use regex::Regex;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::{Oaep, Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;

/// Renders a Happ-compatible base64 URI subscription.
pub fn render_happ(entries: &[SubEntry]) -> Result<String, SubError> {
    render_base64(entries)
}

fn parse_rsa_public_key(pem: &str) -> Result<RsaPublicKey, SubError> {
    RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .map_err(|e| SubError::Invalid(format!("Invalid RSA public key PEM: {e}")))
}

fn parse_rsa_private_key(pem: &str) -> Result<RsaPrivateKey, SubError> {
    RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
        .map_err(|e| SubError::Invalid(format!("Invalid RSA private key PEM: {e}")))
}

/// Encrypts a subscription URL into `happ://crypt4/<base64>` using RSA PKCS#1 v1.5.
pub fn build_happ_crypt4(sub_url: &str, rsa_pub_pem: &str) -> Result<String, SubError> {
    let pub_key = parse_rsa_public_key(rsa_pub_pem)?;
    let mut rng = OsRng;
    let encrypted = pub_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, sub_url.as_bytes())
        .map_err(|e| SubError::Invalid(format!("Happ crypt4 encryption failed: {e}")))?;
    Ok(format!("happ://crypt4/{}", STANDARD.encode(&encrypted)))
}

/// Decrypts a `happ://crypt4/<base64>` link using the corresponding RSA private key PEM.
pub fn decrypt_happ_crypt4(link: &str, rsa_priv_pem: &str) -> Result<String, SubError> {
    let b64 = link
        .strip_prefix("happ://crypt4/")
        .ok_or_else(|| SubError::Invalid("Not a happ://crypt4 link".into()))?;
    let ct = STANDARD
        .decode(b64.trim())
        .map_err(|e| SubError::Invalid(format!("Invalid crypt4 base64: {e}")))?;
    let priv_key = parse_rsa_private_key(rsa_priv_pem)?;
    let pt = priv_key
        .decrypt(Pkcs1v15Encrypt, &ct)
        .map_err(|e| SubError::Invalid(format!("Happ crypt4 decryption failed: {e}")))?;
    String::from_utf8(pt)
        .map_err(|e| SubError::Invalid(format!("Decrypted crypt4 payload is not UTF-8: {e}")))
}

/// Encrypts a subscription URL into `happ://crypt5/<base64>` using hybrid RSA-OAEP-SHA256 + ChaCha20-Poly1305.
///
/// Binary layout before base64: `[u16 BE wrapped_key_len][rsa_oaep(32B_key)][12B_nonce][aead_ciphertext]`.
pub fn build_happ_crypt5(sub_url: &str, rsa_pub_pem: &str) -> Result<String, SubError> {
    let pub_key = parse_rsa_public_key(rsa_pub_pem)?;
    let mut rng = OsRng;
    let mut raw_key = [0u8; 32];
    let mut raw_nonce = [0u8; 12];
    rng.fill_bytes(&mut raw_key);
    rng.fill_bytes(&mut raw_nonce);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&raw_key));
    let ct = cipher
        .encrypt(Nonce::from_slice(&raw_nonce), sub_url.as_bytes())
        .map_err(|e| SubError::Invalid(format!("Happ crypt5 AEAD failed: {e}")))?;

    let wrapped_key = pub_key
        .encrypt(&mut rng, Oaep::new::<Sha256>(), &raw_key)
        .map_err(|e| SubError::Invalid(format!("Happ crypt5 RSA wrap failed: {e}")))?;
    let key_len = u16::try_from(wrapped_key.len())
        .map_err(|_| SubError::Invalid("Wrapped RSA key exceeds u16 length".into()))?;

    let mut blob = Vec::with_capacity(2 + wrapped_key.len() + 12 + ct.len());
    blob.extend_from_slice(&key_len.to_be_bytes());
    blob.extend_from_slice(&wrapped_key);
    blob.extend_from_slice(&raw_nonce);
    blob.extend_from_slice(&ct);

    Ok(format!("happ://crypt5/{}", STANDARD.encode(&blob)))
}

/// Decrypts a `happ://crypt5/<base64>` link using the corresponding RSA private key PEM.
pub fn decrypt_happ_crypt5(link: &str, rsa_priv_pem: &str) -> Result<String, SubError> {
    let b64 = link
        .strip_prefix("happ://crypt5/")
        .ok_or_else(|| SubError::Invalid("Not a happ://crypt5 link".into()))?;
    let blob = STANDARD
        .decode(b64.trim())
        .map_err(|e| SubError::Invalid(format!("Invalid crypt5 base64: {e}")))?;
    if blob.len() < 2 + 12 {
        return Err(SubError::Invalid("Truncated crypt5 payload".into()));
    }
    let key_len = u16::from_be_bytes([blob[0], blob[1]]) as usize;
    if blob.len() < 2 + key_len + 12 {
        return Err(SubError::Invalid("Malformed crypt5 key length".into()));
    }
    let wrapped_key = &blob[2..2 + key_len];
    let nonce_bytes = &blob[2 + key_len..2 + key_len + 12];
    let ct = &blob[2 + key_len + 12..];

    let priv_key = parse_rsa_private_key(rsa_priv_pem)?;
    let raw_key = priv_key
        .decrypt(Oaep::new::<Sha256>(), wrapped_key)
        .map_err(|e| SubError::Invalid(format!("Happ crypt5 RSA unwrap failed: {e}")))?;
    if raw_key.len() != 32 {
        return Err(SubError::Invalid("Invalid unwrapped ChaCha20 key size".into()));
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&raw_key));
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ct)
        .map_err(|e| SubError::Invalid(format!("Happ crypt5 AEAD decrypt failed: {e}")))?;
    String::from_utf8(pt)
        .map_err(|e| SubError::Invalid(format!("Decrypted crypt5 payload is not UTF-8: {e}")))
}

/// Supported subscription template formats.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TemplateType {
    XrayJson,
    XrayBase64,
    Mihomo,
    Clash,
    Stash,
    Singbox,
}

impl TemplateType {
    pub const fn content_type(&self) -> &'static str {
        match self {
            Self::XrayJson | Self::Singbox => "application/json; charset=utf-8",
            Self::XrayBase64 => "text/plain; charset=utf-8",
            Self::Mihomo | Self::Clash | Self::Stash => "application/yaml; charset=utf-8",
        }
    }
}

/// User-defined subscription template with placeholder tokens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionTemplate {
    pub id: String,
    pub name: String,
    pub template_type: TemplateType,
    pub content: String,
}

fn escape_template_scalar(val: &str, ty: TemplateType) -> String {
    match ty {
        TemplateType::XrayJson | TemplateType::Singbox => {
            serde_json::to_string(val)
                .map(|s| s.strip_prefix('"').and_then(|t| t.strip_suffix('"')).unwrap_or(&s).to_string())
                .unwrap_or_else(|_| val.to_string())
        }
        TemplateType::Mihomo | TemplateType::Clash | TemplateType::Stash => val
            .replace(['\r', '\n'], " ")
            .replace('\\', "\\\\")
            .replace('"', "\\\""),
        TemplateType::XrayBase64 => val.replace(['\r', '\n'], " "),
    }
}

/// Renders a [`SubscriptionTemplate`], substituting placeholders and validating structured JSON/YAML output.
pub fn apply_template(
    tpl: &SubscriptionTemplate,
    entries: &[SubEntry],
    info: &UserInfo,
) -> Result<RenderedSubscription, SubError> {
    let mut links = Vec::with_capacity(entries.len());
    for e in entries {
        links.push(share_link(e)?);
    }
    let links_joined = links.join("\n");
    let links_b64 = STANDARD.encode(links_joined.as_bytes());

    let mut clash_proxies_vec = Vec::new();
    let mut clash_names = Vec::new();
    let mut sb_outbounds = Vec::new();
    let mut sb_names = Vec::new();
    let mut clash_seen = HashMap::new();
    let mut sb_seen = HashMap::new();
    for e in entries {
        for (cname, cp) in clash_proxies(e, &mut clash_seen)? {
            clash_proxies_vec.push(cp);
            clash_names.push(cname);
        }
        let sb_name = dedup_tag(&mut sb_seen, &e.tag);
        if let Some(sb) = singbox_outbound(e, &sb_name)? {
            sb_outbounds.push(sb);
            sb_names.push(sb_name);
        }
    }
    let xray_outbounds = xray_outbounds_list(entries)?;
    let xray_names: Vec<String> = xray_outbounds
        .iter()
        .filter_map(|o| o.get("tag").and_then(Value::as_str).map(ToString::to_string))
        .collect();

    let proxies_str = match tpl.template_type {
        TemplateType::Mihomo | TemplateType::Clash | TemplateType::Stash => {
            serde_yaml::to_string(&clash_proxies_vec)
                .map_err(|e| SubError::Invalid(format!("Template YAML proxy error: {e}")))?
        }
        TemplateType::Singbox => serde_json::to_string(&sb_outbounds)
            .map_err(|e| SubError::Invalid(format!("Template Singbox proxy error: {e}")))?,
        TemplateType::XrayJson => serde_json::to_string(&xray_outbounds)
            .map_err(|e| SubError::Invalid(format!("Template Xray proxy error: {e}")))?,
        TemplateType::XrayBase64 => links_joined.clone(),
    };

    let names = match tpl.template_type {
        TemplateType::Mihomo | TemplateType::Clash | TemplateType::Stash => &clash_names,
        TemplateType::Singbox => &sb_names,
        TemplateType::XrayJson => &xray_names,
        TemplateType::XrayBase64 => &clash_names,
    };

    let names_str = match tpl.template_type {
        TemplateType::Mihomo | TemplateType::Clash | TemplateType::Stash => {
            serde_yaml::to_string(names)
                .map_err(|e| SubError::Invalid(format!("Template YAML names error: {e}")))?
        }
        _ => serde_json::to_string(names)
            .map_err(|e| SubError::Invalid(format!("Template JSON names error: {e}")))?,
    };

    let sb_outbounds_str = serde_json::to_string(&sb_outbounds)
        .map_err(|e| SubError::Invalid(format!("Template Singbox outbounds error: {e}")))?;
    let xray_outbounds_str = serde_json::to_string(&xray_outbounds)
        .map_err(|e| SubError::Invalid(format!("Template Xray outbounds error: {e}")))?;

    let escaped_username = escape_template_scalar(&info.username, tpl.template_type);
    let escaped_uuid = escape_template_scalar(&info.uuid, tpl.template_type);
    let upload_str = info.upload.to_string();
    let download_str = info.download.to_string();
    let total_str = info.total.to_string();
    let expire_str = info.expire.to_string();

    let placeholder_re = Regex::new(
        r"\{\{(PROXIES|PROXY_NAMES|LINKS|LINKS_BASE64|SINGBOX_OUTBOUNDS|XRAY_OUTBOUNDS|USERNAME|UUID|UPLOAD|DOWNLOAD|TOTAL|EXPIRE)\}\}",
    )
    .map_err(|e| SubError::Invalid(format!("Template regex error: {e}")))?;

    let rendered_body = placeholder_re
        .replace_all(&tpl.content, |caps: &regex::Captures<'_>| {
            match &caps[1] {
                "PROXIES" => proxies_str.trim_end().to_string(),
                "PROXY_NAMES" => names_str.trim_end().to_string(),
                "LINKS" => links_joined.clone(),
                "LINKS_BASE64" => links_b64.clone(),
                "SINGBOX_OUTBOUNDS" => sb_outbounds_str.clone(),
                "XRAY_OUTBOUNDS" => xray_outbounds_str.clone(),
                "USERNAME" => escaped_username.clone(),
                "UUID" => escaped_uuid.clone(),
                "UPLOAD" => upload_str.clone(),
                "DOWNLOAD" => download_str.clone(),
                "TOTAL" => total_str.clone(),
                "EXPIRE" => expire_str.clone(),
                other => format!("{{{{{other}}}}}"),
            }
        })
        .into_owned();

    // Validate structured outputs so broken templates fail cleanly
    match tpl.template_type {
        TemplateType::XrayJson | TemplateType::Singbox => {
            serde_json::from_str::<Value>(&rendered_body).map_err(|e| {
                SubError::Invalid(format!("Rendered JSON template is invalid: {e}"))
            })?;
        }
        TemplateType::Mihomo | TemplateType::Clash | TemplateType::Stash => {
            serde_yaml::from_str::<serde_yaml::Value>(&rendered_body).map_err(|e| {
                SubError::Invalid(format!("Rendered YAML template is invalid: {e}"))
            })?;
        }
        TemplateType::XrayBase64 => {}
    }

    let format = match tpl.template_type {
        TemplateType::XrayJson => SubFormat::Original,
        TemplateType::XrayBase64 => SubFormat::Base64,
        TemplateType::Mihomo | TemplateType::Clash | TemplateType::Stash => SubFormat::Clash,
        TemplateType::Singbox => SubFormat::Singbox,
    };

    Ok(RenderedSubscription {
        body_bytes: rendered_body.as_bytes().to_vec(),
        body: rendered_body,
        content_type: tpl.template_type.content_type(),
        headers: headers(info, format, ClientProfile::Generic),
        format,
        early_status: None,
    })
}

/// Request context evaluated by Subscription Request Rules (SRR).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SrrContext {
    pub user_agent: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwid: Option<String>,
}

/// Matching operator for a single [`SrrCondition`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SrrOperator {
    Contains,
    Equals,
    Regex,
    Exists,
}

/// Condition evaluated against request headers or metadata (`user-agent`, `x-hwid`, `client-ip`, etc.).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SrrCondition {
    pub header: String,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub negate: bool,
    pub operator: SrrOperator,
}

/// Age encryption target for SRR responses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AgeEncryptionConfig {
    Recipients(Vec<String>),
    Passphrase(String),
}

/// Action taken when an [`SrrRule`] matches.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SrrAction {
    RespondWithRemarks(Vec<String>),
    RejectStatus(u16),
    SocketDrop,
    SelectTemplate(String),
    OverrideFormat(SubFormat),
    AgeEncrypt,
}

/// Subscription Request Rule (SRR) evaluated in priority order.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SrrRule {
    pub id: String,
    pub name: String,
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub conditions: Vec<SrrCondition>,
    pub action: SrrAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_config: Option<AgeEncryptionConfig>,
}

/// Aggregated decision produced by [`evaluate_srr`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SrrDecision {
    pub matched_rule_ids: Vec<String>,
    pub early_status: Option<u16>,
    pub socket_drop: bool,
    pub remarks: Option<Vec<String>>,
    pub template_id: Option<String>,
    pub override_format: Option<SubFormat>,
    pub age_config: Option<AgeEncryptionConfig>,
}

fn eval_condition(ctx: &SrrContext, cond: &SrrCondition) -> bool {
    let key = cond.header.trim().to_ascii_lowercase();
    let val_opt: Option<&str> = match key.as_str() {
        "user-agent" => (!ctx.user_agent.is_empty()).then_some(ctx.user_agent.as_str()),
        "client-ip" | "x-client-ip" => ctx.client_ip.as_deref(),
        "x-hwid" | "hwid" => ctx
            .hwid
            .as_deref()
            .or_else(|| ctx.headers.get("x-hwid").map(String::as_str)),
        other => ctx.headers.get(other).map(String::as_str),
    };

    let matched = match cond.operator {
        SrrOperator::Exists => val_opt.is_some_and(|v| !v.is_empty()),
        SrrOperator::Contains => val_opt
            .is_some_and(|v| v.to_ascii_lowercase().contains(&cond.pattern.to_ascii_lowercase())),
        SrrOperator::Equals => val_opt.is_some_and(|v| v == cond.pattern),
        SrrOperator::Regex => match (val_opt, Regex::new(&cond.pattern)) {
            (Some(v), Ok(re)) => re.is_match(v),
            _ => false,
        },
    };

    if cond.negate {
        !matched
    } else {
        matched
    }
}

/// Pure, deterministic priority-ordered SRR evaluator.
pub fn evaluate_srr(ctx: &SrrContext, rules: &[SrrRule]) -> SrrDecision {
    let mut ordered: Vec<&SrrRule> = rules.iter().filter(|r| r.enabled).collect();
    ordered.sort_by_key(|r| r.priority);

    let mut decision = SrrDecision::default();
    for rule in ordered {
        if rule.conditions.is_empty() {
            continue;
        }
        let all_match = rule.conditions.iter().all(|c| eval_condition(ctx, c));
        if !all_match {
            continue;
        }
        decision.matched_rule_ids.push(rule.id.clone());
        match &rule.action {
            SrrAction::SocketDrop => {
                decision.socket_drop = true;
                return decision;
            }
            SrrAction::RejectStatus(code) => {
                decision.early_status = Some(*code);
                return decision;
            }
            SrrAction::RespondWithRemarks(lines) => {
                decision.remarks = Some(lines.clone());
                return decision;
            }
            SrrAction::SelectTemplate(tpl_id) => {
                decision.template_id = Some(tpl_id.clone());
            }
            SrrAction::OverrideFormat(fmt) => {
                decision.override_format = Some(*fmt);
            }
            SrrAction::AgeEncrypt => {
                if let Some(ref cfg) = rule.age_config {
                    decision.age_config = Some(cfg.clone());
                }
            }
        }
    }
    decision
}

/// Encrypts subscription bytes using `age` (`age1...` X25519, `age1pq1...` MLKEM768+X25519, or scrypt passphrase).
pub fn encrypt_age(
    plaintext: &[u8],
    cfg: &AgeEncryptionConfig,
    armor: bool,
) -> Result<Vec<u8>, SubError> {
    let encryptor = match cfg {
        AgeEncryptionConfig::Passphrase(pass) => {
            if pass.is_empty() {
                return Err(SubError::Invalid("Empty age passphrase".into()));
            }
            age::Encryptor::with_user_passphrase(SecretString::from(pass.clone()))
        }
        AgeEncryptionConfig::Recipients(list) => {
            if list.is_empty() {
                return Err(SubError::Invalid("No age recipients specified".into()));
            }
            let mut parsed: Vec<Box<dyn age::Recipient>> = Vec::with_capacity(list.len());
            for item in list {
                let r = item.trim();
                if r.starts_with("age1pq1") {
                    let pq: age::tagpq::Recipient = r.parse().map_err(|e| {
                        SubError::Invalid(format!("Invalid age PQ recipient '{r}': {e:?}"))
                    })?;
                    parsed.push(Box::new(pq));
                } else {
                    let x: age::x25519::Recipient = r.parse().map_err(|e| {
                        SubError::Invalid(format!("Invalid age X25519 recipient '{r}': {e}"))
                    })?;
                    parsed.push(Box::new(x));
                }
            }
            age::Encryptor::with_recipients(parsed.iter().map(|r| &**r))
                .map_err(|e| SubError::Invalid(format!("Failed to initialize age encryptor: {e}")))?
        }
    };

    let mut output = Vec::new();
    if armor {
        let armor_writer = ArmoredWriter::wrap_output(&mut output, ArmorFormat::AsciiArmor)
            .map_err(|e| SubError::Invalid(format!("Age armor init failed: {e}")))?;
        let mut writer = encryptor
            .wrap_output(armor_writer)
            .map_err(|e| SubError::Invalid(format!("Age wrap_output failed: {e}")))?;
        writer
            .write_all(plaintext)
            .map_err(|e| SubError::Invalid(format!("Age write failed: {e}")))?;
        let armor_finish = writer
            .finish()
            .map_err(|e| SubError::Invalid(format!("Age finish failed: {e}")))?;
        armor_finish
            .finish()
            .map_err(|e| SubError::Invalid(format!("Age armor finish failed: {e}")))?;
    } else {
        let mut writer = encryptor
            .wrap_output(&mut output)
            .map_err(|e| SubError::Invalid(format!("Age wrap_output failed: {e}")))?;
        writer
            .write_all(plaintext)
            .map_err(|e| SubError::Invalid(format!("Age write failed: {e}")))?;
        writer
            .finish()
            .map_err(|e| SubError::Invalid(format!("Age finish failed: {e}")))?;
    }
    Ok(output)
}
