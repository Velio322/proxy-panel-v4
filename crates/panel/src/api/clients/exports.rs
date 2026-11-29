use super::ensure_client_access;
use crate::api::common::valid_id;
use crate::auth::extract::AuthUser;
use crate::db::enums::{DbProtocol, Protocol};
use crate::error::{AppError, AppResult};
use crate::services::protocol_credentials;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::NaiveDateTime;
use mypanel_proto::links::{build_entry, EntryContext};
use mypanel_proto::openwrt::{
    generate_openclash_uci, generate_openclash_yaml_with_ts, generate_passwall_subscription,
    generate_singbox_subscription, generate_ssr_subscription, InboundExport,
};
use mypanel_proto::subscription::render_json as render_sub_json;
use serde_json::{json, Value};
use sqlx::Row;

async fn collect_client_openwrt_nodes(
    state: &AppState,
    client_id: &str,
) -> AppResult<(String, Vec<InboundExport>)> {
    let c_row = sqlx::query(
        r#"SELECT uuid, username, protocols FROM "Client" WHERE id = $1"#,
    )
    .bind(client_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let client_uuid: String = c_row.try_get("uuid")?;
    let username: String = c_row.try_get("username")?;
    let protocols: Value = c_row.try_get("protocols")?;

    let rows = sqlx::query(
        r#"SELECT i.id, i.protocol, i.tag, i.port, i.settings, i.stream, n.host
           FROM "ClientInbound" ci
           JOIN "Client" c ON c.id = ci."clientId"
           JOIN "Inbound" i ON i.id = ci."inboundId"
           JOIN "Node" n ON n.id = i."nodeId"
           WHERE ci."clientId" = $1 AND ci.enable = true AND i.enable = true AND n.active = true
             AND (
               c."allNodes" = true
               OR EXISTS (
                 SELECT 1 FROM "ClientNode" cn
                 WHERE cn."clientId" = ci."clientId" AND cn."nodeId" = i."nodeId"
               )
             )"#,
    )
    .bind(client_id)
    .fetch_all(&state.db)
    .await?;

    let mut nodes = Vec::new();
    for r in rows {
        let db_proto: DbProtocol = r.try_get("protocol")?;
        let proto: Protocol = db_proto.into();
        let allowed = protocols
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(proto.as_str())));
        if !allowed {
            continue;
        }
        let mut settings: Value = r.try_get("settings")?;
        let stream: Value = r.try_get("stream")?;
        let tag: String = r.try_get("tag")?;
        let port: i32 = r.try_get("port")?;
        let host: String = r.try_get("host")?;
        let ss_method = settings.get("method").and_then(Value::as_str);

        let secret = if proto.is_uuid_auth() {
            String::new()
        } else {
            protocol_credentials::get_protocol_secret(state, client_id, proto, ss_method).await?
        };
        let port_u16 = u16::try_from(port).unwrap_or(443);
        let ctx = EntryContext {
            node_host: host.clone(),
            port: port_u16,
            client_uuid: client_uuid.clone(),
            client_id: client_id.to_string(),
            secret,
        };
        if let Ok(Some(entry)) = build_entry(proto, &tag, &settings, &stream, &ctx) {
            if let Some(obj) = settings.as_object_mut() {
                if !entry.uuid.is_empty() {
                    let has_id = obj
                        .get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    if !has_id {
                        obj.insert("id".into(), json!(entry.uuid));
                    }
                }
                if !entry.password.is_empty() {
                    obj.insert("password".into(), json!(entry.password));
                }
                if !entry.username.is_empty() {
                    obj.entry("username").or_insert_with(|| json!(entry.username));
                }
            }
            let resolved_ip = crate::api::sub::resolve_host_to_ip(state, &host).await;
            nodes.push(InboundExport {
                protocol: proto,
                tag: entry.tag,
                host,
                port: port_u16,
                settings,
                stream,
                resolved_ip,
            });
        }
    }
    Ok((username, nodes))
}

pub(super) async fn export_openclash(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Response> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;
    let (_username, nodes) = collect_client_openwrt_nodes(&state, &id).await?;
    let yaml = generate_openclash_yaml_with_ts(&nodes, &crate::db::ts::format_iso(&crate::db::now()))
        .map_err(|e| AppError::internal(format!("OpenClash YAML generation failed: {e}")))?;
    let uci_cmds: Vec<_> = nodes.iter().flat_map(generate_openclash_uci).collect();
    let uci_json = serde_json::to_string_pretty(&uci_cmds)
        .map_err(|e| AppError::internal(format!("OpenClash UCI serialization failed: {e}")))?;

    let mut res = (
        StatusCode::OK,
        format!("# OpenClash UCI\n# {uci_json}\n\n# OpenClash YAML\n{yaml}"),
    )
        .into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/yaml; charset=utf-8"),
    );
    Ok(res)
}

pub(super) async fn export_passwall(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Response> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;
    let (_username, nodes) = collect_client_openwrt_nodes(&state, &id).await?;
    let cfg = generate_passwall_subscription(&nodes)
        .map_err(|e| AppError::internal(format!("Passwall config generation failed: {e}")))?;

    let mut res = (StatusCode::OK, cfg).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    Ok(res)
}

pub(super) async fn export_uci(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Response> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;
    let (_username, nodes) = collect_client_openwrt_nodes(&state, &id).await?;
    let uci_cmds: Vec<_> = nodes.iter().flat_map(generate_openclash_uci).collect();
    let body = serde_json::to_string_pretty(&uci_cmds)
        .map_err(|e| AppError::internal(format!("UCI serialization failed: {e}")))?;

    let mut res = (StatusCode::OK, body).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    Ok(res)
}

pub(super) async fn export_singbox(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Response> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;
    let c_row = sqlx::query(r#"SELECT uuid, protocols FROM "Client" WHERE id = $1"#)
        .bind(&id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::not_found("Client not found"))?;
    let uuid: String = c_row.try_get("uuid")?;
    let protocols_val: Value = c_row.try_get("protocols")?;
    let entries = crate::api::sub::load_client_entries(&state, &id, &uuid, &protocols_val).await?;
    let cfg = if !entries.is_empty() {
        mypanel_proto::subscription::render_singbox_outbounds(&entries)
            .map_err(|e| AppError::internal(format!("Sing-box config generation failed: {e}")))?
    } else {
        let (_username, nodes) = collect_client_openwrt_nodes(&state, &id).await?;
        generate_singbox_subscription(&nodes)
            .map_err(|e| AppError::internal(format!("Sing-box config generation failed: {e}")))?
    };

    let mut res = (StatusCode::OK, cfg).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    Ok(res)
}

pub(super) async fn get_links(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;

    let r = sqlx::query(
        r#"SELECT uuid, username, "trafficLimit", "uploadTraffic", "downloadTraffic",
                  "expireAt", protocols
           FROM "Client" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let uuid: String = r.try_get("uuid")?;
    let username: String = r.try_get("username")?;
    let traffic_limit: i64 = r.try_get("trafficLimit")?;
    let upload_traffic: i64 = r.try_get("uploadTraffic")?;
    let download_traffic: i64 = r.try_get("downloadTraffic")?;
    let expire_at: Option<NaiveDateTime> = r.try_get("expireAt").ok().flatten();
    let protocols_val: Value = r.try_get("protocols")?;

    let info = crate::api::sub::build_user_info(
        username,
        uuid.clone(),
        upload_traffic,
        download_traffic,
        traffic_limit,
        expire_at,
        state.cfg.sub_url.clone(),
    );

    let entries = crate::api::sub::load_client_entries(&state, &id, &uuid, &protocols_val).await?;
    let rendered = render_sub_json(&entries, &info)
        .map_err(|e| AppError::internal(format!("Failed to render client links: {e}")))?;
    let payload: Value = serde_json::from_str(&rendered)
        .map_err(|e| AppError::internal(format!("Failed to serialize client links: {e}")))?;
    Ok(Json(payload))
}

pub(super) async fn export_ssr(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Response> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;
    let (_username, nodes) = collect_client_openwrt_nodes(&state, &id).await?;
    let cfg = generate_ssr_subscription(&nodes)
        .map_err(|e| AppError::internal(format!("SSR config generation failed: {e}")))?;

    let mut res = (StatusCode::OK, cfg).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    Ok(res)
}
