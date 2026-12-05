mod bulk;
mod diagnostics;
mod exports;

#[allow(unused_imports)]
pub(crate) use diagnostics::compute_client_app_matrix;

use bulk::{
    bulk_action, bulk_ban, bulk_delete, delete_device, import_clients, import_csv, list_devices,
    migrate_clients, reset_devices,
};
use diagnostics::subscription_diagnostics;
use exports::{
    export_openclash, export_passwall, export_singbox, export_ssr, export_uci, get_links,
};

use crate::api::common::{like_pattern, ok, positive_int, valid_id, AppJson};
use crate::audit::{self, AuditEntry};
use crate::auth::extract::AuthUser;
use crate::auth::password::hash_password;
use crate::db::enums::{DbProtocol, Protocol, TrafficResetStrategy};
use crate::error::{AppError, AppResult};
use crate::net::{user_agent, ClientIp};
use crate::services::{enforcement, outbox};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, NaiveDateTime};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder, Row, Transaction};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/bulk", post(bulk_action))
        .route("/bulk/delete", post(bulk_delete))
        .route("/bulk/ban", post(bulk_ban))
        .route("/import", post(import_clients))
        .route("/import/csv", post(import_csv))
        .route("/migrate", post(migrate_clients))
        .route("/{id}", get(get_one).put(update).delete(remove))
        .route("/{id}/reset-traffic", post(reset_traffic))
        .route("/{id}/toggle-ban", post(toggle_ban))
        .route("/{id}/stats", get(stats))
        .route("/{id}/traffic-daily", get(traffic_daily))
        .route(
            "/{id}/inbounds",
            get(get_client_inbounds).post(bind_inbounds).put(bind_inbounds),
        )
        .route(
            "/{id}/nodes",
            get(get_client_nodes).post(set_client_nodes).put(set_client_nodes),
        )
        .route("/{id}/devices", get(list_devices).delete(reset_devices))
        .route("/{id}/devices/{hwid}", delete(delete_device))
        .route("/{id}/export/openclash", get(export_openclash))
        .route("/{id}/export/passwall", get(export_passwall))
        .route("/{id}/export/uci", get(export_uci))
        .route("/{id}/export/singbox", get(export_singbox))
        .route("/{id}/export/ssr", get(export_ssr))
        .route("/{id}/links", get(get_links))
        .route("/{id}/subscription-diagnostics", get(subscription_diagnostics))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListQuery {
    search: Option<String>,
    page: Option<String>,
    limit: Option<String>,
    reseller_id: Option<String>,
    banned: Option<String>,
    protocol: Option<String>,
    node_id: Option<String>,
    pinned_only: Option<String>,
    #[serde(alias = "sortBy")]
    sort: Option<String>,
    #[serde(alias = "sortOrder")]
    order: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateClientReq {
    username: String,
    email: Option<String>,
    password: Option<String>,
    traffic_limit: Option<i64>,
    expire_at: Option<String>,
    note: Option<String>,
    protocols: Option<Vec<String>>,
    all_nodes: Option<bool>,
    node_ids: Option<Vec<String>>,
    reseller_id: Option<String>,
    restriction_mode: Option<String>,
    traffic_reset_day: Option<i32>,
    reset_strategy: Option<String>,
    plan_id: Option<String>,
    device_limit: Option<i32>,
    on_hold: Option<bool>,
    on_hold_duration_days: Option<i32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateClientReq {
    email: Option<Option<String>>,
    password: Option<String>,
    traffic_limit: Option<i64>,
    expire_at: Option<Option<String>>,
    banned: Option<bool>,
    restriction_mode: Option<String>,
    traffic_reset_day: Option<Option<i32>>,
    reset_strategy: Option<String>,
    note: Option<Option<String>>,
    protocols: Option<Vec<String>>,
    all_nodes: Option<bool>,
    node_ids: Option<Vec<String>>,
    plan_id: Option<Option<String>>,
    device_limit: Option<Option<i32>>,
    on_hold: Option<bool>,
    on_hold_duration_days: Option<Option<i32>>,
}

#[derive(Debug, Deserialize)]
struct DaysQuery {
    days: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BindInboundsReq {
    inbound_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetClientNodesReq {
    all_nodes: Option<bool>,
    node_ids: Option<Vec<String>>,
    sync_inbounds: Option<bool>,
}

pub(super) fn extract_protocols_from_json(val: &Value) -> Vec<String> {
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub(super) async fn normalize_and_validate_node_ids(
    tx: &mut Transaction<'_, Postgres>,
    raw: &[String],
) -> AppResult<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for r in raw {
        let trimmed = r.trim();
        if trimmed.is_empty() {
            continue;
        }
        valid_id(trimmed)?;
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    if !out.is_empty() {
        let count: i64 =
            sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Node" WHERE id = ANY($1::text[])"#)
                .bind(&out)
                .fetch_one(&mut **tx)
                .await?;
        if count != i64::try_from(out.len()).unwrap_or(i64::MAX) {
            return Err(AppError::bad_request("One or more nodeIds do not exist"));
        }
    }
    Ok(out)
}

fn resolve_node_scope(all_nodes: Option<bool>, node_ids: Option<&[String]>) -> (bool, Vec<String>) {
    match (all_nodes, node_ids) {
        (Some(true), _) => (true, Vec::new()),
        (_, Some(ids)) if !ids.is_empty() => (false, ids.to_vec()),
        (Some(false), _) => (false, Vec::new()),
        _ => (true, Vec::new()),
    }
}

pub(super) async fn collect_client_affected_nodes_tx(
    tx: &mut Transaction<'_, Postgres>,
    client_id: &str,
) -> AppResult<Vec<String>> {
    let rows: Vec<String> = sqlx::query_scalar(
        r#"SELECT DISTINCT nid FROM (
               SELECT i."nodeId" AS nid
               FROM "ClientInbound" ci
               JOIN "Inbound" i ON i.id = ci."inboundId"
               WHERE ci."clientId" = $1
               UNION
               SELECT cn."nodeId" AS nid
               FROM "ClientNode" cn
               WHERE cn."clientId" = $1
           ) sub"#,
    )
    .bind(client_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn sync_client_nodes_and_inbounds_tx(
    tx: &mut Transaction<'_, Postgres>,
    client_id: &str,
    client_uuid: &str,
    protocols: &[String],
    all_nodes: bool,
    node_ids: &[String],
    sync_inbounds: bool,
    now: NaiveDateTime,
) -> AppResult<Vec<String>> {
    let mut affected = collect_client_affected_nodes_tx(tx, client_id).await?;

    sqlx::query(r#"UPDATE "Client" SET "allNodes" = $2, "updatedAt" = $3 WHERE id = $1"#)
        .bind(client_id)
        .bind(all_nodes)
        .bind(now)
        .execute(&mut **tx)
        .await?;

    sqlx::query(r#"DELETE FROM "ClientNode" WHERE "clientId" = $1"#)
        .bind(client_id)
        .execute(&mut **tx)
        .await?;

    if !all_nodes && !node_ids.is_empty() {
        for nid in node_ids {
            sqlx::query(
                r#"INSERT INTO "ClientNode" (id, "clientId", "nodeId", "createdAt")
                   VALUES ($1, $2, $3, $4)
                   ON CONFLICT ("clientId", "nodeId") DO NOTHING"#,
            )
            .bind(crate::db::new_id())
            .bind(client_id)
            .bind(nid)
            .bind(now)
            .execute(&mut **tx)
            .await?;
        }
    }

    if sync_inbounds {
        if !all_nodes {
            if node_ids.is_empty() {
                sqlx::query(r#"DELETE FROM "ClientInbound" WHERE "clientId" = $1"#)
                    .bind(client_id)
                    .execute(&mut **tx)
                    .await?;
            } else {
                sqlx::query(
                    r#"DELETE FROM "ClientInbound" ci
                       USING "Inbound" i
                       WHERE ci."inboundId" = i.id
                         AND ci."clientId" = $1
                         AND NOT (i."nodeId" = ANY($2::text[]))"#,
                )
                .bind(client_id)
                .bind(node_ids)
                .execute(&mut **tx)
                .await?;

                if !protocols.is_empty() {
                    sqlx::query(
                        r#"INSERT INTO "ClientInbound" (id, "clientId", "inboundId", uuid, enable, "createdAt")
                           SELECT gen_random_uuid()::text, $1, i.id, $2, true, $3
                           FROM "Inbound" i
                           WHERE i.enable = true
                             AND i."nodeId" = ANY($4::text[])
                             AND i.protocol::text = ANY($5::text[])
                           ON CONFLICT ("clientId", "inboundId") DO NOTHING"#,
                    )
                    .bind(client_id)
                    .bind(client_uuid)
                    .bind(now)
                    .bind(node_ids)
                    .bind(protocols)
                    .execute(&mut **tx)
                    .await?;
                }
            }
        } else if !protocols.is_empty() {
            sqlx::query(
                r#"INSERT INTO "ClientInbound" (id, "clientId", "inboundId", uuid, enable, "createdAt")
                   SELECT gen_random_uuid()::text, $1, i.id, $2, true, $3
                   FROM "Inbound" i
                   WHERE i.enable = true
                     AND i.protocol::text = ANY($4::text[])
                   ON CONFLICT ("clientId", "inboundId") DO NOTHING"#,
            )
            .bind(client_id)
            .bind(client_uuid)
            .bind(now)
            .bind(protocols)
            .execute(&mut **tx)
            .await?;
        }
    }

    let after = collect_client_affected_nodes_tx(tx, client_id).await?;
    for nid in after {
        if !affected.contains(&nid) {
            affected.push(nid);
        }
    }
    Ok(affected)
}

async fn attach_client_nodes(pool: &sqlx::PgPool, items: &mut [Value]) -> AppResult<()> {
    if items.is_empty() {
        return Ok(());
    }
    let client_ids: Vec<String> = items
        .iter()
        .filter_map(|v| v.get("id").and_then(Value::as_str).map(ToString::to_string))
        .collect();
    if client_ids.is_empty() {
        return Ok(());
    }

    let rows = sqlx::query(
        r#"SELECT cn."clientId" AS client_id, n.id AS node_id, n.name, n.host,
                  n.status::text AS status, n.country
           FROM "ClientNode" cn
           JOIN "Node" n ON n.id = cn."nodeId"
           WHERE cn."clientId" = ANY($1::text[])
           ORDER BY n.name ASC"#,
    )
    .bind(&client_ids)
    .fetch_all(pool)
    .await?;

    let mut map_ids: HashMap<String, Vec<String>> = HashMap::new();
    let mut map_nodes: HashMap<String, Vec<Value>> = HashMap::new();
    for r in rows {
        let cid: String = r.try_get("client_id")?;
        let nid: String = r.try_get("node_id")?;
        let name: String = r.try_get("name")?;
        let host: String = r.try_get("host")?;
        let status: Option<String> = r.try_get("status").ok();
        let country: Option<String> = r.try_get("country").ok().flatten();
        map_ids.entry(cid.clone()).or_default().push(nid.clone());
        map_nodes.entry(cid).or_default().push(json!({
            "id": nid,
            "name": name,
            "host": host,
            "status": status,
            "country": country,
        }));
    }

    for item in items.iter_mut() {
        if let Some(m) = item.as_object_mut() {
            let cid = m
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let ids = map_ids.remove(&cid).unwrap_or_default();
            let nodes = map_nodes.remove(&cid).unwrap_or_default();
            m.insert("nodeIds".into(), json!(ids));
            m.insert("nodes".into(), json!(nodes));
        }
    }
    Ok(())
}

/// Validates `Client.protocols` against the 10-variant `Protocol` enum.
pub(super) fn validate_protocols(raw: &[String]) -> AppResult<Vec<String>> {
    let mut out = Vec::with_capacity(raw.len());
    for p in raw {
        let parsed = Protocol::from_str(p)
            .map_err(|_| AppError::validation("protocols", format!("Unsupported protocol: {p}")))?;
        let s = parsed.as_str().to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

/// Resyncs `ClientInbound` bindings when `Client.protocols` is updated (scoped by node binding).
pub(super) async fn resync_bindings(
    tx: &mut Transaction<'_, Postgres>,
    client_id: &str,
    client_uuid: &str,
    old_protocols: &[String],
    new_protocols: &[String],
    now: NaiveDateTime,
) -> AppResult<()> {
    if new_protocols.is_empty() {
        sqlx::query(r#"DELETE FROM "ClientInbound" WHERE "clientId" = $1"#)
            .bind(client_id)
            .execute(&mut **tx)
            .await?;
        return Ok(());
    }
    sqlx::query(
        r#"DELETE FROM "ClientInbound" ci
           USING "Inbound" i
           WHERE ci."inboundId" = i.id
             AND ci."clientId" = $1
             AND NOT (i.protocol::text = ANY($2::text[]))"#,
    )
    .bind(client_id)
    .bind(new_protocols)
    .execute(&mut **tx)
    .await?;

    let added: Vec<String> = new_protocols
        .iter()
        .filter(|p| !old_protocols.iter().any(|o| o.eq_ignore_ascii_case(p)))
        .cloned()
        .collect();
    if !added.is_empty() {
        sqlx::query(
            r#"INSERT INTO "ClientInbound" (id, "clientId", "inboundId", uuid, enable, "createdAt")
               SELECT gen_random_uuid()::text, c.id, i.id, $2, true, $3
               FROM "Inbound" i
               JOIN "Client" c ON c.id = $1
               WHERE i.enable = true
                 AND i.protocol::text = ANY($4::text[])
                 AND (
                   c."allNodes" = true
                   OR EXISTS (
                     SELECT 1 FROM "ClientNode" cn
                     WHERE cn."clientId" = c.id AND cn."nodeId" = i."nodeId"
                   )
                 )
               ON CONFLICT ("clientId", "inboundId") DO NOTHING"#,
        )
        .bind(client_id)
        .bind(client_uuid)
        .bind(now)
        .bind(&added)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Transactional reseller client-count + traffic-limit check with `FOR UPDATE`.
async fn check_reseller_limits_tx(
    tx: &mut Transaction<'_, Postgres>,
    reseller_id: &str,
) -> AppResult<()> {
    let row = sqlx::query(
        r#"SELECT "maxClients", "trafficLimit", "usedTraffic", active
           FROM "Reseller" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(reseller_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| AppError::bad_request("Reseller not found"))?;

    let active: bool = row.try_get("active")?;
    if !active {
        return Err(AppError::forbidden("Reseller account is inactive"));
    }
    let max_clients: i32 = row.try_get("maxClients")?;
    let traffic_limit: i64 = row.try_get("trafficLimit")?;
    let used_traffic: i64 = row.try_get("usedTraffic")?;

    let current_clients: i64 =
        sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Client" WHERE "resellerId" = $1"#)
            .bind(reseller_id)
            .fetch_one(&mut **tx)
            .await?;
    if current_clients >= i64::from(max_clients) {
        return Err(AppError::forbidden("Reseller client limit reached"));
    }
    if traffic_limit > 0 && used_traffic >= traffic_limit {
        return Err(AppError::forbidden("Reseller traffic limit exceeded"));
    }
    Ok(())
}

pub(super) async fn ensure_client_access(
    state: &AppState,
    user: &AuthUser,
    client_id: &str,
) -> AppResult<()> {
    if let Some(rid) = user.tenant_scope()? {
        let count: i64 = sqlx::query_scalar(
            r#"SELECT COUNT(*) FROM "Client" WHERE id = $1 AND "resellerId" = $2"#,
        )
        .bind(client_id)
        .bind(&rid)
        .fetch_one(&state.db)
        .await?;
        if count == 0 {
            return Err(AppError::not_found("Client not found"));
        }
    }
    Ok(())
}

fn client_row_to_json(r: &sqlx::postgres::PgRow) -> AppResult<Value> {
    let expire_at: Option<NaiveDateTime> = r.try_get("expireAt")?;
    let restricted_at: Option<NaiveDateTime> = r.try_get("restrictedAt")?;
    let next_reset: Option<NaiveDateTime> = r.try_get("nextTrafficResetAt")?;
    let last_reset: Option<NaiveDateTime> = r.try_get("lastTrafficResetAt")?;
    let last_active: Option<NaiveDateTime> = r.try_get("lastActiveAt")?;
    let activated_at: Option<NaiveDateTime> = r.try_get("activatedAt").ok().flatten();
    let created_at: NaiveDateTime = r.try_get("createdAt")?;
    let updated_at: NaiveDateTime = r.try_get("updatedAt")?;

    Ok(json!({
        "id": r.try_get::<String, _>("id")?,
        "uuid": r.try_get::<String, _>("uuid")?,
        "username": r.try_get::<String, _>("username")?,
        "email": r.try_get::<Option<String>, _>("email")?,
        "trafficLimit": r.try_get::<i64, _>("trafficLimit")?,
        "usedTraffic": r.try_get::<i64, _>("usedTraffic")?,
        "uploadTraffic": r.try_get::<i64, _>("uploadTraffic")?,
        "downloadTraffic": r.try_get::<i64, _>("downloadTraffic")?,
        "expireAt": expire_at.map(|d| crate::db::ts::format_iso(&d)),
        "banned": r.try_get::<bool, _>("banned")?,
        "restrictionMode": r.try_get::<String, _>("restrictionMode")?,
        "restrictionReason": r.try_get::<Option<String>, _>("restrictionReason")?,
        "restrictedAt": restricted_at.map(|d| crate::db::ts::format_iso(&d)),
        "trafficResetDay": r.try_get::<Option<i32>, _>("trafficResetDay")?,
        "nextTrafficResetAt": next_reset.map(|d| crate::db::ts::format_iso(&d)),
        "lastTrafficResetAt": last_reset.map(|d| crate::db::ts::format_iso(&d)),
        "resetStrategy": r.try_get::<Option<String>, _>("resetStrategy").ok().flatten().unwrap_or_else(|| "NO_RESET".into()),
        "accessRevision": r.try_get::<i32, _>("accessRevision")?,
        "note": r.try_get::<Option<String>, _>("note")?,
        "telegramId": r.try_get::<Option<i64>, _>("telegramId")?,
        "subId": r.try_get::<String, _>("subId")?,
        "subToken": r.try_get::<String, _>("subToken")?,
        "protocols": r.try_get::<Value, _>("protocols")?,
        "allNodes": r.try_get::<bool, _>("allNodes").unwrap_or(true),
        "planId": r.try_get::<Option<String>, _>("planId").ok().flatten(),
        "deviceLimit": r.try_get::<Option<i32>, _>("deviceLimit").ok().flatten(),
        "onHold": r.try_get::<Option<bool>, _>("onHold").ok().flatten().unwrap_or(false),
        "onHoldDurationDays": r.try_get::<Option<i32>, _>("onHoldDurationDays").ok().flatten(),
        "activatedAt": activated_at.map(|d| crate::db::ts::format_iso(&d)),
        "lastActiveAt": last_active.map(|d| crate::db::ts::format_iso(&d)),
        "lastLoginIp": r.try_get::<Option<String>, _>("lastLoginIp")?,
        "createdAt": crate::db::ts::format_iso(&created_at),
        "updatedAt": crate::db::ts::format_iso(&updated_at),
        "resellerId": r.try_get::<Option<String>, _>("resellerId")?,
    }))
}

async fn list(
    State(state): State<AppState>,
    user: AuthUser,
    Query(q): Query<ListQuery>,
) -> AppResult<Json<Value>> {
    let tenant = user.tenant_scope()?;
    let page = positive_int(q.page.as_deref(), 1, 100_000, "page")?;
    let limit = positive_int(q.limit.as_deref(), 20, 100, "limit")?;
    let offset = (page - 1) * limit;

    let sort_col = match q.sort.as_deref().unwrap_or("createdAt") {
        "updatedAt" => r#"c."updatedAt""#,
        "username" => "c.username",
        "expireAt" => r#"c."expireAt""#,
        "usedTraffic" => r#"c."usedTraffic""#,
        "trafficLimit" => r#"c."trafficLimit""#,
        "lastActiveAt" => r#"c."lastActiveAt""#,
        _ => r#"c."createdAt""#,
    };
    let sort_dir = if q.order.as_deref().is_some_and(|o| o.eq_ignore_ascii_case("asc")) {
        "ASC"
    } else {
        "DESC"
    };

    let mut count_qb = QueryBuilder::new(r#"SELECT COUNT(*) FROM "Client" c WHERE 1=1"#);
    let mut data_qb = QueryBuilder::new(
        r#"SELECT c.id, c.uuid, c.username, c.email, c."trafficLimit", c."usedTraffic",
                  c."uploadTraffic", c."downloadTraffic", c."expireAt", c.banned,
                  c."restrictionMode", c."restrictionReason", c."restrictedAt",
                  c."trafficResetDay", c."nextTrafficResetAt", c."lastTrafficResetAt",
                  c."resetStrategy", c."accessRevision", c.note, c."telegramId",
                  c."subId", c."subToken", c.protocols, c."allNodes", c."planId", c."deviceLimit",
                  c."onHold", c."onHoldDurationDays", c."activatedAt",
                  c."lastActiveAt", c."lastLoginIp", c."createdAt", c."updatedAt", c."resellerId",
                  r.name AS reseller_name
           FROM "Client" c
           LEFT JOIN "Reseller" r ON r.id = c."resellerId"
           WHERE 1=1"#,
    );

    if let Some(ref rid) = tenant {
        for qb in [&mut count_qb, &mut data_qb] {
            qb.push(r#" AND c."resellerId" = "#).push_bind(rid.clone());
        }
    } else if let Some(ref rid) = q
        .reseller_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        for qb in [&mut count_qb, &mut data_qb] {
            qb.push(r#" AND c."resellerId" = "#)
                .push_bind(rid.to_string());
        }
    }

    if let Some(ref s) = q.search.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let pat = like_pattern(s);
        for qb in [&mut count_qb, &mut data_qb] {
            qb.push(r#" AND (c.username ILIKE "#)
                .push_bind(pat.clone())
                .push(r#" OR c.email ILIKE "#)
                .push_bind(pat.clone())
                .push(r#" OR c.uuid ILIKE "#)
                .push_bind(pat.clone())
                .push(")");
        }
    }

    if let Some(ref b) = q.banned {
        let bv = b == "true";
        for qb in [&mut count_qb, &mut data_qb] {
            qb.push(r#" AND c.banned = "#).push_bind(bv);
        }
    }

    if let Some(ref proto) = q.protocol.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let upper = proto.to_ascii_uppercase();
        let parsed = Protocol::from_str(&upper).map_err(|_| {
            AppError::validation("protocol", format!("Unsupported protocol: {proto}"))
        })?;
        let proto_str = parsed.as_str().to_string();
        for qb in [&mut count_qb, &mut data_qb] {
            qb.push(r#" AND c.protocols::jsonb @> jsonb_build_array("#)
                .push_bind(proto_str.clone())
                .push("::text)");
        }
    }

    if let Some(ref raw_nid) = q.node_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        match *raw_nid {
            "__unpinned__" => {
                for qb in [&mut count_qb, &mut data_qb] {
                    qb.push(r#" AND c."allNodes" = true"#);
                }
            }
            "__pinned__" => {
                for qb in [&mut count_qb, &mut data_qb] {
                    qb.push(r#" AND c."allNodes" = false"#);
                }
            }
            "__no_nodes__" => {
                for qb in [&mut count_qb, &mut data_qb] {
                    qb.push(
                        r#" AND c."allNodes" = false AND NOT EXISTS (SELECT 1 FROM "ClientNode" cn WHERE cn."clientId" = c.id)"#,
                    );
                }
            }
            nid => {
                valid_id(nid)?;
                let pinned_only = q.pinned_only.as_deref() == Some("true");
                for qb in [&mut count_qb, &mut data_qb] {
                    if pinned_only {
                        qb.push(
                            r#" AND c."allNodes" = false AND EXISTS (SELECT 1 FROM "ClientNode" cn WHERE cn."clientId" = c.id AND cn."nodeId" = "#,
                        )
                        .push_bind(nid.to_string())
                        .push(")");
                    } else {
                        qb.push(
                            r#" AND (EXISTS (SELECT 1 FROM "ClientNode" cn WHERE cn."clientId" = c.id AND cn."nodeId" = "#,
                        )
                        .push_bind(nid.to_string())
                        .push(
                            r#") OR (c."allNodes" = true AND EXISTS (SELECT 1 FROM "ClientInbound" ci JOIN "Inbound" i ON i.id = ci."inboundId" WHERE ci."clientId" = c.id AND ci.enable = true AND i."nodeId" = "#,
                        )
                        .push_bind(nid.to_string())
                        .push(")))");
                    }
                }
            }
        }
    }

    let total: i64 = count_qb.build_query_scalar().fetch_one(&state.db).await?;
    data_qb
        .push(format!(" ORDER BY {sort_col} {sort_dir} LIMIT "))
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset);

    let rows = data_qb.build().fetch_all(&state.db).await?;
    let mut data = Vec::with_capacity(rows.len());
    for r in rows {
        let mut obj = client_row_to_json(&r)?;
        let rname: Option<String> = r.try_get("reseller_name")?;
        let rid: Option<String> = r.try_get("resellerId")?;
        if let Some(m) = obj.as_object_mut() {
            m.insert(
                "reseller".into(),
                match (rid, rname) {
                    (Some(id), Some(name)) => json!({ "id": id, "name": name }),
                    _ => Value::Null,
                },
            );
        }
        data.push(obj);
    }
    attach_client_nodes(&state.db, &mut data).await?;

    let pages = ((total + limit - 1) / limit).max(1);
    Ok(Json(json!({
        "data": data,
        "total": total,
        "page": page,
        "pages": pages,
        "limit": limit
    })))
}

async fn get_one(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;

    let r = sqlx::query(
        r#"SELECT c.id, c.uuid, c.username, c.email, c."trafficLimit", c."usedTraffic",
                  c."uploadTraffic", c."downloadTraffic", c."expireAt", c.banned,
                  c."restrictionMode", c."restrictionReason", c."restrictedAt",
                  c."trafficResetDay", c."nextTrafficResetAt", c."lastTrafficResetAt",
                  c."resetStrategy", c."accessRevision", c.note, c."telegramId",
                  c."subId", c."subToken", c.protocols, c."allNodes", c."planId", c."deviceLimit",
                  c."onHold", c."onHoldDurationDays", c."activatedAt",
                  c."lastActiveAt", c."lastLoginIp", c."createdAt", c."updatedAt", c."resellerId"
           FROM "Client" c WHERE c.id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let mut obj = client_row_to_json(&r)?;
    attach_client_nodes(&state.db, std::slice::from_mut(&mut obj)).await?;
    Ok(Json(obj))
}

async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    ip: ClientIp,
    headers: HeaderMap,
    AppJson(body): AppJson<CreateClientReq>,
) -> AppResult<Response> {
    user.require_admin()?;
    let uname = body.username.trim();
    if uname.len() < 3 || uname.len() > 50 {
        return Err(AppError::validation(
            "username",
            "Username must be 3 to 50 characters",
        ));
    }

    let protocols = match body.protocols {
        Some(ref p) => validate_protocols(p)?,
        None => vec!["VLESS".to_string(), "HYSTERIA2".to_string()],
    };

    let expire_at = body
        .expire_at
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(crate::db::ts::parse_iso)
        .transpose()
        .map_err(|e| AppError::validation("expireAt", e))?;

    let strategy_str = body
        .reset_strategy
        .as_deref()
        .unwrap_or(if body.traffic_reset_day.is_some() {
            "MONTH"
        } else {
            "NO_RESET"
        });
    let strategy = TrafficResetStrategy::from_str(strategy_str)
        .map_err(|e| AppError::validation("resetStrategy", e))?;
    let now = crate::db::now();
    let next_reset = enforcement::calculate_next_reset(strategy, body.traffic_reset_day, now);

    let uuid = crate::db::new_id();
    let plain_pw = body
        .password
        .as_deref()
        .filter(|s| s.len() >= 6)
        .map(ToString::to_string)
        .unwrap_or_else(|| crate::auth::crypto::generate_user_password(16));
    let pw_hash = hash_password(&plain_pw, 10).await?;

    let mut tx = state.db.begin().await?;
    if let Some(ref rid) = body.reseller_id {
        check_reseller_limits_tx(&mut tx, rid).await?;
    }

    let dup: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM "Client" WHERE username = $1 AND "resellerId" IS NOT DISTINCT FROM $2"#,
    )
    .bind(uname)
    .bind(&body.reseller_id)
    .fetch_one(&mut *tx)
    .await?;
    if dup > 0 {
        return Err(AppError::bad_request(
            "Username already exists for this reseller",
        ));
    }

    let id = crate::db::new_id();
    let sub_id = crate::db::new_id();
    let sub_token = crate::db::new_id();
    let protocols_json = serde_json::to_value(&protocols)
        .map_err(|e| AppError::internal(format!("serialize protocols: {e}")))?;

    let (all_nodes, raw_node_ids) = resolve_node_scope(body.all_nodes, body.node_ids.as_deref());
    let node_ids = normalize_and_validate_node_ids(&mut tx, &raw_node_ids).await?;

    let r = sqlx::query(
        r#"INSERT INTO "Client" (id, uuid, username, email, password, "trafficLimit", "expireAt",
                                 "restrictionMode", "trafficResetDay", "nextTrafficResetAt", "resetStrategy",
                                 note, "subId", "subToken", protocols, "allNodes", "resellerId", "planId", "deviceLimit",
                                 "onHold", "onHoldDurationDays", "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $22)
           RETURNING id, uuid, username, email, "trafficLimit", "usedTraffic", "uploadTraffic", "downloadTraffic",
                     "expireAt", banned, "restrictionMode", "restrictionReason", "restrictedAt",
                     "trafficResetDay", "nextTrafficResetAt", "lastTrafficResetAt", "resetStrategy",
                     "accessRevision", note, "telegramId", "subId", "subToken", protocols, "allNodes", "planId",
                     "deviceLimit", "onHold", "onHoldDurationDays", "activatedAt", "lastActiveAt",
                     "lastLoginIp", "createdAt", "updatedAt", "resellerId""#,
    )
    .bind(&id)
    .bind(&uuid)
    .bind(uname)
    .bind(&body.email)
    .bind(&pw_hash)
    .bind(body.traffic_limit.unwrap_or(0).max(0))
    .bind(expire_at)
    .bind(body.restriction_mode.unwrap_or_else(|| "SOFT".into()))
    .bind(body.traffic_reset_day)
    .bind(next_reset)
    .bind(strategy.as_str())
    .bind(&body.note)
    .bind(&sub_id)
    .bind(&sub_token)
    .bind(&protocols_json)
    .bind(all_nodes)
    .bind(&body.reseller_id)
    .bind(&body.plan_id)
    .bind(body.device_limit)
    .bind(body.on_hold.unwrap_or(false))
    .bind(body.on_hold_duration_days)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        r#"INSERT INTO "ClientSetting" (id, "clientId", "subFormat", "autoUpdate", "createdAt", "updatedAt")
           VALUES ($1, $2, $3, true, $4, $4)"#,
    )
    .bind(crate::db::new_id())
    .bind(&id)
    .bind(crate::db::enums::DbSubFormat::Base64)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    if !all_nodes && !node_ids.is_empty() {
        for nid in &node_ids {
            sqlx::query(
                r#"INSERT INTO "ClientNode" (id, "clientId", "nodeId", "createdAt")
                   VALUES ($1, $2, $3, $4)
                   ON CONFLICT ("clientId", "nodeId") DO NOTHING"#,
            )
            .bind(crate::db::new_id())
            .bind(&id)
            .bind(nid)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
    }

    // Auto-bind to enabled inbounds matching client's protocols and node scope
    if !protocols.is_empty() {
        if all_nodes {
            sqlx::query(
                r#"INSERT INTO "ClientInbound" (id, "clientId", "inboundId", uuid, enable, "createdAt")
                   SELECT gen_random_uuid()::text, $1, i.id, $2, true, $3
                   FROM "Inbound" i
                   WHERE i.enable = true AND i.protocol::text = ANY($4::text[])
                   ON CONFLICT ("clientId", "inboundId") DO NOTHING"#,
            )
            .bind(&id)
            .bind(&uuid)
            .bind(now)
            .bind(&protocols)
            .execute(&mut *tx)
            .await?;
        } else if !node_ids.is_empty() {
            sqlx::query(
                r#"INSERT INTO "ClientInbound" (id, "clientId", "inboundId", uuid, enable, "createdAt")
                   SELECT gen_random_uuid()::text, $1, i.id, $2, true, $3
                   FROM "Inbound" i
                   WHERE i.enable = true
                     AND i.protocol::text = ANY($4::text[])
                     AND i."nodeId" = ANY($5::text[])
                   ON CONFLICT ("clientId", "inboundId") DO NOTHING"#,
            )
            .bind(&id)
            .bind(&uuid)
            .bind(now)
            .bind(&protocols)
            .bind(&node_ids)
            .execute(&mut *tx)
            .await?;
        }
    }

    let affected_nodes = collect_client_affected_nodes_tx(&mut tx, &id).await?;
    for nid in &affected_nodes {
        outbox::enqueue_config_sync_tx(&mut tx, nid, json!({ "clientId": id }), 0).await?;
    }

    tx.commit().await?;
    state.invalidate_derived();
    if all_nodes {
        outbox::spawn_broadcast_config_update(&state);
    } else {
        outbox::spawn_push_config_many(&state, affected_nodes);
    }
    crate::services::webhook::emit(
        &state,
        "clients",
        "client.created",
        json!({ "clientId": id, "username": uname }),
    );

    audit::spawn(
        &state.db,
        AuditEntry::new("CREATE", "client")
            .user(&user.id)
            .resource_id(&id)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );

    let mut obj = client_row_to_json(&r)?;
    attach_client_nodes(&state.db, std::slice::from_mut(&mut obj)).await?;
    if let Some(m) = obj.as_object_mut() {
        m.insert("password".into(), json!(plain_pw));
    }
    Ok((StatusCode::CREATED, Json(obj)).into_response())
}

async fn update(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    ip: ClientIp,
    headers: HeaderMap,
    AppJson(body): AppJson<UpdateClientReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;

    let mut tx = state.db.begin().await?;
    let ex = sqlx::query(
        r#"SELECT uuid, email, "trafficLimit", "expireAt", banned, "restrictionMode",
                  "trafficResetDay", "nextTrafficResetAt", "resetStrategy", note, protocols,
                  "allNodes", "planId", "deviceLimit", "onHold", "onHoldDurationDays",
                  "subToken", "accessRevision"
           FROM "Client" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let client_uuid: String = ex.try_get("uuid")?;
    let sub_token: String = ex.try_get("subToken")?;
    let access_rev: i32 = ex.try_get("accessRevision")?;
    let old_protocols_val: Value = ex.try_get("protocols")?;
    let old_protocols = extract_protocols_from_json(&old_protocols_val);
    let now = crate::db::now();

    let mut affected_set: HashSet<String> = collect_client_affected_nodes_tx(&mut tx, &id)
        .await?
        .into_iter()
        .collect();

    let protocols_vec: Option<Vec<String>> = match body.protocols {
        Some(ref p) => Some(validate_protocols(p)?),
        None => None,
    };
    let (protocols_val, effective_protocols) = match protocols_vec {
        Some(ref p) => {
            resync_bindings(&mut tx, &id, &client_uuid, &old_protocols, p, now).await?;
            (serde_json::to_value(p).unwrap_or_else(|_| json!([])), p.clone())
        }
        None => (old_protocols_val, old_protocols),
    };

    if body.all_nodes.is_some() || body.node_ids.is_some() {
        let (all_nodes, raw_node_ids) =
            resolve_node_scope(body.all_nodes, body.node_ids.as_deref());
        let node_ids = normalize_and_validate_node_ids(&mut tx, &raw_node_ids).await?;
        let sync_affected = sync_client_nodes_and_inbounds_tx(
            &mut tx,
            &id,
            &client_uuid,
            &effective_protocols,
            all_nodes,
            &node_ids,
            true,
            now,
        )
        .await?;
        for nid in sync_affected {
            affected_set.insert(nid);
        }
    }

    let expire_at: Option<NaiveDateTime> = match body.expire_at {
        Some(Some(s)) if !s.trim().is_empty() => {
            Some(crate::db::ts::parse_iso(&s).map_err(|e| AppError::validation("expireAt", e))?)
        }
        Some(_) => None,
        None => ex.try_get("expireAt")?,
    };

    let reset_day: Option<i32> = body
        .traffic_reset_day
        .unwrap_or_else(|| ex.try_get("trafficResetDay").ok().flatten());
    let strategy_str = body
        .reset_strategy
        .as_deref()
        .map(str::to_string)
        .unwrap_or_else(|| ex.try_get("resetStrategy").unwrap_or_else(|_| "NO_RESET".into()));
    let strategy = TrafficResetStrategy::from_str(&strategy_str)
        .map_err(|e| AppError::validation("resetStrategy", e))?;
    let next_reset = if body.reset_strategy.is_some() || body.traffic_reset_day.is_some() {
        enforcement::calculate_next_reset(strategy, reset_day, now)
    } else {
        ex.try_get("nextTrafficResetAt")?
    };

    let new_pw_hash = match body.password.as_deref() {
        Some(p) if !p.is_empty() => {
            if p.len() < 6 {
                return Err(AppError::validation("password", "Password min 6 chars"));
            }
            Some(hash_password(p, 10).await?)
        }
        _ => None,
    };

    let r = if let Some(ref hash) = new_pw_hash {
        sqlx::query(
            r#"UPDATE "Client"
               SET email = $2, password = $3, "trafficLimit" = $4, "expireAt" = $5, banned = $6,
                   "restrictionMode" = $7, "trafficResetDay" = $8, "nextTrafficResetAt" = $9,
                   "resetStrategy" = $10, note = $11, protocols = $12, "planId" = $13,
                   "deviceLimit" = $14, "onHold" = $15, "onHoldDurationDays" = $16, "updatedAt" = $17
               WHERE id = $1
               RETURNING id, uuid, username, email, "trafficLimit", "usedTraffic", "uploadTraffic", "downloadTraffic",
                         "expireAt", banned, "restrictionMode", "restrictionReason", "restrictedAt",
                         "trafficResetDay", "nextTrafficResetAt", "lastTrafficResetAt", "resetStrategy",
                         "accessRevision", note, "telegramId", "subId", "subToken", protocols, "allNodes", "planId",
                         "deviceLimit", "onHold", "onHoldDurationDays", "activatedAt", "lastActiveAt",
                         "lastLoginIp", "createdAt", "updatedAt", "resellerId""#,
        )
        .bind(&id)
        .bind(body.email.unwrap_or_else(|| ex.try_get("email").ok().flatten()))
        .bind(hash)
        .bind(body.traffic_limit.unwrap_or_else(|| ex.try_get("trafficLimit").unwrap_or(0)))
        .bind(expire_at)
        .bind(body.banned.unwrap_or_else(|| ex.try_get("banned").unwrap_or(false)))
        .bind(body.restriction_mode.unwrap_or_else(|| ex.try_get("restrictionMode").unwrap_or_else(|_| "SOFT".into())))
        .bind(reset_day)
        .bind(next_reset)
        .bind(strategy.as_str())
        .bind(body.note.unwrap_or_else(|| ex.try_get("note").ok().flatten()))
        .bind(&protocols_val)
        .bind(body.plan_id.unwrap_or_else(|| ex.try_get("planId").ok().flatten()))
        .bind(body.device_limit.unwrap_or_else(|| ex.try_get("deviceLimit").ok().flatten()))
        .bind(body.on_hold.unwrap_or_else(|| ex.try_get("onHold").unwrap_or(false)))
        .bind(body.on_hold_duration_days.unwrap_or_else(|| ex.try_get("onHoldDurationDays").ok().flatten()))
        .bind(now)
        .fetch_one(&mut *tx)
        .await?
    } else {
        sqlx::query(
            r#"UPDATE "Client"
               SET email = $2, "trafficLimit" = $3, "expireAt" = $4, banned = $5,
                   "restrictionMode" = $6, "trafficResetDay" = $7, "nextTrafficResetAt" = $8,
                   "resetStrategy" = $9, note = $10, protocols = $11, "planId" = $12,
                   "deviceLimit" = $13, "onHold" = $14, "onHoldDurationDays" = $15, "updatedAt" = $16
               WHERE id = $1
               RETURNING id, uuid, username, email, "trafficLimit", "usedTraffic", "uploadTraffic", "downloadTraffic",
                         "expireAt", banned, "restrictionMode", "restrictionReason", "restrictedAt",
                         "trafficResetDay", "nextTrafficResetAt", "lastTrafficResetAt", "resetStrategy",
                         "accessRevision", note, "telegramId", "subId", "subToken", protocols, "allNodes", "planId",
                         "deviceLimit", "onHold", "onHoldDurationDays", "activatedAt", "lastActiveAt",
                         "lastLoginIp", "createdAt", "updatedAt", "resellerId""#,
        )
        .bind(&id)
        .bind(body.email.unwrap_or_else(|| ex.try_get("email").ok().flatten()))
        .bind(body.traffic_limit.unwrap_or_else(|| ex.try_get("trafficLimit").unwrap_or(0)))
        .bind(expire_at)
        .bind(body.banned.unwrap_or_else(|| ex.try_get("banned").unwrap_or(false)))
        .bind(body.restriction_mode.unwrap_or_else(|| ex.try_get("restrictionMode").unwrap_or_else(|_| "SOFT".into())))
        .bind(reset_day)
        .bind(next_reset)
        .bind(strategy.as_str())
        .bind(body.note.unwrap_or_else(|| ex.try_get("note").ok().flatten()))
        .bind(&protocols_val)
        .bind(body.plan_id.unwrap_or_else(|| ex.try_get("planId").ok().flatten()))
        .bind(body.device_limit.unwrap_or_else(|| ex.try_get("deviceLimit").ok().flatten()))
        .bind(body.on_hold.unwrap_or_else(|| ex.try_get("onHold").unwrap_or(false)))
        .bind(body.on_hold_duration_days.unwrap_or_else(|| ex.try_get("onHoldDurationDays").ok().flatten()))
        .bind(now)
        .fetch_one(&mut *tx)
        .await?
    };

    for nid in collect_client_affected_nodes_tx(&mut tx, &id).await? {
        affected_set.insert(nid);
    }
    let affected_nodes: Vec<String> = affected_set.into_iter().collect();

    for nid in &affected_nodes {
        outbox::enqueue_config_sync_tx(&mut tx, nid, json!({ "clientId": id }), access_rev).await?;
    }

    tx.commit().await?;
    state.traffic_queue.invalidate_client(&id);
    state.cache.del_sub_token(&sub_token);
    state.invalidate_derived();
    let _ = enforcement::enforce_client_policies(&state, &id).await;
    if affected_nodes.is_empty() {
        outbox::spawn_broadcast_config_update(&state);
    } else {
        outbox::spawn_push_config_many(&state, affected_nodes.clone());
    }

    audit::spawn(
        &state.db,
        AuditEntry::new("UPDATE", "client")
            .user(&user.id)
            .resource_id(&id)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );

    let mut obj = client_row_to_json(&r)?;
    attach_client_nodes(&state.db, std::slice::from_mut(&mut obj)).await?;
    Ok(Json(obj))
}

async fn remove(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    ip: ClientIp,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;

    let mut tx = state.db.begin().await?;
    let node_ids: Vec<String> = sqlx::query_scalar(
        r#"SELECT DISTINCT i."nodeId"
           FROM "ClientInbound" ci JOIN "Inbound" i ON i.id = ci."inboundId"
           WHERE ci."clientId" = $1"#,
    )
    .bind(&id)
    .fetch_all(&mut *tx)
    .await?;

    let sub_token: Option<String> =
        sqlx::query_scalar(r#"DELETE FROM "Client" WHERE id = $1 RETURNING "subToken""#)
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(tok) = sub_token else {
        return Err(AppError::not_found("Client not found"));
    };

    for nid in &node_ids {
        outbox::enqueue_config_sync_tx(&mut tx, nid, json!({ "clientId": id, "deleted": true }), 0)
            .await?;
    }
    tx.commit().await?;

    state.traffic_queue.invalidate_client(&id);
    state.cache.del_sub_token(&tok);
    state.invalidate_derived();
    if node_ids.is_empty() {
        outbox::spawn_broadcast_config_update(&state);
    } else {
        outbox::spawn_push_config_many(&state, node_ids);
    }

    audit::spawn(
        &state.db,
        AuditEntry::new("DELETE", "client")
            .user(&user.id)
            .resource_id(&id)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(ok())
}

async fn reset_traffic(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    ip: ClientIp,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;

    let now = crate::db::now();
    let sub_token: Option<String> = sqlx::query_scalar(
        r#"UPDATE "Client"
           SET "usedTraffic" = 0, "uploadTraffic" = 0, "downloadTraffic" = 0, "lastTrafficResetAt" = $2, "updatedAt" = $2
           WHERE id = $1
           RETURNING "subToken""#,
    )
    .bind(&id)
    .bind(now)
    .fetch_optional(&state.db)
    .await?;
    let Some(tok) = sub_token else {
        return Err(AppError::not_found("Client not found"));
    };

    state.cache.del_sub_token(&tok);
    state.invalidate_derived();
    let _ = enforcement::enforce_client_policies(&state, &id).await;
    outbox::spawn_broadcast_config_update(&state);

    audit::spawn(
        &state.db,
        AuditEntry::new("RESET_TRAFFIC", "client")
            .user(&user.id)
            .resource_id(&id)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(ok())
}

async fn toggle_ban(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    ip: ClientIp,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;

    let row = sqlx::query(
        r#"UPDATE "Client" SET banned = NOT banned, "updatedAt" = $2 WHERE id = $1 RETURNING banned, "subToken""#,
    )
    .bind(&id)
    .bind(crate::db::now())
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let banned: bool = row.try_get("banned")?;
    let tok: String = row.try_get("subToken")?;

    state.cache.del_sub_token(&tok);
    state.invalidate_derived();
    outbox::spawn_broadcast_config_update(&state);

    crate::services::webhook::emit(
        &state,
        "clients",
        if banned { "client.banned" } else { "client.unbanned" },
        json!({ "clientId": id, "banned": banned }),
    );

    audit::spawn(
        &state.db,
        AuditEntry::new("TOGGLE_BAN", "client")
            .user(&user.id)
            .resource_id(&id)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );
    Ok(Json(json!({ "banned": banned })))
}

async fn stats(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    Query(q): Query<DaysQuery>,
) -> AppResult<Json<Vec<Value>>> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;
    let days = positive_int(q.days.as_deref(), 7, 366, "days")?;
    let start = crate::db::now() - ChronoDuration::days(days);

    let rows = sqlx::query(
        r#"SELECT t."nodeId", COALESCE(n.name, t."nodeId") AS "nodeName",
                  COALESCE(SUM(t.upload), 0)::bigint AS up,
                  COALESCE(SUM(t.download), 0)::bigint AS down
           FROM "TrafficLog" t
           LEFT JOIN "Node" n ON n.id = t."nodeId"
           WHERE t."clientId" = $1 AND t."recordAt" >= $2
           GROUP BY t."nodeId", n.name"#,
    )
    .bind(&id)
    .bind(start)
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let up = r.try_get::<i64, _>("up")?;
        let down = r.try_get::<i64, _>("down")?;
        out.push(json!({
            "nodeId": r.try_get::<String, _>("nodeId")?,
            "nodeName": r.try_get::<String, _>("nodeName")?,
            "upload": up,
            "download": down,
            "_sum": {
                "upload": up,
                "download": down
            }
        }));
    }
    Ok(Json(out))
}

async fn traffic_daily(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    Query(q): Query<DaysQuery>,
) -> AppResult<Json<Vec<Value>>> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;
    let days = positive_int(q.days.as_deref(), 30, 366, "days")?;
    let start = crate::db::now() - ChronoDuration::days(days);

    let rows = sqlx::query(
        r#"SELECT date_trunc('day', "recordAt") AS day,
                  COALESCE(SUM(upload), 0)::bigint AS upload,
                  COALESCE(SUM(download), 0)::bigint AS download
           FROM "TrafficLog" WHERE "clientId" = $1 AND "recordAt" >= $2
           GROUP BY date_trunc('day', "recordAt") ORDER BY day ASC"#,
    )
    .bind(&id)
    .bind(start)
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let day: NaiveDateTime = r.try_get("day")?;
        out.push(json!({
            "day": crate::db::ts::format_iso(&day),
            "upload": r.try_get::<i64, _>("upload")?,
            "download": r.try_get::<i64, _>("download")?
        }));
    }
    Ok(Json(out))
}

async fn get_client_nodes(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;

    let all_nodes: bool =
        sqlx::query_scalar(r#"SELECT "allNodes" FROM "Client" WHERE id = $1"#)
            .bind(&id)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| AppError::not_found("Client not found"))?;

    let rows = sqlx::query(
        r#"SELECT n.id, n.name, n.host, n.status::text AS status, n.country
           FROM "ClientNode" cn
           JOIN "Node" n ON n.id = cn."nodeId"
           WHERE cn."clientId" = $1
           ORDER BY n.name ASC"#,
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let mut node_ids = Vec::with_capacity(rows.len());
    let mut nodes = Vec::with_capacity(rows.len());
    for r in rows {
        let nid: String = r.try_get("id")?;
        node_ids.push(nid.clone());
        nodes.push(json!({
            "id": nid,
            "name": r.try_get::<String, _>("name")?,
            "host": r.try_get::<String, _>("host")?,
            "status": r.try_get::<Option<String>, _>("status").ok().flatten(),
            "country": r.try_get::<Option<String>, _>("country").ok().flatten(),
        }));
    }

    Ok(Json(json!({
        "allNodes": all_nodes,
        "nodeIds": node_ids,
        "nodes": nodes,
    })))
}

async fn set_client_nodes(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    ip: ClientIp,
    headers: HeaderMap,
    AppJson(body): AppJson<SetClientNodesReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;

    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        r#"SELECT uuid, protocols, "subToken", "accessRevision"
           FROM "Client" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let client_uuid: String = row.try_get("uuid")?;
    let protocols_val: Value = row.try_get("protocols")?;
    let protocols = extract_protocols_from_json(&protocols_val);
    let sub_token: String = row.try_get("subToken")?;
    let access_rev: i32 = row.try_get("accessRevision")?;
    let now = crate::db::now();

    let (all_nodes, raw_node_ids) = resolve_node_scope(body.all_nodes, body.node_ids.as_deref());
    let node_ids = normalize_and_validate_node_ids(&mut tx, &raw_node_ids).await?;
    let sync_inbounds = body.sync_inbounds.unwrap_or(true);

    let affected_nodes = sync_client_nodes_and_inbounds_tx(
        &mut tx,
        &id,
        &client_uuid,
        &protocols,
        all_nodes,
        &node_ids,
        sync_inbounds,
        now,
    )
    .await?;

    for nid in &affected_nodes {
        outbox::enqueue_config_sync_tx(&mut tx, nid, json!({ "clientId": id }), access_rev).await?;
    }
    tx.commit().await?;

    state.cache.del_sub_token(&sub_token);
    state.invalidate_derived();
    if affected_nodes.is_empty() {
        outbox::spawn_broadcast_config_update(&state);
    } else {
        outbox::spawn_push_config_many(&state, affected_nodes.clone());
    }

    audit::spawn(
        &state.db,
        AuditEntry::new("UPDATE_NODES", "client")
            .user(&user.id)
            .resource_id(&id)
            .ip(&*ip)
            .user_agent(user_agent(&headers)),
    );

    let rows = sqlx::query(
        r#"SELECT n.id, n.name, n.host, n.status::text AS status, n.country
           FROM "ClientNode" cn
           JOIN "Node" n ON n.id = cn."nodeId"
           WHERE cn."clientId" = $1
           ORDER BY n.name ASC"#,
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let mut resp_ids = Vec::with_capacity(rows.len());
    let mut nodes = Vec::with_capacity(rows.len());
    for r in rows {
        let nid: String = r.try_get("id")?;
        resp_ids.push(nid.clone());
        nodes.push(json!({
            "id": nid,
            "name": r.try_get::<String, _>("name")?,
            "host": r.try_get::<String, _>("host")?,
            "status": r.try_get::<Option<String>, _>("status").ok().flatten(),
            "country": r.try_get::<Option<String>, _>("country").ok().flatten(),
        }));
    }

    Ok(Json(json!({
        "ok": true,
        "allNodes": all_nodes,
        "nodeIds": resp_ids,
        "nodes": nodes,
        "affectedNodes": affected_nodes,
    })))
}

async fn bind_inbounds(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    AppJson(body): AppJson<BindInboundsReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        r#"SELECT uuid, "subToken", "accessRevision", "allNodes", protocols
           FROM "Client" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let uuid: String = row.try_get("uuid")?;
    let sub_token: String = row.try_get("subToken")?;
    let access_rev: i32 = row.try_get("accessRevision")?;
    let all_nodes: bool = row.try_get::<bool, _>("allNodes").unwrap_or(true);
    let protocols_val: Value = row.try_get("protocols")?;

    let mut affected_set: HashSet<String> = collect_client_affected_nodes_tx(&mut tx, &id)
        .await?
        .into_iter()
        .collect();

    if !all_nodes && !body.inbound_ids.is_empty() {
        let allowed_node_ids: Vec<String> = sqlx::query_scalar(
            r#"SELECT "nodeId" FROM "ClientNode" WHERE "clientId" = $1"#,
        )
        .bind(&id)
        .fetch_all(&mut *tx)
        .await?;
        let bad_count: i64 = sqlx::query_scalar(
            r#"SELECT COUNT(*) FROM "Inbound"
               WHERE id = ANY($1::text[]) AND NOT ("nodeId" = ANY($2::text[]))"#,
        )
        .bind(&body.inbound_ids)
        .bind(&allowed_node_ids)
        .fetch_one(&mut *tx)
        .await?;
        if bad_count > 0 {
            return Err(AppError::bad_request(
                "Inbound belongs to a node not assigned to this client",
            ));
        }
    }

    sqlx::query(r#"DELETE FROM "ClientInbound" WHERE "clientId" = $1"#)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    let now = crate::db::now();
    for iid in &body.inbound_ids {
        valid_id(iid)?;
        sqlx::query(
            r#"INSERT INTO "ClientInbound" (id, "clientId", "inboundId", uuid, enable, "createdAt")
               VALUES ($1, $2, $3, $4, true, $5) ON CONFLICT DO NOTHING"#,
        )
        .bind(crate::db::new_id())
        .bind(&id)
        .bind(iid)
        .bind(&uuid)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }

    if !body.inbound_ids.is_empty() {
        let bound_protos: Vec<String> = sqlx::query_scalar(
            r#"SELECT DISTINCT protocol::text FROM "Inbound" WHERE id = ANY($1::text[])"#,
        )
        .bind(&body.inbound_ids)
        .fetch_all(&mut *tx)
        .await?;
        let mut effective_protocols = extract_protocols_from_json(&protocols_val);
        let mut changed = false;
        for proto in bound_protos {
            if !effective_protocols
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&proto))
            {
                effective_protocols.push(proto);
                changed = true;
            }
        }
        if changed {
            let updated_val = serde_json::to_value(&effective_protocols)
                .map_err(|e| AppError::internal(format!("serialize protocols: {e}")))?;
            sqlx::query(
                r#"UPDATE "Client" SET protocols = $2, "updatedAt" = $3 WHERE id = $1"#,
            )
            .bind(&id)
            .bind(&updated_val)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
    }

    for nid in collect_client_affected_nodes_tx(&mut tx, &id).await? {
        affected_set.insert(nid);
    }
    let affected_nodes: Vec<String> = affected_set.into_iter().collect();
    for nid in &affected_nodes {
        outbox::enqueue_config_sync_tx(&mut tx, nid, json!({ "clientId": id }), access_rev).await?;
    }

    tx.commit().await?;
    state.traffic_queue.invalidate_client(&id);
    state.cache.del_sub_token(&sub_token);
    state.invalidate_derived();
    if affected_nodes.is_empty() {
        outbox::spawn_broadcast_config_update(&state);
    } else {
        outbox::spawn_push_config_many(&state, affected_nodes.clone());
    }
    Ok(ok())
}

async fn get_client_inbounds(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Vec<Value>>> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;
    let rows = sqlx::query(
        r#"SELECT ci."inboundId", i.tag, i.protocol, i.port, i."nodeId", n.name AS "nodeName", ci.enable
           FROM "ClientInbound" ci
           JOIN "Inbound" i ON i.id = ci."inboundId"
           JOIN "Node" n ON n.id = i."nodeId"
           WHERE ci."clientId" = $1
           ORDER BY n.name ASC, i.port ASC"#,
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let inbound_id: String = r.try_get("inboundId")?;
        let proto: DbProtocol = r.try_get("protocol")?;
        out.push(json!({
            "id": inbound_id,
            "inboundId": inbound_id,
            "tag": r.try_get::<String, _>("tag")?,
            "protocol": Protocol::from(proto).as_str(),
            "port": r.try_get::<i32, _>("port")?,
            "nodeId": r.try_get::<String, _>("nodeId")?,
            "nodeName": r.try_get::<String, _>("nodeName")?,
            "enable": r.try_get::<bool, _>("enable")?,
        }));
    }
    Ok(Json(out))
}
