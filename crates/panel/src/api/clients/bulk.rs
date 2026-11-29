use super::{
    ensure_client_access, extract_protocols_from_json, normalize_and_validate_node_ids,
    sync_client_nodes_and_inbounds_tx, validate_protocols,
};
use crate::api::common::{ok, valid_id, AppJson};
use crate::auth::extract::AuthUser;
use crate::auth::password::hash_password;
use crate::error::{AppError, AppResult};
use crate::services::outbox;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use chrono::{Duration as ChronoDuration, NaiveDateTime};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashSet;

#[derive(Debug, Deserialize)]
pub(super) struct BulkIdsReq {
    ids: Vec<String>,
    #[serde(default)]
    banned: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(super) struct CsvImportReq {
    csv: String,
}

pub(super) async fn bulk_delete(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<BulkIdsReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if body.ids.is_empty() {
        return Ok(json!({ "deleted": 0 }).into());
    }
    let res = sqlx::query(r#"DELETE FROM "Client" WHERE id = ANY($1::text[])"#)
        .bind(&body.ids)
        .execute(&state.db)
        .await?;
    for cid in &body.ids {
        state.traffic_queue.invalidate_client(cid);
    }
    state.invalidate_derived();
    outbox::broadcast_config_update(&state).await;
    Ok(Json(json!({ "deleted": res.rows_affected() })))
}

pub(super) async fn bulk_ban(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<BulkIdsReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if body.ids.is_empty() {
        return Ok(json!({ "updated": 0 }).into());
    }
    let banned = body.banned.unwrap_or(true);
    let res = sqlx::query(
        r#"UPDATE "Client" SET banned = $2, "updatedAt" = $3 WHERE id = ANY($1::text[])"#,
    )
    .bind(&body.ids)
    .bind(banned)
    .bind(crate::db::now())
    .execute(&state.db)
    .await?;
    state.invalidate_derived();
    outbox::broadcast_config_update(&state).await;
    Ok(Json(json!({ "updated": res.rows_affected(), "banned": banned })))
}

pub(super) async fn import_csv(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<CsvImportReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let mut created = 0usize;
    let now = crate::db::now();
    for line in body.csv.lines().skip(1) {
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        let Some(uname) = cols.first().filter(|s| s.len() >= 3) else {
            continue;
        };
        let email = cols.get(1).filter(|s| !s.is_empty()).map(|s| (*s).to_string());
        let limit_gb = cols
            .get(2)
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
            .max(0);
        let traffic_limit = limit_gb.saturating_mul(1024 * 1024 * 1024);
        let uuid = crate::db::new_id();
        let pw_hash = hash_password(&uuid.replace('-', "")[..16], 10).await?;

        let res = sqlx::query(
            r#"INSERT INTO "Client" (id, uuid, username, email, password, "trafficLimit", "subId", "subToken", "createdAt", "updatedAt")
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
               ON CONFLICT DO NOTHING"#,
        )
        .bind(crate::db::new_id())
        .bind(&uuid)
        .bind(uname)
        .bind(email)
        .bind(pw_hash)
        .bind(traffic_limit)
        .bind(crate::db::new_id())
        .bind(crate::db::new_id())
        .bind(now)
        .execute(&state.db)
        .await?;
        if res.rows_affected() > 0 {
            created += 1;
        }
    }
    state.invalidate_derived();
    Ok(Json(json!({ "imported": created })))
}

pub(super) async fn list_devices(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Vec<Value>>> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;
    let rows = sqlx::query(
        r#"SELECT id, hwid, os, "osVersion", model, "userAgent", ip, "lastSeenAt", "createdAt"
           FROM "Device" WHERE "clientId" = $1 ORDER BY "lastSeenAt" DESC"#,
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let ls: NaiveDateTime = r.try_get("lastSeenAt")?;
        let ca: NaiveDateTime = r.try_get("createdAt")?;
        out.push(json!({
            "id": r.try_get::<String, _>("id")?,
            "hwid": r.try_get::<String, _>("hwid")?,
            "os": r.try_get::<Option<String>, _>("os")?,
            "osVersion": r.try_get::<Option<String>, _>("osVersion")?,
            "model": r.try_get::<Option<String>, _>("model")?,
            "userAgent": r.try_get::<Option<String>, _>("userAgent")?,
            "ip": r.try_get::<Option<String>, _>("ip")?,
            "lastSeenAt": crate::db::ts::format_iso(&ls),
            "createdAt": crate::db::ts::format_iso(&ca),
        }));
    }
    Ok(Json(out))
}

pub(super) async fn delete_device(
    State(state): State<AppState>,
    user: AuthUser,
    Path((id, hwid)): Path<(String, String)>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let res = sqlx::query(r#"DELETE FROM "Device" WHERE "clientId" = $1 AND (hwid = $2 OR id = $2)"#)
        .bind(&id)
        .bind(&hwid)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("Device not found"));
    }
    Ok(ok())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BulkActionReq {
    action: String,
    #[serde(alias = "clientIds")]
    ids: Vec<String>,
    days: Option<i64>,
    plan_id: Option<String>,
    node_ids: Option<Vec<String>>,
    node_mode: Option<String>,
    all_nodes: Option<bool>,
}

pub(super) async fn bulk_action(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<BulkActionReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if body.ids.is_empty() {
        return Ok(Json(json!({ "ok": true, "updated": 0, "affected": 0, "deleted": 0 })));
    }
    let now = crate::db::now();
    let sub_tokens: Vec<String> =
        sqlx::query_scalar(r#"SELECT "subToken" FROM "Client" WHERE id = ANY($1::text[])"#)
            .bind(&body.ids)
            .fetch_all(&state.db)
            .await?;

    let count = match body.action.as_str() {
        "delete" => {
            let deleted = sqlx::query(r#"DELETE FROM "Client" WHERE id = ANY($1::text[])"#)
                .bind(&body.ids)
                .execute(&state.db)
                .await?
                .rows_affected();
            for cid in &body.ids {
                state.traffic_queue.invalidate_client(cid);
            }
            deleted
        }
        "ban" => {
            sqlx::query(r#"UPDATE "Client" SET banned = true, "updatedAt" = $2 WHERE id = ANY($1::text[])"#)
                .bind(&body.ids)
                .bind(now)
                .execute(&state.db)
                .await?
                .rows_affected()
        }
        "unban" => {
            sqlx::query(r#"UPDATE "Client" SET banned = false, "updatedAt" = $2 WHERE id = ANY($1::text[])"#)
                .bind(&body.ids)
                .bind(now)
                .execute(&state.db)
                .await?
                .rows_affected()
        }
        "resetTraffic" | "reset_traffic" => {
            sqlx::query(
                r#"UPDATE "Client"
                   SET "usedTraffic" = 0, "uploadTraffic" = 0, "downloadTraffic" = 0,
                       "lastTrafficResetAt" = $2, "updatedAt" = $2
                   WHERE id = ANY($1::text[])"#,
            )
            .bind(&body.ids)
            .bind(now)
            .execute(&state.db)
            .await?
            .rows_affected()
        }
        "extend" => {
            let days = body.days.unwrap_or(30).clamp(1, 3650);
            let add_dur = ChronoDuration::days(days);
            let rows = sqlx::query(
                r#"SELECT id, "expireAt" FROM "Client" WHERE id = ANY($1::text[])"#,
            )
            .bind(&body.ids)
            .fetch_all(&state.db)
            .await?;
            let mut updated = 0u64;
            for r in rows {
                let cid: String = r.try_get("id")?;
                let cur: Option<NaiveDateTime> = r.try_get("expireAt")?;
                let base = cur.filter(|d| *d > now).unwrap_or(now);
                let res = sqlx::query(
                    r#"UPDATE "Client" SET "expireAt" = $2, "updatedAt" = $3 WHERE id = $1"#,
                )
                .bind(&cid)
                .bind(base + add_dur)
                .bind(now)
                .execute(&state.db)
                .await?;
                updated += res.rows_affected();
            }
            updated
        }
        "assignPlan" | "assign_plan" => {
            let pid = body
                .plan_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::bad_request("planId is required"))?;
            sqlx::query(
                r#"UPDATE "Client" SET "planId" = $2, "updatedAt" = $3 WHERE id = ANY($1::text[])"#,
            )
            .bind(&body.ids)
            .bind(pid)
            .bind(now)
            .execute(&state.db)
            .await?
            .rows_affected()
        }
        "assignNodes" | "assign_nodes" => {
            let mode = body
                .node_mode
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(if body.all_nodes == Some(true) {
                    "all"
                } else {
                    "replace"
                });
            if !matches!(mode, "replace" | "add" | "remove" | "all") {
                return Err(AppError::validation(
                    "nodeMode",
                    format!("Unsupported nodeMode: {mode}"),
                ));
            }

            let mut tx = state.db.begin().await?;
            let raw_ids = body.node_ids.as_deref().unwrap_or(&[]);
            let target_ids = normalize_and_validate_node_ids(&mut tx, raw_ids).await?;
            if matches!(mode, "add" | "remove") && target_ids.is_empty() {
                return Err(AppError::bad_request("nodeIds is required for add/remove mode"));
            }

            let client_rows = sqlx::query(
                r#"SELECT id, uuid, protocols, "allNodes", "accessRevision"
                   FROM "Client"
                   WHERE id = ANY($1::text[])
                   FOR UPDATE"#,
            )
            .bind(&body.ids)
            .fetch_all(&mut *tx)
            .await?;

            let all_db_node_ids: Vec<String> = if mode == "remove" {
                sqlx::query_scalar(r#"SELECT id FROM "Node" ORDER BY id ASC"#)
                    .fetch_all(&mut *tx)
                    .await?
            } else {
                Vec::new()
            };

            let mut affected_set: HashSet<String> = HashSet::new();
            let mut max_rev: i32 = 0;
            let mut updated = 0u64;

            for cr in client_rows {
                let cid: String = cr.try_get("id")?;
                let cuuid: String = cr.try_get("uuid")?;
                let protos_val: Value = cr.try_get("protocols")?;
                let protos = extract_protocols_from_json(&protos_val);
                let cur_all: bool = cr.try_get::<bool, _>("allNodes").unwrap_or(true);
                let rev: i32 = cr.try_get("accessRevision").unwrap_or(0);
                max_rev = max_rev.max(rev);

                let cur_pinned: Vec<String> = sqlx::query_scalar(
                    r#"SELECT "nodeId" FROM "ClientNode" WHERE "clientId" = $1 ORDER BY "createdAt" ASC"#,
                )
                .bind(&cid)
                .fetch_all(&mut *tx)
                .await?;

                let (next_all, next_ids): (bool, Vec<String>) = match mode {
                    "all" => (true, Vec::new()),
                    "replace" => {
                        if body.all_nodes == Some(true) {
                            (true, Vec::new())
                        } else {
                            (false, target_ids.clone())
                        }
                    }
                    "add" => {
                        let mut merged = cur_pinned.clone();
                        for nid in &target_ids {
                            if !merged.contains(nid) {
                                merged.push(nid.clone());
                            }
                        }
                        (false, merged)
                    }
                    "remove" => {
                        let base = if cur_all { &all_db_node_ids } else { &cur_pinned };
                        let remaining: Vec<String> = base
                            .iter()
                            .filter(|nid| !target_ids.contains(nid))
                            .cloned()
                            .collect();
                        (false, remaining)
                    }
                    _ => unreachable!(),
                };

                let changed_nodes = sync_client_nodes_and_inbounds_tx(
                    &mut tx,
                    &cid,
                    &cuuid,
                    &protos,
                    next_all,
                    &next_ids,
                    true,
                    now,
                )
                .await?;
                for nid in changed_nodes {
                    affected_set.insert(nid);
                }
                updated += 1;
            }

            let affected_nodes: Vec<String> = affected_set.into_iter().collect();
            for nid in &affected_nodes {
                outbox::enqueue_config_sync_tx(&mut tx, nid, json!({ "bulk": true }), max_rev)
                    .await?;
            }
            tx.commit().await?;

            for tok in &sub_tokens {
                state.cache.del_sub_token(tok);
            }
            state.invalidate_derived();
            outbox::push_config_many(&state, &affected_nodes).await;

            return Ok(Json(json!({
                "ok": true,
                "action": body.action,
                "count": updated,
                "updated": updated,
                "affected": updated,
                "deleted": 0,
                "affectedNodes": affected_nodes,
            })));
        }
        other => {
            return Err(AppError::validation(
                "action",
                format!("Unsupported bulk action: {other}"),
            ))
        }
    };

    for tok in &sub_tokens {
        state.cache.del_sub_token(tok);
    }
    state.invalidate_derived();
    outbox::broadcast_config_update(&state).await;
    Ok(Json(json!({
        "ok": true,
        "action": body.action,
        "count": count,
        "updated": count,
        "affected": count,
        "deleted": if body.action == "delete" { count } else { 0 }
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ImportRowReq {
    username: String,
    email: Option<String>,
    password: Option<String>,
    traffic_limit: Option<i64>,
    traffic_limit_gb: Option<i64>,
    expire_at: Option<String>,
    expire_days: Option<i64>,
    protocols: Option<Vec<String>>,
    note: Option<String>,
    device_limit: Option<i32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ImportClientsReq {
    csv: Option<String>,
    rows: Option<Vec<ImportRowReq>>,
}

pub(super) async fn import_clients(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<ImportClientsReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let mut items: Vec<ImportRowReq> = body.rows.unwrap_or_default();
    if items.is_empty() {
        if let Some(ref csv) = body.csv {
            for (idx, line) in csv.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let lower = trimmed.to_ascii_lowercase();
                if idx == 0 && (lower.starts_with("username") || lower.starts_with("name,")) {
                    continue;
                }
                let cols: Vec<&str> = trimmed.split(',').map(str::trim).collect();
                let Some(uname) = cols.first().filter(|s| !s.is_empty()) else {
                    continue;
                };
                let protocols = cols
                    .get(4)
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        s.split([';', '|'])
                            .map(str::trim)
                            .filter(|p| !p.is_empty())
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                    })
                    .filter(|v| !v.is_empty());
                items.push(ImportRowReq {
                    username: (*uname).to_string(),
                    email: cols.get(1).filter(|s| !s.is_empty()).map(|s| (*s).to_string()),
                    password: None,
                    traffic_limit: None,
                    traffic_limit_gb: cols.get(2).and_then(|s| s.parse::<i64>().ok()),
                    expire_at: None,
                    expire_days: cols.get(3).and_then(|s| s.parse::<i64>().ok()),
                    protocols,
                    note: cols.get(5).filter(|s| !s.is_empty()).map(|s| (*s).to_string()),
                    device_limit: None,
                });
            }
        }
    }

    let now = crate::db::now();
    let mut created = 0usize;
    let mut skipped = 0usize;
    let mut errors: Vec<String> = Vec::new();

    for item in items {
        let uname = item.username.trim();
        if uname.len() < 3 {
            skipped += 1;
            errors.push(format!("Username '{uname}' must be at least 3 characters"));
            continue;
        }
        let protos = match item.protocols {
            Some(ref p) if !p.is_empty() => validate_protocols(p)?,
            _ => vec!["VLESS".to_string()],
        };
        let proto_val = serde_json::to_value(&protos)
            .map_err(|e| AppError::internal(format!("protocols serialize: {e}")))?;
        let traffic_limit = item
            .traffic_limit
            .or_else(|| item.traffic_limit_gb.map(|g| g.max(0).saturating_mul(1024 * 1024 * 1024)))
            .unwrap_or(0);
        let expire_at = if let Some(ref iso) = item.expire_at {
            if iso.trim().is_empty() {
                None
            } else {
                Some(crate::db::ts::parse_iso(iso).map_err(AppError::bad_request)?)
            }
        } else {
            item.expire_days
                .filter(|d| *d > 0)
                .map(|d| now + ChronoDuration::days(d))
        };

        let uuid = crate::db::new_id();
        let default_pw: String = uuid.chars().filter(|c| *c != '-').take(16).collect();
        let raw_pw = item
            .password
            .as_deref()
            .filter(|s| s.len() >= 6)
            .unwrap_or(&default_pw);
        let pw_hash = hash_password(raw_pw, 10).await?;

        let res = sqlx::query(
            r#"INSERT INTO "Client" (
                   id, uuid, username, email, password, "trafficLimit", "expireAt",
                   note, protocols, "deviceLimit", "subId", "subToken", "createdAt", "updatedAt"
               )
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)
               ON CONFLICT DO NOTHING"#,
        )
        .bind(crate::db::new_id())
        .bind(&uuid)
        .bind(uname)
        .bind(item.email)
        .bind(pw_hash)
        .bind(traffic_limit)
        .bind(expire_at)
        .bind(item.note)
        .bind(&proto_val)
        .bind(item.device_limit)
        .bind(crate::db::new_id())
        .bind(crate::db::new_id())
        .bind(now)
        .execute(&state.db)
        .await?;

        if res.rows_affected() > 0 {
            created += 1;
        } else {
            skipped += 1;
            errors.push(format!("Skipped duplicate user '{uname}'"));
        }
    }

    state.invalidate_derived();
    outbox::broadcast_config_update(&state).await;
    Ok(Json(json!({
        "created": created,
        "imported": created,
        "skipped": skipped,
        "errors": errors,
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MigrateClientsReq {
    source: Option<String>,
    data: Option<Value>,
    dry_run: Option<bool>,
}

pub(super) async fn migrate_clients(
    State(state): State<AppState>,
    user: AuthUser,
    AppJson(body): AppJson<MigrateClientsReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let dry_run = body.dry_run.unwrap_or(false);
    let data = body
        .data
        .ok_or_else(|| AppError::bad_request("data payload is required"))?;
    let users_arr = data
        .get("users")
        .and_then(Value::as_array)
        .or_else(|| data.as_array())
        .ok_or_else(|| AppError::bad_request("Expected JSON object with 'users' array or top-level array"))?;

    let detected_source = body.source.unwrap_or_else(|| {
        if users_arr.first().and_then(|u| u.get("usage_limit_GB")).is_some() {
            "hiddify".to_string()
        } else {
            "marzban".to_string()
        }
    });

    let now = crate::db::now();
    let mut created = 0usize;
    let mut skipped = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let mut preview: Vec<Value> = Vec::new();

    for entry in users_arr {
        let username = entry
            .get("username")
            .or_else(|| entry.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if username.len() < 3 {
            skipped += 1;
            errors.push(format!("Invalid username in migration record: '{username}'"));
            continue;
        }

        let traffic_limit = entry
            .get("data_limit")
            .and_then(Value::as_i64)
            .or_else(|| {
                entry
                    .get("usage_limit_GB")
                    .and_then(Value::as_f64)
                    .map(|gb| (gb.max(0.0) * 1024.0 * 1024.0 * 1024.0) as i64)
            })
            .unwrap_or(0);

        let expire_at = entry
            .get("expire")
            .and_then(Value::as_i64)
            .filter(|ts| *ts > 0)
            .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0).map(|dt| dt.naive_utc()))
            .or_else(|| {
                entry
                    .get("package_days")
                    .and_then(Value::as_i64)
                    .filter(|d| *d > 0)
                    .map(|d| now + ChronoDuration::days(d))
            });

        let note = entry
            .get("note")
            .or_else(|| entry.get("comment"))
            .and_then(Value::as_str)
            .map(ToString::to_string);

        let uuid = entry
            .get("uuid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(crate::db::new_id);

        if dry_run {
            let exists: i64 = sqlx::query_scalar(r#"SELECT COUNT(*) FROM "Client" WHERE username = $1"#)
                .bind(username)
                .fetch_one(&state.db)
                .await?;
            if exists > 0 {
                skipped += 1;
            } else {
                created += 1;
            }
            if preview.len() < 25 {
                preview.push(json!({
                    "username": username,
                    "trafficLimit": traffic_limit,
                    "wouldSkip": exists > 0,
                }));
            }
            continue;
        }

        let raw_pw: String = crate::db::new_id().chars().filter(|c| *c != '-').take(16).collect();
        let pw_hash = hash_password(&raw_pw, 10).await?;
        let proto_val = json!(["VLESS"]);
        let res = sqlx::query(
            r#"INSERT INTO "Client" (
                   id, uuid, username, password, "trafficLimit", "expireAt", note, protocols,
                   "subId", "subToken", "createdAt", "updatedAt"
               )
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)
               ON CONFLICT DO NOTHING"#,
        )
        .bind(crate::db::new_id())
        .bind(&uuid)
        .bind(username)
        .bind(pw_hash)
        .bind(traffic_limit)
        .bind(expire_at)
        .bind(note)
        .bind(&proto_val)
        .bind(crate::db::new_id())
        .bind(crate::db::new_id())
        .bind(now)
        .execute(&state.db)
        .await?;

        if res.rows_affected() > 0 {
            created += 1;
        } else {
            skipped += 1;
        }
    }

    if !dry_run && created > 0 {
        state.invalidate_derived();
        outbox::broadcast_config_update(&state).await;
    }

    Ok(Json(json!({
        "dryRun": dry_run,
        "source": detected_source,
        "total": users_arr.len(),
        "created": created,
        "imported": created,
        "skipped": skipped,
        "errors": errors,
        "preview": preview,
    })))
}

pub(super) async fn reset_devices(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    valid_id(&id)?;
    let res = sqlx::query(r#"DELETE FROM "Device" WHERE "clientId" = $1"#)
        .bind(&id)
        .execute(&state.db)
        .await?;
    Ok(Json(json!({ "ok": true, "deleted": res.rows_affected() })))
}
