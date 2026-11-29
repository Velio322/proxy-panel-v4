use super::ensure_client_access;
use crate::api::common::valid_id;
use crate::auth::extract::AuthUser;
use crate::db::enums::{DbProtocol, Protocol};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use chrono::{Duration as ChronoDuration, NaiveDateTime};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::{HashMap, HashSet};

fn app_cell(supported: bool, reason: Option<&str>) -> Value {
    match reason {
        Some(r) if !supported => json!({ "supported": false, "reason": r }),
        _ => json!({ "supported": supported }),
    }
}

/// Computes per-client-app compatibility for a bound inbound.
pub(crate) fn compute_client_app_matrix(
    protocol: mypanel_proto::Protocol,
    has_vless_pq: bool,
    included: bool,
    primary_reason: Option<&str>,
) -> Value {
    use mypanel_proto::Protocol as Proto;
    if !included {
        let r = primary_reason;
        return json!({
            "xray": app_cell(false, r),
            "singbox": app_cell(false, r),
            "mihomo": app_cell(false, r),
            "happ": app_cell(false, r),
            "throne": app_cell(false, r),
            "hiddify": app_cell(false, r),
            "karing": app_cell(false, r),
        });
    }

    match protocol {
        Proto::Vless if has_vless_pq => json!({
            "xray": app_cell(true, None),
            "singbox": app_cell(false, Some("vless_pq_unsupported_in_singbox")),
            "mihomo": app_cell(true, None),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(false, Some("vless_pq_unsupported_in_singbox")),
            "karing": app_cell(false, Some("vless_pq_unsupported_in_singbox")),
        }),
        Proto::Vless | Proto::Vmess | Proto::Trojan | Proto::Shadowsocks => json!({
            "xray": app_cell(true, None),
            "singbox": app_cell(true, None),
            "mihomo": app_cell(true, None),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(true, None),
            "karing": app_cell(true, None),
        }),
        Proto::Naiveproxy => json!({
            "xray": app_cell(false, Some("naive_not_in_xray")),
            "singbox": app_cell(true, None),
            "mihomo": app_cell(true, None),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(true, None),
            "karing": app_cell(true, None),
        }),
        Proto::Mieru => json!({
            "xray": app_cell(false, Some("mieru_requires_mihomo_or_native")),
            "singbox": app_cell(false, Some("mieru_requires_mihomo_or_native")),
            "mihomo": app_cell(true, None),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(false, Some("mieru_requires_mihomo_or_native")),
            "karing": app_cell(true, None),
        }),
        Proto::Hysteria2 | Proto::Tuic | Proto::Anytls => json!({
            "xray": app_cell(false, Some("singbox_protocol_not_in_xray")),
            "singbox": app_cell(true, None),
            "mihomo": app_cell(true, None),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(true, None),
            "karing": app_cell(true, None),
        }),
        Proto::Shadowtls => json!({
            "xray": app_cell(false, Some("shadowtls_requires_singbox")),
            "singbox": app_cell(true, None),
            "mihomo": app_cell(false, Some("shadowtls_requires_singbox")),
            "happ": app_cell(true, None),
            "throne": app_cell(true, None),
            "hiddify": app_cell(true, None),
            "karing": app_cell(true, None),
        }),
        Proto::Tgweb => json!({
            "xray": app_cell(false, Some("telegram_web_only")),
            "singbox": app_cell(false, Some("telegram_web_only")),
            "mihomo": app_cell(false, Some("telegram_web_only")),
            "happ": app_cell(false, Some("telegram_web_only")),
            "throne": app_cell(false, Some("telegram_web_only")),
            "hiddify": app_cell(false, Some("telegram_web_only")),
            "karing": app_cell(false, Some("telegram_web_only")),
        }),
    }
}

pub(super) async fn subscription_diagnostics(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    valid_id(&id)?;
    ensure_client_access(&state, &user, &id).await?;

    let c_row = sqlx::query(
        r#"SELECT banned, "restrictionReason", "expireAt", "trafficLimit", "usedTraffic",
                  protocols, "allNodes"
           FROM "Client" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::not_found("Client not found"))?;

    let banned: bool = c_row.try_get::<Option<bool>, _>("banned")?.unwrap_or(false);
    let restriction: Option<String> = c_row.try_get("restrictionReason")?;
    let expire_at: Option<NaiveDateTime> = c_row.try_get("expireAt").ok().flatten();
    let traffic_limit: i64 = c_row.try_get("trafficLimit")?;
    let used_traffic: i64 = c_row.try_get("usedTraffic")?;
    let protocols_val: Value = c_row.try_get("protocols")?;
    let all_nodes: bool = c_row.try_get::<Option<bool>, _>("allNodes")?.unwrap_or(true);
    let now = crate::db::now();

    let mut client_reasons: Vec<&'static str> = Vec::new();
    if banned {
        client_reasons.push("client_banned");
    }
    if restriction.is_some() {
        client_reasons.push("client_restricted");
    }
    if expire_at.is_some_and(|e| e <= now) {
        client_reasons.push("client_expired");
    }
    if traffic_limit > 0 && used_traffic >= traffic_limit {
        client_reasons.push("traffic_limit_exceeded");
    }

    let allowed_protocols: HashSet<String> = protocols_val
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.to_ascii_uppercase())
                .collect()
        })
        .unwrap_or_else(|| HashSet::from(["VLESS".into(), "HYSTERIA2".into()]));

    let node_scope_ids: HashSet<String> = if all_nodes {
        HashSet::new()
    } else {
        sqlx::query_scalar::<_, String>(r#"SELECT "nodeId" FROM "ClientNode" WHERE "clientId" = $1"#)
            .bind(&id)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .collect()
    };

    let bound_rows = sqlx::query(
        r#"SELECT ci.enable AS "ciEnable",
                  i.id AS "inboundId", i.tag, i.protocol, i.port, i.enable AS "ibEnable", i.settings,
                  n.id AS "nodeId", n.name AS "nodeName", n.active AS "nodeActive",
                  n.status::text AS "nodeStatus", n."lastOnlineAt" AS "nodeLastOnlineAt"
           FROM "ClientInbound" ci
           JOIN "Inbound" i ON i.id = ci."inboundId"
           JOIN "Node" n ON n.id = i."nodeId"
           WHERE ci."clientId" = $1
           ORDER BY i."createdAt" ASC, i.id ASC"#,
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let inbound_ids: Vec<String> = bound_rows
        .iter()
        .filter_map(|r| r.try_get::<String, _>("inboundId").ok())
        .collect();
    let mut host_counts: HashMap<String, i64> = HashMap::new();
    if !inbound_ids.is_empty() {
        if let Ok(hrows) = sqlx::query(
            r#"SELECT "inboundId", COUNT(*) AS cnt
               FROM "Host"
               WHERE "inboundId" = ANY($1::text[]) AND enable = true
               GROUP BY "inboundId""#,
        )
        .bind(&inbound_ids)
        .fetch_all(&state.db)
        .await
        {
            for hr in hrows {
                if let (Ok(iid), Ok(cnt)) = (
                    hr.try_get::<String, _>("inboundId"),
                    hr.try_get::<i64, _>("cnt"),
                ) {
                    host_counts.insert(iid, cnt);
                }
            }
        }
    }

    let grace_cutoff = now - ChronoDuration::minutes(15);
    let mut items = Vec::with_capacity(bound_rows.len());
    let mut included_count = 0usize;
    let mut excluded_count = 0usize;

    for row in bound_rows {
        let inbound_id: String = row.try_get("inboundId")?;
        let tag: String = row.try_get("tag")?;
        let db_proto: DbProtocol = row.try_get("protocol")?;
        let proto: Protocol = db_proto.into();
        let port: i32 = row.try_get("port")?;
        let settings: Value = row.try_get("settings")?;
        let node_id: String = row.try_get("nodeId")?;
        let node_name: String = row.try_get("nodeName")?;
        let ci_enable: bool = row.try_get("ciEnable")?;
        let ib_enable: bool = row.try_get("ibEnable")?;
        let node_active: bool = row.try_get("nodeActive")?;
        let node_status: String = row.try_get("nodeStatus")?;
        let last_online: Option<NaiveDateTime> = row.try_get("nodeLastOnlineAt").ok().flatten();

        let has_vless_pq = settings
            .get("encryption")
            .or_else(|| settings.get("vlessEnc"))
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));

        let mut reasons: Vec<&'static str> = Vec::new();
        if !ci_enable {
            reasons.push("inbound_binding_disabled");
        }
        if !ib_enable {
            reasons.push("inbound_disabled");
        }
        if !allowed_protocols.contains(proto.as_str()) {
            reasons.push("protocol_disabled_for_client");
        }
        if !all_nodes && !node_scope_ids.contains(&node_id) {
            reasons.push("node_scope_excluded");
        }
        if !node_active {
            reasons.push("node_inactive");
        } else if node_status == "MAINTENANCE" {
            reasons.push("node_maintenance");
        } else if node_status != "ONLINE" && !last_online.is_some_and(|dt| dt >= grace_cutoff) {
            reasons.push("node_offline");
        }

        let included = reasons.is_empty();
        if included {
            included_count += 1;
        } else {
            excluded_count += 1;
        }
        let primary_reason = reasons.first().copied();
        let apps = compute_client_app_matrix(
            mypanel_proto::Protocol::from(db_proto),
            has_vless_pq,
            included,
            primary_reason,
        );

        items.push(json!({
            "inboundId": inbound_id,
            "tag": tag,
            "protocol": proto.as_str(),
            "port": port,
            "nodeId": node_id,
            "nodeName": node_name,
            "hostOverrideCount": host_counts.get(&inbound_id).copied().unwrap_or(0),
            "included": included,
            "reasons": reasons,
            "hasVlessPq": has_vless_pq,
            "apps": apps,
        }));
    }

    Ok(Json(json!({
        "clientStatus": {
            "active": client_reasons.is_empty(),
            "reasons": client_reasons,
        },
        "summary": {
            "totalBound": included_count + excluded_count,
            "includedCount": included_count,
            "excludedCount": excluded_count,
        },
        "items": items,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mypanel_proto::Protocol as Proto;

    #[test]
    fn app_matrix_reflects_protocol_and_exclusion_state() {
        let excluded = compute_client_app_matrix(Proto::Vless, false, false, Some("node_offline"));
        assert_eq!(excluded["xray"]["supported"], json!(false));
        assert_eq!(excluded["xray"]["reason"], json!("node_offline"));
        assert_eq!(excluded["singbox"]["supported"], json!(false));

        let vless_pq = compute_client_app_matrix(Proto::Vless, true, true, None);
        assert_eq!(vless_pq["xray"]["supported"], json!(true));
        assert_eq!(vless_pq["mihomo"]["supported"], json!(true));
        assert_eq!(vless_pq["singbox"]["supported"], json!(false));
        assert_eq!(vless_pq["singbox"]["reason"], json!("vless_pq_unsupported_in_singbox"));

        let naive = compute_client_app_matrix(Proto::Naiveproxy, false, true, None);
        assert_eq!(naive["singbox"]["supported"], json!(true));
        assert_eq!(naive["mihomo"]["supported"], json!(true));
        assert_eq!(naive["xray"]["supported"], json!(false));

        let mieru = compute_client_app_matrix(Proto::Mieru, false, true, None);
        assert_eq!(mieru["mihomo"]["supported"], json!(true));
        assert_eq!(mieru["throne"]["supported"], json!(true));
        assert_eq!(mieru["singbox"]["supported"], json!(false));
    }
}
