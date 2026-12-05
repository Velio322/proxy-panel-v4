use crate::error::AppResult;
use crate::services::node_client::{self, NodeTarget};
use crate::services::node_config;
use crate::state::AppState;
use futures_util::stream::{self, StreamExt};
use mypanel_proto::{ConfigUpdate, Envelope};
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use std::time::Duration;

pub async fn enqueue_config_sync_tx(
    tx: &mut Transaction<'_, Postgres>,
    node_id: &str,
    payload: Value,
    revision: i32,
) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO "NodeCommand" (id, "nodeId", kind, payload, revision, status, attempts, "createdAt")
           VALUES ($1, $2, 'CONFIG_SYNC', $3, $4, 'PENDING', 0, $5)"#,
    )
    .bind(crate::db::new_id())
    .bind(node_id)
    .bind(payload)
    .bind(revision)
    .bind(crate::db::now())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Coalescing config push for a single node: reuses newest PENDING `CONFIG_SYNC` or creates one,
/// then sends `Envelope::ConfigUpdate` over `WorkerHub` if connected.
pub async fn push_config(state: &AppState, node_id: &str) -> AppResult<()> {
    let now = crate::db::now();
    let existing = sqlx::query(
        r#"SELECT id, revision FROM "NodeCommand"
           WHERE "nodeId" = $1 AND kind = 'CONFIG_SYNC' AND status = 'PENDING'
           ORDER BY "createdAt" DESC LIMIT 1"#,
    )
    .bind(node_id)
    .fetch_optional(&state.db)
    .await?;

    let (cmd_id, revision) = if let Some(row) = existing {
        let id: String = row.try_get("id")?;
        let rev: i32 = row.try_get("revision")?;
        sqlx::query(r#"UPDATE "NodeCommand" SET attempts = attempts + 1 WHERE id = $1"#)
            .bind(&id)
            .execute(&state.db)
            .await?;
        (id, rev)
    } else {
        let id = crate::db::new_id();
        sqlx::query(
            r#"INSERT INTO "NodeCommand" (id, "nodeId", kind, payload, revision, status, attempts, "createdAt")
               VALUES ($1, $2, 'CONFIG_SYNC', $3, 0, 'PENDING', 1, $4)"#,
        )
        .bind(&id)
        .bind(node_id)
        .bind(json!({}))
        .bind(now)
        .execute(&state.db)
        .await?;
        (id, 0)
    };

    if node_is_pull(state, node_id).await {
        deliver_pull(state, node_id, &cmd_id).await;
        return Ok(());
    }

    if state.hub.is_connected(node_id) {
        let inbounds = node_config::build(state, node_id).await?;
        let routing_rules = node_config::build_routing_rules(state, node_id).await?;
        let xray_profile = node_config::build_xray_profile(state, node_id).await?;
        let msg = Envelope::ConfigUpdate(ConfigUpdate {
            command_id: cmd_id,
            revision,
            inbounds,
            routing_rules,
            xray_profile,
            timestamp: chrono::Utc::now().timestamp_millis(),
        });
        state.hub.send(node_id, msg);
    }

    Ok(())
}

/// Marks a delivered command ACKNOWLEDGED and supersedes older still-pending `CONFIG_SYNC`
/// commands of the same node: the delivered config was built from the latest state, so they
/// would otherwise stay PENDING (and be retried) forever.
pub async fn settle_command(state: &AppState, node_id: &str, cmd_id: &str, note: Option<String>) {
    let res = sqlx::query(
        r#"UPDATE "NodeCommand"
           SET status = 'ACKNOWLEDGED', "acknowledgedAt" = $2,
               "lastError" = CASE WHEN id = $1 THEN $4 ELSE 'superseded' END
           WHERE "nodeId" = $3 AND kind = 'CONFIG_SYNC' AND status = 'PENDING'
             AND "createdAt" <= (SELECT "createdAt" FROM "NodeCommand" WHERE id = $1)"#,
    )
    .bind(cmd_id)
    .bind(crate::db::now())
    .bind(node_id)
    .bind(note)
    .execute(&state.db)
    .await;
    if let Err(e) = res {
        tracing::warn!(node_id, command_id = cmd_id, error = %e, "failed to settle node command");
    }
}

/// True when the node is polled over mTLS HTTPS instead of holding a WebSocket.
pub async fn node_is_pull(state: &AppState, node_id: &str) -> bool {
    sqlx::query_scalar::<_, String>(r#"SELECT "apiMode" FROM "Node" WHERE id = $1 AND active = true"#)
        .bind(node_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .is_some_and(|m| m == "pull")
}

/// Ids of active nodes that are reached over mTLS HTTPS.
pub async fn pull_node_ids(state: &AppState) -> Vec<String> {
    sqlx::query_scalar::<_, String>(r#"SELECT id FROM "Node" WHERE active = true AND "apiMode" = 'pull'"#)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
}

/// Pushes the node's config over mTLS HTTPS and settles the `NodeCommand`.
///
/// Failures leave the command `PENDING`; the outbox loop retries it, so a node that is briefly
/// unreachable (or a panel that restarts mid-delivery) still converges.
async fn deliver_pull(state: &AppState, node_id: &str, cmd_id: &str) {
    let target = match NodeTarget::fetch(state, node_id).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(node_id, error = %e, "pull delivery: node lookup failed");
            return;
        }
    };
    let result = tokio::time::timeout(
        Duration::from_secs(60),
        node_client::push_config_detailed(state, &target),
    )
    .await;
    let (ok, note) = match result {
        Ok(Ok(resp)) if resp.success => (
            true,
            (!resp.warnings.is_empty()).then(|| resp.warnings.join("; ")),
        ),
        Ok(Ok(resp)) => (false, resp.error),
        Ok(Err(e)) => (false, Some(e.to_string())),
        Err(_) => (false, Some("timed out delivering config".to_string())),
    };
    let note: Option<String> = note.map(|n| n.chars().take(1000).collect());
    if ok {
        settle_command(state, node_id, cmd_id, note).await;
    } else {
        tracing::warn!(node_id, error = ?note, "pull config delivery failed; will retry");
        let _ = sqlx::query(r#"UPDATE "NodeCommand" SET "lastError" = $2 WHERE id = $1 AND status = 'PENDING'"#)
            .bind(cmd_id)
            .bind(note)
            .execute(&state.db)
            .await;
    }
}

pub async fn broadcast_config_update(state: &AppState) {
    let mut connected = state.hub.connected_node_ids();
    connected.extend(pull_node_ids(state).await);
    connected.sort();
    connected.dedup();
    stream::iter(connected)
        .for_each_concurrent(8, |nid| async move {
            if let Err(e) = push_config(state, &nid).await {
                tracing::warn!(node_id = %nid, error = %e, "broadcast_config_update failed");
            }
        })
        .await;
}

pub async fn push_config_many(state: &AppState, node_ids: &[String]) {
    let mut unique: Vec<String> = node_ids.to_vec();
    unique.sort();
    unique.dedup();
    stream::iter(unique)
        .for_each_concurrent(8, |nid| async move {
            if state.hub.is_connected(&nid) || node_is_pull(state, &nid).await {
                if let Err(e) = push_config(state, &nid).await {
                    tracing::warn!(node_id = %nid, error = %e, "push_config_many failed");
                }
            }
        })
        .await;
}

pub fn spawn_broadcast_config_update(state: &AppState) {
    let st = state.clone();
    tokio::spawn(async move {
        broadcast_config_update(&st).await;
    });
}

pub fn spawn_push_config_many(state: &AppState, node_ids: Vec<String>) {
    if node_ids.is_empty() {
        return;
    }
    let st = state.clone();
    tokio::spawn(async move {
        push_config_many(&st, &node_ids).await;
    });
}

/// One outbox pass: re-pushes config to connected/pull nodes that still have a PENDING command.
pub async fn outbox_cycle(state: AppState) {
    let mut connected = state.hub.connected_node_ids();
    connected.extend(pull_node_ids(&state).await);
    connected.sort();
    connected.dedup();
    if connected.is_empty() {
        return;
    }
    let rows = match sqlx::query(
        r#"SELECT DISTINCT "nodeId" FROM "NodeCommand"
           WHERE status = 'PENDING' AND kind = 'CONFIG_SYNC' AND "nodeId" = ANY($1::text[])"#,
    )
    .bind(&connected)
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "outbox: failed to list pending commands");
            return;
        }
    };
    if !rows.is_empty() {
        let stale = sqlx::query_scalar::<_, i64>(
            r#"SELECT count(DISTINCT "nodeId") FROM "NodeCommand"
               WHERE status = 'PENDING' AND kind = 'CONFIG_SYNC'
                 AND "createdAt" < $1"#,
        )
        .bind(crate::db::now() - chrono::Duration::minutes(30))
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if stale > 0 {
            crate::services::notification_service::push(
                &state,
                crate::db::enums::NotificationType::Warning,
                "Config sync backlog",
                &format!("{stale} node(s) have config updates pending for over 30 minutes."),
                false,
            )
            .await;
        }
    }
    let pending_nids: Vec<String> = rows
        .into_iter()
        .filter_map(|r| r.try_get::<String, _>("nodeId").ok())
        .collect();
    let st = &state;
    stream::iter(pending_nids)
        .for_each_concurrent(8, |nid| async move {
            if let Err(e) = push_config(st, &nid).await {
                tracing::warn!(node_id = %nid, error = %e, "outbox: config push failed");
            }
        })
        .await;
}
