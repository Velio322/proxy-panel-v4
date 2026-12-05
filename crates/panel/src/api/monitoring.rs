use crate::api::common::valid_id;
use crate::auth::extract::AuthUser;
use crate::error::{AppError, AppResult};
use crate::services::{host_telemetry, node_client};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::stream::{self, Stream};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::convert::Infallible;
use std::time::Duration;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/host", get(host))
        .route("/nodes/{id}", get(node_metrics))
        .route("/stream", get(telemetry_stream))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StreamQuery {
    node_id: Option<String>,
}

fn no_store_json(val: Value) -> Response {
    let mut res = (StatusCode::OK, Json(val)).into_response();
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    res
}

pub(crate) fn enrich_node_metrics(metrics: &mut Value) {
    let Some(obj) = metrics.as_object_mut() else {
        return;
    };
    if let Some(ht) = obj.get("hostTelemetry").cloned() {
        if !obj.contains_key("tcpConnections") {
            if let Some(tcp) = ht
                .pointer("/connections/establishedTcp")
                .or_else(|| obj.get("connections"))
                .cloned()
            {
                obj.insert("tcpConnections".into(), tcp);
            }
        }
        if !obj.contains_key("udpSockets") {
            if let Some(udp) = ht.pointer("/connections/udpSockets").cloned() {
                obj.insert("udpSockets".into(), udp);
            }
        }
        if !obj.contains_key("uploadBps") {
            if let Some(up) = ht.pointer("/network/uploadBps").cloned() {
                obj.insert("uploadBps".into(), up);
            }
        }
        if !obj.contains_key("downloadBps") {
            if let Some(down) = ht.pointer("/network/downloadBps").cloned() {
                obj.insert("downloadBps".into(), down);
            }
        }
        if !obj.contains_key("onlineUsersCount") {
            if let Some(users) = ht.pointer("/connections/proxyUserCount").cloned() {
                obj.insert("onlineUsersCount".into(), users);
            }
        }
    }

    if !obj.contains_key("coreStatuses") {
        if let Some(cores_obj) = obj.get("cores").and_then(Value::as_object).cloned() {
            let mut statuses = Map::new();
            for (name, info) in cores_obj {
                if !info.is_object() {
                    continue;
                }
                let running = info.get("running").and_then(Value::as_bool).unwrap_or(false);
                let state_str = if running { "running" } else { "stopped" };
                let ver = info
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let label = match ver {
                    Some(v) => format!("{state_str} ({v})"),
                    None => state_str.to_string(),
                };
                statuses.insert(name, Value::String(label));
            }
            obj.insert("coreStatuses".into(), Value::Object(statuses));
        }
    }
}

async fn host(user: AuthUser) -> AppResult<Response> {
    user.require_admin()?;
    let data = host_telemetry::get_host_telemetry().await;
    Ok(no_store_json(data))
}

async fn node_metrics(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<Response> {
    user.require_admin()?;
    valid_id(&id)?;
    let node = node_client::NodeTarget::fetch(&state, &id).await?;
    let mut metrics = node_client::get_metrics(&state, &node)
        .await?
        .ok_or_else(|| AppError::service_unavailable("Node telemetry unavailable"))?;

    enrich_node_metrics(&mut metrics);

    Ok(no_store_json(json!({
        "nodeId": id,
        "metrics": metrics
    })))
}

async fn telemetry_stream(
    State(state): State<AppState>,
    user: AuthUser,
    Query(q): Query<StreamQuery>,
) -> AppResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    user.require_admin()?;
    let node_id = q
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if let Some(ref nid) = node_id {
        valid_id(nid)?;
    }

    let shutdown = state.hub.shutdown_token();
    let interval = tokio::time::interval(Duration::from_secs(5));
    let stream = stream::unfold(
        (state, node_id, interval, shutdown),
        |(st, nid, mut iv, shutdown)| async move {
            tokio::select! {
                _ = shutdown.cancelled() => return None,
                _ = iv.tick() => {}
            }
            let host_data = host_telemetry::get_host_telemetry().await;
            let node_payload = if let Some(ref id) = nid {
                match node_client::NodeTarget::fetch(&st, id).await {
                    Ok(target) => match node_client::get_metrics(&st, &target).await {
                        Ok(Some(mut metrics)) => {
                            enrich_node_metrics(&mut metrics);
                            Some(json!({ "nodeId": id, "metrics": metrics }))
                        }
                        _ => None,
                    },
                    Err(_) => None,
                }
            } else {
                None
            };
            let body = json!({
                "host": host_data,
                "node": node_payload,
            });
            let event = Event::default().event("telemetry").data(body.to_string());
            Some((Ok(event), (st, nid, iv, shutdown)))
        },
    );

    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrich_node_metrics_populates_top_level_telemetry_and_core_statuses() {
        let mut metrics = json!({
            "hostTelemetry": {
                "connections": { "establishedTcp": 42, "udpSockets": 7, "proxyUserCount": 5 },
                "network": { "uploadBps": 1200, "downloadBps": 3400 }
            },
            "cores": {
                "xray": { "running": true, "version": "26.11.9" },
                "singbox": { "running": false }
            }
        });
        enrich_node_metrics(&mut metrics);
        assert_eq!(metrics["tcpConnections"], json!(42));
        assert_eq!(metrics["udpSockets"], json!(7));
        assert_eq!(metrics["onlineUsersCount"], json!(5));
        assert_eq!(metrics["uploadBps"], json!(1200));
        assert_eq!(metrics["downloadBps"], json!(3400));
        assert_eq!(metrics["coreStatuses"]["xray"], json!("running (26.11.9)"));
        assert_eq!(metrics["coreStatuses"]["singbox"], json!("stopped"));
    }
}
