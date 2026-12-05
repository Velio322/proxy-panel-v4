use anyhow::{Context, Result};
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, put},
    Router,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{watch, RwLock};

#[derive(Default)]
pub struct MockS3Stats {
    pub puts: AtomicU64,
    pub gets: AtomicU64,
    pub get_hits: AtomicU64,
    pub get_404s: AtomicU64,
    pub deletes: AtomicU64,
    pub lists: AtomicU64,
    pub bytes_put: AtomicU64,
    pub bytes_got: AtomicU64,
}

#[derive(Clone, Default)]
pub struct MockS3State {
    objects: Arc<RwLock<BTreeMap<String, Vec<u8>>>>,
    pub stats: Arc<MockS3Stats>,
}

impl MockS3State {
    pub async fn object_count(&self) -> usize {
        self.objects.read().await.len()
    }

    pub async fn keys(&self) -> Vec<String> {
        self.objects.read().await.keys().cloned().collect()
    }
}

#[derive(Deserialize)]
struct ListQuery {
    prefix: Option<String>,
}

pub async fn spawn_mock_s3(
    bind_addr: &str,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(SocketAddr, MockS3State)> {
    let state = MockS3State::default();
    let app = Router::new()
        .route("/{bucket}", get(list_objects))
        .route(
            "/{bucket}/{*key}",
            put(put_object).get(get_object).delete(delete_object),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind mock-s3 on {bind_addr}"))?;
    let local_addr = listener.local_addr()?;

    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                while !*shutdown.borrow() {
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
    });

    Ok((local_addr, state))
}

async fn put_object(
    State(state): State<MockS3State>,
    Path((bucket, key)): Path<(String, String)>,
    body: Bytes,
) -> impl IntoResponse {
    state.stats.puts.fetch_add(1, Ordering::Relaxed);
    state.stats.bytes_put.fetch_add(body.len() as u64, Ordering::Relaxed);
    let full_key = format!("{bucket}/{key}");
    state.objects.write().await.insert(full_key, body.to_vec());
    StatusCode::OK
}

async fn get_object(
    State(state): State<MockS3State>,
    Path((bucket, key)): Path<(String, String)>,
) -> impl IntoResponse {
    state.stats.gets.fetch_add(1, Ordering::Relaxed);
    let full_key = format!("{bucket}/{key}");
    if let Some(data) = state.objects.read().await.get(&full_key).cloned() {
        state.stats.get_hits.fetch_add(1, Ordering::Relaxed);
        state.stats.bytes_got.fetch_add(data.len() as u64, Ordering::Relaxed);
        (StatusCode::OK, data).into_response()
    } else {
        state.stats.get_404s.fetch_add(1, Ordering::Relaxed);
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn delete_object(
    State(state): State<MockS3State>,
    Path((bucket, key)): Path<(String, String)>,
) -> impl IntoResponse {
    state.stats.deletes.fetch_add(1, Ordering::Relaxed);
    let full_key = format!("{bucket}/{key}");
    state.objects.write().await.remove(&full_key);
    StatusCode::NO_CONTENT
}

async fn list_objects(
    State(state): State<MockS3State>,
    Path(bucket): Path<String>,
    Query(q): Query<ListQuery>,
) -> impl IntoResponse {
    state.stats.lists.fetch_add(1, Ordering::Relaxed);
    let bucket_prefix = format!("{bucket}/");
    let sub_prefix = q.prefix.unwrap_or_default();
    let map = state.objects.read().await;
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
    );
    for full_key in map.keys() {
        if let Some(rel) = full_key.strip_prefix(&bucket_prefix) {
            if rel.starts_with(&sub_prefix) {
                let escaped = rel
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                xml.push_str("<Contents><Key>");
                xml.push_str(&escaped);
                xml.push_str("</Key></Contents>");
            }
        }
    }
    xml.push_str("</ListBucketResult>");
    ([(axum::http::header::CONTENT_TYPE, "application/xml")], xml)
}
