use crate::db::enums::NotificationType;
use crate::services::{backup, enforcement, host_telemetry, node_client, notification_service, retention};
use crate::state::AppState;
use chrono::NaiveDateTime;
use futures_util::stream::{self, StreamExt};
use serde_json::json;
use sqlx::Row;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// Hard cap for checking one node (HTTP GET is capped at `NODE_GET_TIMEOUT`, rest is DB writes).
const NODE_CHECK_TIMEOUT: Duration = Duration::from_secs(15);
/// How often the watchdog inspects supervised jobs.
const WATCHDOG_TICK: Duration = Duration::from_secs(30);
/// Extra slack on top of `period + max_cycle` before a job is declared stuck.
const WATCHDOG_SLACK: Duration = Duration::from_secs(30);

type JobFuture = futures_util::future::BoxFuture<'static, ()>;
type JobFn = Arc<dyn Fn(AppState) -> JobFuture + Send + Sync>;

struct JobSpec {
    name: &'static str,
    period: Duration,
    /// A single cycle is cancelled when it runs longer than this.
    max_cycle: Duration,
    run: JobFn,
}

fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Runs one job forever: tick, execute one cycle under a hard timeout, log the outcome.
/// `heartbeat` is refreshed on every loop iteration so the watchdog can detect a stuck loop.
async fn job_loop(state: AppState, spec: Arc<JobSpec>, heartbeat: Arc<AtomicI64>) {
    let mut interval = tokio::time::interval(spec.period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cycle: u64 = 0;
    loop {
        interval.tick().await;
        heartbeat.store(unix_now(), Ordering::Relaxed);
        cycle += 1;
        let started = Instant::now();
        tracing::debug!(job = spec.name, cycle, "scheduler cycle started");
        match tokio::time::timeout(spec.max_cycle, (spec.run)(state.clone())).await {
            Ok(()) => tracing::info!(
                job = spec.name,
                cycle,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "scheduler cycle finished"
            ),
            Err(_) => tracing::error!(
                job = spec.name,
                cycle,
                limit_secs = spec.max_cycle.as_secs(),
                "scheduler cycle exceeded limit and was cancelled"
            ),
        }
        heartbeat.store(unix_now(), Ordering::Relaxed);
    }
}

/// Decides whether a job loop must be restarted.
fn is_stuck(last_beat_unix: i64, now_unix: i64, limit: Duration) -> bool {
    now_unix.saturating_sub(last_beat_unix) > i64::try_from(limit.as_secs()).unwrap_or(i64::MAX)
}

/// Spawns `job_loop` under a watchdog that aborts and respawns it when it finished
/// unexpectedly (panic/early return) or has not made progress for too long.
fn supervise(state: AppState, spec: JobSpec) {
    let spec = Arc::new(spec);
    tokio::spawn(async move {
        let stuck_after = spec.period + spec.max_cycle + WATCHDOG_SLACK;
        let spawn_loop = |state: AppState, spec: Arc<JobSpec>| {
            let beat = Arc::new(AtomicI64::new(unix_now()));
            let handle = tokio::spawn(job_loop(state, spec, beat.clone()));
            (handle, beat)
        };

        let (mut handle, mut beat) = spawn_loop(state.clone(), spec.clone());
        let mut watchdog = tokio::time::interval(WATCHDOG_TICK);
        watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            watchdog.tick().await;
            let finished = handle.is_finished();
            let stuck = is_stuck(beat.load(Ordering::Relaxed), unix_now(), stuck_after);
            if finished || stuck {
                tracing::error!(
                    job = spec.name,
                    finished,
                    stuck,
                    "scheduler watchdog restarting job"
                );
                handle.abort();
                (handle, beat) = spawn_loop(state.clone(), spec.clone());
            }
        }
    });
}

async fn check_node_guarded(state: &AppState, node: &node_client::NodeTarget) {
    match tokio::time::timeout(NODE_CHECK_TIMEOUT, node_client::check_status_scheduled(state, node)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => tracing::warn!(node_id = %node.id, error = %e, "node health check failed"),
        Err(_) => tracing::warn!(
            node_id = %node.id,
            limit_secs = NODE_CHECK_TIMEOUT.as_secs(),
            "node health check timed out"
        ),
    }
}

async fn node_healthcheck_cycle(state: AppState) {
    let Ok(rows) = sqlx::query(
        r#"SELECT id, name, host, "apiPort", secret, "apiMode" FROM "Node" WHERE active = true AND "apiMode" <> 'pull'"#,
    )
    .fetch_all(&state.db)
    .await
    else {
        tracing::warn!("node healthcheck: failed to load node list");
        return;
    };

    let targets: Vec<node_client::NodeTarget> = rows
        .into_iter()
        .filter_map(|r| {
            use sqlx::Row;
            Some(node_client::NodeTarget {
                id: r.try_get("id").ok()?,
                name: r.try_get("name").ok()?,
                host: r.try_get("host").ok()?,
                api_port: r.try_get("apiPort").ok()?,
                secret: r.try_get("secret").ok()?,
                api_mode: r.try_get("apiMode").unwrap_or_else(|_| "ws".to_string()),
            })
        })
        .collect();

    let total = targets.len();
    stream::iter(targets)
        .for_each_concurrent(4, |node| {
            let st = state.clone();
            async move { check_node_guarded(&st, &node).await }
        })
        .await;
    tracing::debug!(nodes = total, "node healthcheck cycle covered all nodes");
}

async fn infra_alerts_cycle(state: AppState) {
    if let Some(disk) = host_telemetry::read_root_disk_usage().await {
        if disk.usage_percent >= 85.0 && state.cache.get_json("alert:disk_root").is_none() {
            state
                .cache
                .set_json("alert:disk_root", json!(true), Duration::from_secs(6 * 3600));
            let avail_gb = disk.avail_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let msg = format!(
                "Root filesystem `/` on panel host is {:.1}% full ({avail_gb:.2} GiB free).",
                disk.usage_percent
            );
            notification_service::push(
                &state,
                NotificationType::Warning,
                "Low disk space on panel host",
                &msg,
                true,
            )
            .await;
        }
    }

    let threshold = crate::db::now() + chrono::Duration::days(14);
    if let Ok(rows) = sqlx::query(
        r#"SELECT id, name, "mtlsExpiresAt"
           FROM "Node"
           WHERE active = true AND "mtlsExpiresAt" IS NOT NULL AND "mtlsExpiresAt" <= $1"#,
    )
    .bind(threshold)
    .fetch_all(&state.db)
    .await
    {
        for r in rows {
            let Ok(id) = r.try_get::<String, _>("id") else { continue };
            let Ok(name) = r.try_get::<String, _>("name") else { continue };
            let Ok(exp) = r.try_get::<NaiveDateTime, _>("mtlsExpiresAt") else { continue };
            let cache_key = format!("alert:mtls_exp:{id}");
            if state.cache.get_json(&cache_key).is_some() {
                continue;
            }
            state
                .cache
                .set_json(&cache_key, json!(true), Duration::from_secs(24 * 3600));
            let msg = format!(
                "Node '{name}' mTLS certificate expires at {}. Rotate it in Node Details -> mTLS.",
                crate::db::ts::format_iso(&exp)
            );
            notification_service::push(
                &state,
                NotificationType::Warning,
                "Node mTLS certificate expiring soon",
                &msg,
                true,
            )
            .await;
        }
    }
}

pub fn start(state: AppState) {
    // 1. Enforcement loop (every 60s)
    supervise(
        state.clone(),
        JobSpec {
            name: "enforcement",
            period: Duration::from_secs(60),
            max_cycle: Duration::from_secs(120),
            run: Arc::new(|st| {
                Box::pin(async move {
                    if let Err(e) = enforcement::enforce_all_clients(&st).await {
                        tracing::warn!(error = %e, "scheduled enforcement failed");
                    }
                })
            }),
        },
    );

    // 2. Node healthcheck loop (every 120s, concurrency 4, per-node hard timeout)
    supervise(
        state.clone(),
        JobSpec {
            name: "node_healthcheck",
            period: Duration::from_secs(120),
            max_cycle: Duration::from_secs(100),
            run: Arc::new(|st| Box::pin(node_healthcheck_cycle(st))),
        },
    );

    // 2b. Pull-mode nodes: status, traffic (collect/ack) and sessions over mTLS HTTPS (every 30s)
    supervise(
        state.clone(),
        JobSpec {
            name: "node_pull",
            period: Duration::from_secs(30),
            max_cycle: Duration::from_secs(120),
            run: Arc::new(|st| Box::pin(crate::services::node_pull::poll_cycle(st))),
        },
    );

    // 2c. Traffic flush (every 30s) and config outbox retry (every 15s), both under the watchdog
    supervise(
        state.clone(),
        JobSpec {
            name: "traffic_flush",
            period: Duration::from_secs(30),
            max_cycle: Duration::from_secs(120),
            run: Arc::new(|st| Box::pin(crate::services::traffic_batcher::flush_cycle(st))),
        },
    );
    supervise(
        state.clone(),
        JobSpec {
            name: "outbox",
            period: Duration::from_secs(15),
            max_cycle: Duration::from_secs(120),
            run: Arc::new(|st| Box::pin(crate::services::outbox::outbox_cycle(st))),
        },
    );

    // 3. Retention cleanup loop (every 24h)
    supervise(
        state.clone(),
        JobSpec {
            name: "retention",
            period: Duration::from_secs(86_400),
            max_cycle: Duration::from_secs(3_600),
            run: Arc::new(|st| {
                Box::pin(async move {
                    if let Err(e) = retention::cleanup_old_records(&st.db).await {
                        tracing::warn!(error = %e, "retention cleanup failed");
                    }
                })
            }),
        },
    );

    // 3b. Proactive disk & mTLS certificate expiry alerts (every 30m)
    supervise(
        state.clone(),
        JobSpec {
            name: "infra_alerts",
            period: Duration::from_secs(1_800),
            max_cycle: Duration::from_secs(60),
            run: Arc::new(|st| Box::pin(infra_alerts_cycle(st))),
        },
    );

    // 4. Scheduled backup loop (checks cron expression every 60s when enabled)
    if state.cfg.backup_enabled {
        let last_run_minute = Arc::new(std::sync::Mutex::new(String::new()));
        let last_checked_at = Arc::new(std::sync::Mutex::new(chrono::Utc::now() - chrono::Duration::seconds(60)));
        supervise(
            state,
            JobSpec {
                name: "backup_cron",
                period: Duration::from_secs(60),
                max_cycle: Duration::from_secs(60),
                run: Arc::new(move |st| {
                    let last_run_minute = last_run_minute.clone();
                    let last_checked_at = last_checked_at.clone();
                    Box::pin(async move {
                        let now = chrono::Utc::now();
                        let window_start = {
                            let Ok(mut last_chk) = last_checked_at.lock() else { return };
                            let prev = *last_chk;
                            *last_chk = now;
                            // Clamp window to at least 60s and at most 10m so ticks landing at :59.xxx never skip :00.000
                            let max_back = now - chrono::Duration::minutes(10);
                            let min_back = now - chrono::Duration::seconds(60);
                            if prev < max_back {
                                min_back
                            } else if prev > min_back {
                                min_back
                            } else {
                                prev - chrono::Duration::milliseconds(1)
                            }
                        };
                        let minute_key = now.format("%Y-%m-%d %H:%M").to_string();
                        {
                            let Ok(last) = last_run_minute.lock() else { return };
                            if *last == minute_key {
                                return;
                            }
                        }
                        if cron_matches_window(&st.cfg.backup_interval, window_start, now) {
                            if let Ok(mut last) = last_run_minute.lock() {
                                *last = minute_key;
                            }
                            // Detached so a cycle timeout / watchdog abort can never cancel it between
                            // setting `backup_running` and spawning the dump (flag would stay stuck).
                            tokio::spawn(async move {
                                if let Err(e) = backup::trigger_background_backup(st).await {
                                    tracing::warn!(error = %e, "scheduled backup not started");
                                }
                            });
                        }
                    })
                }),
            },
        );
    }
}

fn cron_matches(expr: &str, now: chrono::DateTime<chrono::Utc>) -> bool {
    let window_start = now - chrono::Duration::seconds(60);
    cron_matches_window(expr, window_start, now)
}

fn cron_matches_window(
    expr: &str,
    window_start: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    let normalized = if expr.split_whitespace().count() == 5 {
        format!("0 {expr}")
    } else {
        expr.to_string()
    };
    let Ok(schedule) = normalized.parse::<cron::Schedule>() else {
        return false;
    };
    schedule
        .after(&window_start)
        .next()
        .is_some_and(|next| next <= now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stuck_detection_uses_limit() {
        let limit = Duration::from_secs(100);
        assert!(!is_stuck(1_000, 1_100, limit));
        assert!(is_stuck(1_000, 1_101, limit));
        assert!(!is_stuck(2_000, 1_000, limit));
    }

    #[test]
    fn cron_every_minute_matches() {
        assert!(cron_matches("* * * * *", chrono::Utc::now()));
        assert!(!cron_matches("not a cron", chrono::Utc::now()));

        // Edge case: tick lands at :59.500; :00.000 of the current minute must still match!
        let tick_59 = chrono::DateTime::parse_from_rfc3339("2026-12-05T03:00:59.500Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert!(cron_matches("0 3 * * *", tick_59));
    }
}
