use crate::db::enums::{BackupStatus, BackupType, NotificationType};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use tokio::process::Command;

type HmacSha256 = Hmac<Sha256>;

const TELEGRAM_MAX_DOCUMENT_BYTES: u64 = 50 * 1024 * 1024;

struct BackupRunningGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for BackupRunningGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Triggers a database backup in the background (scheduled default: local + all configured remote targets).
pub async fn trigger_background_backup(state: AppState) -> AppResult<String> {
    trigger_background_backup_with_dest(state, None).await
}

/// Triggers a background database backup targeting `local`, `telegram`, `s3`, or `all`.
pub async fn trigger_background_backup_with_dest(
    state: AppState,
    requested_dest: Option<&str>,
) -> AppResult<String> {
    if state
        .backup_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(AppError::conflict("Backup already running"));
    }
    let running_guard = BackupRunningGuard(state.backup_running.clone());

    let dest_mode = requested_dest
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all")
        .to_ascii_lowercase();

    let log_id = crate::db::new_id();
    let now = crate::db::now();
    sqlx::query(
        r#"INSERT INTO "BackupLog" (id, type, status, destination, "createdAt")
           VALUES ($1, $2, $3, $4, $5)"#,
    )
    .bind(&log_id)
    .bind(BackupType::Database)
    .bind(BackupStatus::InProgress)
    .bind(if dest_mode == "all" { "local" } else { dest_mode.as_str() })
    .bind(now)
    .execute(&state.db)
    .await?;

    let lid = log_id.clone();
    tokio::spawn(async move {
        let _guard = running_guard;
        let res = run_pg_dump(&state).await;
        match res {
            Ok((path, size)) => {
                let mut completed_dests = vec!["local"];
                let mut upload_errors: Vec<String> = Vec::new();

                let want_tg = matches!(dest_mode.as_str(), "all" | "telegram")
                    && state.cfg.backup_telegram_token.is_some()
                    && state.cfg.backup_telegram_chat_id.is_some();
                if want_tg {
                    match upload_backup_telegram(&state, &path, size).await {
                        Ok(()) => completed_dests.push("telegram"),
                        Err(err) => {
                            tracing::warn!(error = %err, "Telegram backup upload failed");
                            upload_errors.push(format!("telegram: {err}"));
                        }
                    }
                }

                let want_s3 = matches!(dest_mode.as_str(), "all" | "s3")
                    && state.cfg.backup_s3_bucket.is_some()
                    && state.cfg.backup_s3_access_key.is_some()
                    && state.cfg.backup_s3_secret_key.is_some();
                if want_s3 {
                    match upload_backup_s3(&state, &path).await {
                        Ok(()) => completed_dests.push("s3"),
                        Err(err) => {
                            tracing::warn!(error = %err, "S3 backup upload failed");
                            upload_errors.push(format!("s3: {err}"));
                        }
                    }
                }

                let dest_label = completed_dests.join("+");
                let err_col = (!upload_errors.is_empty()).then(|| upload_errors.join("; "));
                if let Some(ref warn_msg) = err_col {
                    crate::services::notification_service::push(
                        &state,
                        NotificationType::Warning,
                        "Remote backup upload partially failed",
                        warn_msg,
                        false,
                    )
                    .await;
                }

                let _ = sqlx::query(
                    r#"UPDATE "BackupLog"
                       SET status = $2, destination = $3, "filePath" = $4, "fileSize" = $5, error = $6
                       WHERE id = $1"#,
                )
                .bind(&lid)
                .bind(BackupStatus::Success)
                .bind(&dest_label)
                .bind(path.to_string_lossy().to_string())
                .bind(i64::try_from(size).unwrap_or(0))
                .bind(err_col.clone())
                .execute(&state.db)
                .await;
                crate::services::webhook::emit(
                    &state,
                    "system",
                    "backup.completed",
                    serde_json::json!({
                        "backupId": lid,
                        "destination": dest_label,
                        "sizeBytes": size,
                        "error": err_col,
                    }),
                );
                let _ = prune_old_backups(&state).await;
            }
            Err(err) => {
                tracing::error!(error = %err, "Database backup failed");
                crate::services::notification_service::push(
                    &state,
                    NotificationType::Error,
                    "Database backup failed",
                    &format!("Scheduled database backup failed: {err}"),
                    true,
                )
                .await;
                crate::services::webhook::emit(
                    &state,
                    "system",
                    "backup.failed",
                    serde_json::json!({
                        "backupId": lid,
                        "error": err.to_string(),
                    }),
                );
                let _ = sqlx::query(
                    r#"UPDATE "BackupLog" SET status = $2, error = $3 WHERE id = $1"#,
                )
                .bind(&lid)
                .bind(BackupStatus::Failed)
                .bind("Database backup failed; inspect server installation and database availability")
                .execute(&state.db)
                .await;
            }
        }
    });

    Ok(log_id)
}

async fn run_pg_dump(state: &AppState) -> AppResult<(PathBuf, u64)> {
    tokio::fs::create_dir_all(&state.cfg.backup_dir)
        .await
        .map_err(|e| AppError::internal(format!("Cannot create backup dir: {e}")))?;

    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let raw_sql_path = state
        .cfg
        .backup_dir
        .join(format!("proxpanel-{stamp}-{}.sql", &crate::db::new_id()[..8]));

    let parsed = url::Url::parse(&state.cfg.database_url)
        .map_err(|e| AppError::internal(format!("Invalid DATABASE_URL: {e}")))?;

    let mut cmd = Command::new(&state.cfg.pg_dump_bin);
    cmd.kill_on_drop(true)
        .arg("--no-password")
        .arg("--file")
        .arg(&raw_sql_path);

    if let Some(host) = parsed.host_str() {
        cmd.env("PGHOST", host);
    }
    if let Some(port) = parsed.port() {
        cmd.env("PGPORT", port.to_string());
    }
    if !parsed.username().is_empty() {
        cmd.env("PGUSER", parsed.username());
    }
    if let Some(pw) = parsed.password() {
        let dec = percent_encoding::percent_decode_str(pw)
            .decode_utf8()
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| pw.to_string());
        cmd.env("PGPASSWORD", dec);
    }
    let db_name = parsed.path().trim_start_matches('/');
    if !db_name.is_empty() {
        cmd.env("PGDATABASE", db_name);
    }

    let output = match tokio::time::timeout(std::time::Duration::from_secs(300), cmd.output()).await
    {
        Ok(res) => res.map_err(|e| AppError::internal(format!("pg_dump spawn failed: {e}")))?,
        Err(_) => {
            let _ = tokio::fs::remove_file(&raw_sql_path).await;
            return Err(AppError::internal("pg_dump timed out"));
        }
    };

    if !output.status.success() {
        let stderr_raw = String::from_utf8_lossy(&output.stderr);
        let stderr_snip: String = stderr_raw.trim().chars().take(512).collect();
        if !stderr_snip.is_empty() {
            tracing::error!(stderr = %stderr_snip, "pg_dump failed");
        }
        let _ = tokio::fs::remove_file(&raw_sql_path).await;
        return Err(AppError::internal("pg_dump exited with non-zero status"));
    }

    // Compress to .sql.gz via gzip -9 (falls back cleanly to .sql if gzip is missing).
    let gz_path = PathBuf::from(format!("{}.gz", raw_sql_path.display()));
    let final_path = match tokio::time::timeout(
        std::time::Duration::from_secs(120),
        Command::new("gzip")
            .kill_on_drop(true)
            .args(["-f", "-9"])
            .arg(&raw_sql_path)
            .output(),
    )
    .await
    {
        Ok(Ok(out)) if out.status.success() && tokio::fs::try_exists(&gz_path).await.unwrap_or(false) => {
            gz_path
        }
        _ => {
            let _ = tokio::fs::remove_file(&gz_path).await;
            raw_sql_path
        }
    };

    let meta = tokio::fs::metadata(&final_path)
        .await
        .map_err(|e| AppError::internal(format!("stat backup failed: {e}")))?;
    Ok((final_path, meta.len()))
}

async fn upload_backup_telegram(state: &AppState, path: &Path, size_bytes: u64) -> Result<(), String> {
    if size_bytes > TELEGRAM_MAX_DOCUMENT_BYTES {
        return Err(format!(
            "backup size ({size_bytes} bytes) exceeds Telegram 50 MiB document limit"
        ));
    }
    let token = state
        .cfg
        .backup_telegram_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "BACKUP_TELEGRAM_TOKEN is not configured".to_string())?;
    let chat_id = state
        .cfg
        .backup_telegram_chat_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "BACKUP_TELEGRAM_CHAT_ID is not configured".to_string())?;

    let bytes = tokio::fs::read(path)
        .await
        .map_err(|e| format!("failed to read backup file: {e}"))?;
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.sql.gz")
        .to_string();

    let file_part = reqwest::multipart::Part::bytes(bytes)
        .file_name(filename.clone())
        .mime_str("application/gzip")
        .map_err(|e| format!("invalid mime: {e}"))?;
    let form = reqwest::multipart::Form::new()
        .text("chat_id", chat_id.to_string())
        .text(
            "caption",
            format!("ProxyPanel DB backup: {filename} ({size_bytes} bytes)"),
        )
        .part("document", file_part);

    let url = format!("https://api.telegram.org/bot{token}/sendDocument");
    let resp = state
        .http_client
        .post(url)
        .timeout(std::time::Duration::from_secs(120))
        .multipart(form)
        .send()
        .await
        .map_err(|e| format!("Telegram sendDocument failed: {}", e.without_url()))?;
    if !resp.status().is_success() {
        return Err(format!("Telegram API returned HTTP {}", resp.status()));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid Telegram response JSON: {e}"))?;
    if body.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        let desc = body
            .get("description")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown Telegram API error");
        return Err(desc.to_string());
    }
    Ok(())
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts arbitrary key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub(crate) fn build_s3_put_authorization(
    access_key: &str,
    secret_key: &str,
    region: &str,
    host: &str,
    canonical_uri: &str,
    amz_date: &str,
    payload_sha256: &str,
) -> String {
    let date_stamp = &amz_date[..8];
    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex_bytes(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256_raw(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256_raw(&k_date, region.as_bytes());
    let k_service = hmac_sha256_raw(&k_region, b"s3");
    let k_signing = hmac_sha256_raw(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256_raw(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

async fn upload_backup_s3(state: &AppState, path: &Path) -> Result<(), String> {
    let bucket = state
        .cfg
        .backup_s3_bucket
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "BACKUP_S3_BUCKET is not configured".to_string())?;
    let access_key = state
        .cfg
        .backup_s3_access_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "BACKUP_S3_ACCESS_KEY is not configured".to_string())?;
    let secret_key = state
        .cfg
        .backup_s3_secret_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "BACKUP_S3_SECRET_KEY is not configured".to_string())?;
    let region = state
        .cfg
        .backup_s3_region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("us-east-1");

    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.sql.gz");
    let object_key = format!("mypanel3-backups/{filename}");

    let target_url = if let Some(ep) = state
        .cfg
        .backup_s3_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let base = ep.trim_end_matches('/');
        format!("{base}/{bucket}/{object_key}")
    } else {
        format!("https://{bucket}.s3.{region}.amazonaws.com/{object_key}")
    };

    let parsed = url::Url::parse(&target_url)
        .map_err(|e| format!("Invalid S3 URL '{target_url}': {e}"))?;
    let host = match (parsed.host_str(), parsed.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_string(),
        (None, _) => return Err("S3 URL missing host".to_string()),
    };
    let canonical_uri = parsed.path().to_string();

    let bytes = tokio::fs::read(path)
        .await
        .map_err(|e| format!("failed to read backup file: {e}"))?;
    let payload_sha = sha256_hex_bytes(&bytes);
    let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let auth = build_s3_put_authorization(
        access_key,
        secret_key,
        region,
        &host,
        &canonical_uri,
        &amz_date,
        &payload_sha,
    );

    let resp = state
        .http_client
        .put(parsed)
        .timeout(std::time::Duration::from_secs(180))
        .header("host", host)
        .header("x-amz-date", amz_date)
        .header("x-amz-content-sha256", payload_sha)
        .header("authorization", auth)
        .header("content-type", "application/gzip")
        .body(bytes)
        .send()
        .await
        .map_err(|e| format!("S3 PUT failed: {e}"))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let snippet = resp.text().await.unwrap_or_default();
        let short: String = snippet.chars().take(200).collect();
        return Err(format!("S3 PUT returned HTTP {code}: {short}"));
    }
    Ok(())
}

async fn prune_old_backups(state: &AppState) -> AppResult<()> {
    let keep = i64::from(state.cfg.backup_retention.max(1));
    let rows = sqlx::query(
        r#"SELECT id, "filePath" FROM "BackupLog"
           WHERE status = 'SUCCESS' AND "filePath" IS NOT NULL
           ORDER BY "createdAt" DESC
           OFFSET $1"#,
    )
    .bind(keep)
    .fetch_all(&state.db)
    .await?;

    for row in rows {
        let id: String = row.try_get("id")?;
        if let Ok(Some(fp)) = row.try_get::<Option<String>, _>("filePath") {
            let _ = tokio::fs::remove_file(&fp).await;
        }
        let _ = sqlx::query(r#"DELETE FROM "BackupLog" WHERE id = $1"#)
            .bind(id)
            .execute(&state.db)
            .await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_sigv4_signature_is_deterministic_and_builds_valid_auth_header() {
        let auth = build_s3_put_authorization(
            "TESTACCESSKEYEXAMPLE",
            "test-secret-access-key-for-sigv4-unit-test",
            "us-east-1",
            "my-bucket.s3.us-east-1.amazonaws.com",
            "/mypanel3-backups/test.sql.gz",
            "20261130T050000Z",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        );
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=TESTACCESSKEYEXAMPLE/20261130/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));
        let sig = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
