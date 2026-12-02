//! Audit log export — CSV/JSON download for admins.

use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Extension,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::ApiError;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct AuditExportParams {
    /// "csv" or "json" (default: json)
    #[serde(default = "default_format")]
    pub format: String,
    /// Max entries (default: 1000, max: 10000)
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_format() -> String {
    "json".to_string()
}
fn default_limit() -> usize {
    1000
}

/// GET /admin/audit/export — Export audit logs as CSV or JSON
pub async fn export_audit_logs(
    State(state): State<AppState>,
    Extension(_user_id): Extension<Uuid>,
    Query(params): Query<AuditExportParams>,
) -> Result<Response, ApiError> {
    let limit = params.limit.min(10000);

    let logs = state.storage.audit().list(limit).await?;

    match params.format.as_str() {
        "csv" => {
            let mut csv = String::from("timestamp,user_id,action,ip_address,user_agent,details\n");
            for log in &logs {
                let details = log.details.as_deref().unwrap_or("");
                csv.push_str(&format!(
                    "{},{},{:?},{},{},{}\n",
                    log.timestamp.to_rfc3339(),
                    log.user_id,
                    log.action,
                    csv_escape(&log.ip_address),
                    csv_escape(&log.user_agent),
                    csv_escape(details),
                ));
            }

            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"audit_logs.csv\"",
                    ),
                ],
                csv,
            )
                .into_response())
        }
        _ => {
            let json = serde_json::json!({
                "audit_logs": logs,
                "count": logs.len(),
                "exported_at": chrono::Utc::now().to_rfc3339(),
            });

            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"audit_logs.json\"",
                    ),
                ],
                serde_json::to_string_pretty(&json).unwrap_or_default(),
            )
                .into_response())
        }
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        http::{Method, StatusCode},
        routing::get,
        Extension, Router,
    };
    use lullaby_common::config::DatabaseConfig;
    use lullaby_storage::Storage;
    use uuid::Uuid;

    use super::export_audit_logs;
    use crate::test_support::{request, test_state, TestResponse};

    /// Storage pointed at a closed port: every query fails with a driver error
    /// that names the host, user and database.
    fn unreachable_storage() -> Arc<Storage> {
        let lazy = DatabaseConfig {
            max_connections: 1,
            acquire_timeout_secs: 2,
            ..Default::default()
        };
        Arc::new(
            Storage::connect_lazy(
                "postgres://lullaby:s3cret@127.0.0.1:1/lullaby_test_none",
                &lazy,
            )
            .expect("lazy storage"),
        )
    }

    fn assert_redacted(res: &TestResponse) {
        assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(res.content_type().starts_with("application/json"));
        assert_eq!(
            res.json(),
            serde_json::json!({ "error": "internal_error", "message": "Internal error" })
        );
        let text = res.text().to_lowercase();
        for leak in [
            "sql",
            "database",
            "connect",
            "127.0.0.1",
            "s3cret",
            "lullaby_test",
        ] {
            assert!(!text.contains(leak), "body leaked {leak:?}: {text}");
        }
    }

    #[tokio::test]
    async fn storage_failure_is_a_redacted_500() {
        let mut state = test_state().await;
        state.storage = unreachable_storage();
        let app = Router::new()
            .route("/admin/audit/export", get(export_audit_logs))
            .layer(Extension(Uuid::new_v4()))
            .with_state(state);

        for uri in ["/admin/audit/export", "/admin/audit/export?format=csv"] {
            let res = request(&app, Method::GET, uri).await;
            assert_redacted(&res);
        }
    }
}
