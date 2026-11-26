use axum::Json;
use lullaby_common::{all_scopes, ScopeDefinition};

/// GET /scopes - List all available OAuth scopes
pub async fn list_scopes() -> Json<Vec<ScopeDefinition>> {
    Json(all_scopes())
}
