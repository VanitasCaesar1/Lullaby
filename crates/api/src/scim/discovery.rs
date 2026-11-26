//! Discovery (RFC 7644 §4): `ServiceProviderConfig`, `ResourceTypes` and `Schemas`, with the
//! by-id reads `scim2-tester` checks, plus the answers for what is not implemented or not there.
//!
//! What this server says it supports is what it does: PATCH yes, bulk no, filter yes (200 at
//! most), sort no, ETag no, change password no. The models and the embedded schemas come from
//! `scim_v2`; only the `meta.location` links are ours.

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use scim_v2::models::resource_types::{get_resource_types, ResourceType};
use scim_v2::models::scim_schema::get_schemas;
use scim_v2::models::service_provider_config::{
    AuthenticationScheme, Bulk, Filter, ServiceProviderConfig, Supported,
};
use scim_v2::schema_urns;
use serde_json::{json, Value};
use uuid::Uuid;

use super::errors::{scim_json, ScimError};
use super::middleware::ScimContext;
use crate::AppState;

/// The most a list answer returns (`count` above this is clamped).
pub const MAX_RESULTS: i64 = 200;

/// `https://<issuer>/scim/v2/<directory_id>`: the base URL an IdP is given.
pub fn base_url(state: &AppState, directory_id: Uuid) -> String {
    format!(
        "{}/scim/v2/{directory_id}",
        state.config.jwt.issuer.trim_end_matches('/')
    )
}

fn located(mut value: Value, location: String) -> Value {
    if let Some(meta) = value.get_mut("meta").and_then(Value::as_object_mut) {
        meta.insert("location".to_string(), Value::String(location));
    }
    value
}

fn service_provider_config(state: &AppState, directory_id: Uuid) -> Value {
    let config = ServiceProviderConfig {
        schemas: vec![schema_urns::SERVICE_PROVIDER_CONFIG.to_string()],
        documentation_uri: None,
        patch: Supported { supported: true },
        bulk: Bulk {
            supported: false,
            max_operations: 0,
            max_payload_size: 0,
        },
        filter: Filter {
            supported: true,
            max_results: MAX_RESULTS,
        },
        change_password: Supported { supported: false },
        sort: Supported { supported: false },
        etag: Supported { supported: false },
        authentication_schemes: vec![AuthenticationScheme {
            name: "Directory token".to_string(),
            r#type: Some("oauthbearertoken".to_string()),
            description: "A directory token (lscim_...) sent as Authorization: Bearer.".to_string(),
            spec_uri: Some("https://www.rfc-editor.org/info/rfc6750".to_string()),
            documentation_uri: None,
            primary: Some(true),
        }],
        meta: None,
    };
    let mut value = serde_json::to_value(config).unwrap_or(Value::Null);
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "meta".to_string(),
            json!({
                "resourceType": "ServiceProviderConfig",
                "location": format!("{}/ServiceProviderConfig", base_url(state, directory_id)),
            }),
        );
    }
    value
}

fn resource_type_list(state: &AppState, directory_id: Uuid) -> Vec<Value> {
    let base = base_url(state, directory_id);
    let types: Vec<ResourceType> =
        get_resource_types(vec!["user", "group", "enterprise_user"]).unwrap_or_default();
    types
        .into_iter()
        .filter_map(|t| serde_json::to_value(t).ok())
        .map(|mut v| {
            // The enterprise extension is accepted and stored, never required.
            if let Some(ext) = v
                .get_mut("schemaExtensions")
                .and_then(Value::as_array_mut)
                .and_then(|a| a.first_mut())
                .and_then(Value::as_object_mut)
            {
                ext.insert("required".to_string(), Value::Bool(false));
            }
            let id = v
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            located(v, format!("{base}/ResourceTypes/{id}"))
        })
        .collect()
}

fn schema_list(state: &AppState, directory_id: Uuid) -> Vec<Value> {
    let base = base_url(state, directory_id);
    get_schemas(vec!["user", "enterprise_user", "group"])
        .unwrap_or_default()
        .into_iter()
        .filter_map(|s| serde_json::to_value(s).ok())
        .map(|mut v| {
            let id = v
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if let Some(obj) = v.as_object_mut() {
                obj.insert("schemas".to_string(), json!([schema_urns::SCHEMA]));
                // RFC 7643 section 4.2 says a group's displayName is required; the published
                // definition says otherwise. This server refuses a group without one, so it says so.
                if id == schema_urns::GROUP {
                    if let Some(Value::Array(attrs)) = obj.get_mut("attributes") {
                        for a in attrs.iter_mut() {
                            if a.get("name").and_then(Value::as_str) == Some("displayName") {
                                a["required"] = Value::Bool(true);
                            }
                        }
                    }
                }
            }
            located(v, format!("{base}/Schemas/{id}"))
        })
        .collect()
}

fn list_response(items: Vec<Value>) -> Value {
    json!({
        "schemas": [schema_urns::LIST_RESPONSE],
        "totalResults": items.len(),
        "startIndex": 1,
        "itemsPerPage": items.len(),
        "Resources": items,
    })
}

pub async fn get_service_provider_config(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
) -> Response {
    scim_json(
        StatusCode::OK,
        &service_provider_config(&state, ctx.directory_id),
    )
}

pub async fn list_resource_types(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
) -> Response {
    scim_json(
        StatusCode::OK,
        &list_response(resource_type_list(&state, ctx.directory_id)),
    )
}

pub async fn get_resource_type(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Path((_, id)): Path<(Uuid, String)>,
) -> Response {
    resource_type_list(&state, ctx.directory_id)
        .into_iter()
        .find(|v| v.get("id").and_then(Value::as_str) == Some(id.as_str()))
        .map(|v| scim_json(StatusCode::OK, &v))
        .unwrap_or_else(|| ScimError::not_found("No such resource type.").into_response())
}

pub async fn list_schemas(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
) -> Response {
    scim_json(
        StatusCode::OK,
        &list_response(schema_list(&state, ctx.directory_id)),
    )
}

pub async fn get_schema(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Path((_, id)): Path<(Uuid, String)>,
) -> Response {
    schema_list(&state, ctx.directory_id)
        .into_iter()
        .find(|v| v.get("id").and_then(Value::as_str) == Some(id.as_str()))
        .map(|v| scim_json(StatusCode::OK, &v))
        .unwrap_or_else(|| ScimError::not_found("No such schema.").into_response())
}

/// `/Me`, `/Bulk` and `/.search`: RFC 7644 §3.11 lets a provider leave them out.
pub async fn not_implemented() -> Response {
    ScimError::not_implemented().into_response()
}

/// Anything else under a directory.
pub async fn not_found() -> Response {
    ScimError::not_found("Not found.").into_response()
}
