//! The IdP key of an SSO connection, and what an approval that changes it leaves behind
//! (enterprise SSO design, Phase B, commit B4; design §A.4).
//!
//! A link matches only under the connection's current key: `saml|<IdP entity id>|attr:<attribute>`
//! or `saml|<entity id>|nameid`, and `oidc|<issuer>|<client id>`. [`connection_idp_key`] is the one
//! derivation: the sign-in paths build their link keys through the same helpers, so a connection
//! and the links its own sign-ins write cannot disagree. An OIDC issuer is spelled one way in a
//! key ([`normalize_issuer`]: trimmed, trailing `/` stripped, as discovery does); the callback
//! used to key on the ID token's issuer and the configuration only trimmed the one typed in, so an
//! issuer configured with a trailing `/` never matched its own links (migration 075 rewrites the
//! stored keys).
//!
//! Approving a draft whose key differs from the live one writes an `sso_key_changes` row in the
//! approval's transaction. The old links stay in place and dormant. An owner may then carry the
//! links of chosen classes over to the new key, once, with an anchored `sso_links_carry` proof;
//! the rest prove again. The classes, by precedence, are `owner` (the `owner_id` or an Owner seat
//! here), `admin` (an Admin seat here), `privileged` (a privileged account anywhere else),
//! `migrated` and `other`.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use treato_auth_core::Claims;
use treato_common::{SamlConfig, SsoConfig};
use treato_storage::{LinkClass, LinkClassCounts, SsoKeyChange};
use uuid::Uuid;

use super::sso_approval::{require_owner, session_of};
use super::sso_flow::LinkKey;
use crate::error::ApiError;
use crate::AppState;

/// The proof purpose of carrying links over.
const PURPOSE: &str = "sso_links_carry";

/// An OIDC issuer as a key spells it: trimmed, trailing `/` stripped.
pub fn normalize_issuer(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_string()
}

/// How a SAML connection names people: `attr:<attribute>` when an id attribute is mapped, else
/// `nameid`.
pub fn saml_how(config: &SamlConfig) -> String {
    match config
        .attribute_mapping
        .id
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty())
    {
        Some(attribute) => format!("attr:{attribute}"),
        None => "nameid".to_string(),
    }
}

/// The key of a SAML connection. `None` when a part holds `|`: such a connection cannot sign
/// anyone in.
pub fn saml_idp_key(config: &SamlConfig) -> Option<String> {
    LinkKey::idp_key("saml", &config.idp_entity_id, &saml_how(config))
}

/// The key of an OIDC connection (`issuer` normalised). `None` when a part holds `|`.
pub fn oidc_idp_key(issuer: &str, client_id: &str) -> Option<String> {
    LinkKey::idp_key("oidc", &normalize_issuer(issuer), client_id)
}

/// The one derivation of a connection's IdP key.
pub fn connection_idp_key(config: &SsoConfig) -> Option<String> {
    match config {
        SsoConfig::Saml(c) => saml_idp_key(c),
        SsoConfig::Oidc(c) => oidc_idp_key(&c.issuer, &c.client_id),
    }
}

/// The key change an approval of `new` over the live connection `live` makes: `(old, new)` keys
/// when both exist and differ. No live connection (a first connection, or a reconnect after a
/// removal) has no key to differ from.
pub fn key_change(live: Option<&SsoConfig>, new: &SsoConfig) -> Option<(String, String)> {
    let old = connection_idp_key(live?)?;
    let new = connection_idp_key(new)?;
    (old != new).then_some((old, new))
}

/// What `GET .../sso/status` says about the latest key change: the counts of the links that stay
/// dormant under the old key while it is open, and what was done once it is closed.
pub async fn status_body(state: &AppState, org_id: Uuid) -> Result<Option<Value>, ApiError> {
    let Some(change) = state.storage.sso_key_changes().latest(org_id).await? else {
        return Ok(None);
    };
    let open = change.is_open();
    let counts = if open {
        Some(
            state
                .storage
                .sso_links()
                .counts_by_class(org_id, &change.old_idp_key)
                .await?,
        )
    } else {
        None
    };
    Ok(Some(json!({
        "version": change.version,
        "approved_at": change.approved_at,
        "open": open,
        "counts": counts.map(counts_body),
        "carried_at": change.carried_at.filter(|_| change.carried_classes().is_some()),
        "closed": change.closed_reason(),
    })))
}

fn counts_body(counts: LinkClassCounts) -> Value {
    json!({
        "owner": counts.owner,
        "admin": counts.admin,
        "privileged": counts.privileged,
        "migrated": counts.migrated,
        "other": counts.other,
    })
}

#[derive(Debug, Deserialize)]
pub struct CarryOverRequest {
    pub classes: Vec<String>,
}

/// `POST /organizations/:org_id/sso/key-change/carry-over {classes}` (owner or platform admin,
/// `X-Treato-Step-Up` `sso_links_carry`): copy the links of the chosen classes from the old key to
/// the new one (`linked_via = 'carried'`, conflicts skipped), once. `200 {copied: {...}}`.
///
/// `400 invalid_classes`; `403 owner_required`; `404 no_key_change`; `409 already_carried` (a
/// carry-over was done), `409 key_change_closed` (superseded by a later change, or the connection
/// was removed); `403 step_up_required`. A refusal spends no proof.
pub async fn carry_over(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Json(req): Json<CarryOverRequest>,
) -> Result<Json<Value>, ApiError> {
    crate::sso_binding::refuse_current_if_bound()?;
    let org = state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or_else(|| ApiError::not_found("organization_not_found", "Organization not found"))?;
    let actor = require_owner(&state, user_id, &org).await?;
    let session_id = session_of(&claims)?;
    let mut classes: Vec<LinkClass> = Vec::new();
    for raw in &req.classes {
        let class = LinkClass::parse(raw).ok_or_else(invalid_classes)?;
        if !classes.contains(&class) {
            classes.push(class);
        }
    }
    if classes.is_empty() {
        return Err(invalid_classes());
    }
    let store = state.storage.sso_key_changes();
    let change = store.latest(org_id).await?.ok_or_else(|| {
        ApiError::not_found("no_key_change", "There is no change of identity provider")
    })?;
    refuse_closed(&change)?;

    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state, &mut tx, &headers, user_id, session_id, PURPOSE, org_id,
    )
    .await?;
    // The claim is the once: two requests race on one open row and one wins.
    let Some(claimed) = store.claim_open_in(&mut tx, org_id, actor.id()).await? else {
        return Err(already_carried());
    };
    let copied = state
        .storage
        .sso_links()
        .carry_over_in(
            &mut tx,
            org_id,
            &claimed.old_idp_key,
            &claimed.new_idp_key,
            &classes,
        )
        .await?;
    store
        .set_carried_in(
            &mut tx,
            claimed.id,
            &json!({
                "classes": classes.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
                "copied": counts_body(copied),
            }),
        )
        .await?;
    tx.commit().await.map_err(ApiError::internal_from)?;

    super::security_alert::raise(
        &state,
        &headers,
        super::security_alert::Alert {
            kind: super::security_alert::AlertKind::LinksCarried,
            scope: super::security_alert::Scope::Org(&org),
            user_id: Some(user_id),
            method: spent.method.as_deref(),
            email: true,
            extra: Some(json!({
                "classes": classes.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
                "copied": copied.total(),
            })),
            actor: None,
        },
    )
    .await;
    Ok(Json(json!({ "copied": counts_body(copied) })))
}

fn invalid_classes() -> ApiError {
    ApiError::coded(
        StatusCode::BAD_REQUEST,
        "invalid_classes",
        "Name at least one of owner, admin, privileged, migrated, other",
    )
}

fn already_carried() -> ApiError {
    ApiError::coded(
        StatusCode::CONFLICT,
        "already_carried",
        "The links of this change were already carried over",
    )
}

/// `409` for a change that is not open: carried already, or closed by a later change or by the
/// removal of the connection.
fn refuse_closed(change: &SsoKeyChange) -> Result<(), ApiError> {
    if change.is_open() {
        return Ok(());
    }
    Err(if change.carried_classes().is_some() {
        already_carried()
    } else {
        ApiError::coded(
            StatusCode::CONFLICT,
            "key_change_closed",
            "This change was superseded or the connection was removed; its links can no longer be carried over",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use treato_common::{NameIdFormat, OidcClaimMapping, OidcConfig, SamlAttributeMapping};

    fn oidc(issuer: &str, client: &str) -> SsoConfig {
        SsoConfig::Oidc(OidcConfig {
            issuer: issuer.into(),
            client_id: client.into(),
            client_secret: "s".into(),
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: vec!["openid".into()],
            claim_mapping: OidcClaimMapping::default(),
            idp_enforces_mfa: false,
        })
    }

    fn saml(entity: &str, id_attribute: Option<&str>) -> SsoConfig {
        SsoConfig::Saml(SamlConfig {
            entity_id: "https://id.example.test/sso/saml/acme/metadata".into(),
            idp_entity_id: entity.into(),
            idp_sso_url: "https://idp.example.test/sso".into(),
            idp_slo_url: None,
            idp_certificate: String::new(),
            name_id_format: NameIdFormat::EmailAddress,
            attribute_mapping: SamlAttributeMapping {
                id: id_attribute.map(String::from),
                ..SamlAttributeMapping::default()
            },
            sign_requests: false,
            want_assertions_signed: true,
            idp_certificates: Vec::new(),
            metadata_url: None,
            allow_idp_initiated: false,
            idp_initiated_client_id: None,
            metadata_fetched_at: None,
            idp_enforces_mfa: false,
            mfa_context_classes: Vec::new(),
        })
    }

    #[test]
    fn an_issuer_is_spelled_one_way() {
        for raw in [
            "https://idp.example.test",
            "https://idp.example.test/",
            "  https://idp.example.test/  ",
            "https://idp.example.test//",
        ] {
            assert_eq!(normalize_issuer(raw), "https://idp.example.test", "{raw:?}");
        }
        assert_eq!(
            normalize_issuer("https://idp.example.test/tenant/"),
            "https://idp.example.test/tenant"
        );
    }

    #[test]
    fn the_key_of_a_connection_is_derived_one_way() {
        assert_eq!(
            connection_idp_key(&oidc("https://idp.example.test/", "c1")).as_deref(),
            Some("oidc|https://idp.example.test|c1")
        );
        assert_eq!(
            connection_idp_key(&oidc("https://idp.example.test", "c1")),
            connection_idp_key(&oidc("https://idp.example.test/", "c1"))
        );
        assert_eq!(
            connection_idp_key(&saml("https://idp.example.test/entity", None)).as_deref(),
            Some("saml|https://idp.example.test/entity|nameid")
        );
        assert_eq!(
            connection_idp_key(&saml(
                "https://idp.example.test/entity",
                Some(" employeeId ")
            ))
            .as_deref(),
            Some("saml|https://idp.example.test/entity|attr:employeeId")
        );
        // A part with the separator makes no key.
        assert_eq!(
            connection_idp_key(&oidc("https://idp.example.test", "a|b")),
            None
        );
    }

    #[test]
    fn only_a_different_key_over_a_live_connection_is_a_key_change() {
        let live = oidc("https://idp.example.test", "c1");
        // The same IdP and client, however the issuer is written: none.
        assert_eq!(
            key_change(Some(&live), &oidc("https://idp.example.test/", "c1")),
            None
        );
        // Another client, another issuer, another protocol: a change.
        for new in [
            oidc("https://idp.example.test", "c2"),
            oidc("https://other.example.test", "c1"),
            saml("https://idp.example.test/entity", None),
        ] {
            let (old, new_key) = key_change(Some(&live), &new).unwrap();
            assert_eq!(old, "oidc|https://idp.example.test|c1");
            assert_ne!(old, new_key);
        }
        // No live connection: nothing to differ from.
        assert_eq!(key_change(None, &live), None);
    }
}
