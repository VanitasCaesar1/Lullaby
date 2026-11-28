//! Email and SMS settings in the console (`/admin/messaging`). All under `/admin`
//! (`admin_middleware`, the browser session), console Admin role.
//!
//! - `GET    /admin/messaging`: each channel's provider in use and where it comes from (saved in
//!   the console, or the environment), its non-secret fields, which secrets are set (a key's or a
//!   token's last four characters, never a value), what the environment would give, the last
//!   delivery outcome, and every message Lullaby sends.
//! - `PUT    /admin/messaging/:channel` `{provider, settings, secrets?}`: save the channel's
//!   provider; it takes effect at once on this instance and within ten seconds on the others. A
//!   secret not sent is kept when the provider and its destination (SMTP host, port and user,
//!   webhook URL, Twilio account, Message Central customer) are unchanged; otherwise it must be
//!   typed again, so a saved key never goes to an address it was not given for. Step-up
//!   (`console_messaging_change`): whoever sets the provider receives every sign-in code.
//! - `DELETE /admin/messaging/:channel`: forget the saved provider; the channel runs from the
//!   environment again. Step-up.
//! - `POST   /admin/messaging/:channel/test` `{to}`: send a fixed test message through the provider
//!   in use to an address or E.164 number the administrator types; five an hour per administrator.
//!
//! The `log` providers are refused on the production deployment, as the config check refuses them.
//! Audit: `Messaging.Provider.Saved` (channel, provider, changed field names, changed secret
//! names), `Messaging.Provider.Removed`, `Messaging.Test.Sent` (channel, provider, outcome);
//! never an address, a number or a secret.

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::HeaderMap,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::email::is_plain_address;
use lullaby_common::messaging::{
    check_email, check_sms, email_config, email_destination, email_env_secrets, email_secrets,
    email_settings_of, normalize_email, normalize_sms, secret_hint, sms_config, sms_destination,
    sms_env_secrets, sms_secrets, sms_settings_of, Channel, EmailSettings, FieldProblem,
    MessageKind, SecretSpec, Secrets, SmsSettings, Source, MESSAGE_KINDS, SLOT_DEFAULT,
};
use lullaby_common::sms::is_e164;
use lullaby_common::{EmailProviderKind, SmsProviderKind};
use lullaby_storage::messaging::{SaveProvider, StoredProvider};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::console_audit;
use crate::error::{ApiError, ErrorCode};
use crate::messaging_settings;
use crate::AppState;

/// Test sends allowed per administrator per window.
const TESTS_PER_WINDOW: u32 = 5;
const TEST_WINDOW_SECS: u64 = 3600;
/// How long a test send may take.
const TEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

fn invalid(code: ErrorCode, message: impl Into<String>) -> ApiError {
    ApiError::from_code(code, message)
}

fn parse_channel(raw: &str) -> Result<Channel, ApiError> {
    Channel::parse(raw).ok_or_else(|| {
        ApiError::from_code(ErrorCode::UnknownChannel, "The channel is email or sms")
    })
}

fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    body.map(|Json(b)| b)
        .map_err(|_| invalid(ErrorCode::InvalidRequest, "The request body is not valid"))
}

// ---- views ----

/// One secret as the console sees it.
#[derive(Debug, Serialize)]
pub struct SecretView {
    pub name: &'static str,
    pub label: &'static str,
    pub set: bool,
    /// The last four characters of a key or token; never of a password.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_at: Option<String>,
}

/// A provider the console can choose.
#[derive(Debug, Serialize)]
pub struct ProviderOption {
    pub id: &'static str,
    pub secrets: &'static [SecretSpec],
    /// False for `log` on the production deployment.
    pub allowed: bool,
}

#[derive(Debug, Serialize)]
pub struct EnvironmentView {
    pub provider: Option<&'static str>,
    pub settings: Value,
    pub secrets: Vec<EnvSecret>,
}

#[derive(Debug, Serialize)]
pub struct EnvSecret {
    pub name: &'static str,
    pub set: bool,
}

#[derive(Debug, Serialize)]
pub struct SavedView {
    pub provider: String,
    pub settings: Value,
    pub secrets: Vec<SecretView>,
    pub updated_at: DateTime<Utc>,
    pub updated_by: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct StatusView {
    pub provider: String,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_failure_at: Option<DateTime<Utc>>,
    /// `rejected`, `unavailable` or `misconfigured`.
    pub last_error_class: Option<String>,
    /// A fixed-form reason, never an address or a code.
    pub last_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ChannelView {
    pub channel: Channel,
    /// Where the provider in use comes from: `database`, `environment` or `none`.
    pub source: Source,
    /// The provider in use (`None`: the channel is off).
    pub provider: Option<&'static str>,
    /// Why the saved provider is not in use, when one is saved but cannot be.
    pub load_error: Option<String>,
    /// The provider saved in the console, if any.
    pub saved: Option<SavedView>,
    /// What `config.toml` and the environment give: used when nothing is saved.
    pub environment: EnvironmentView,
    pub status: Option<StatusView>,
    pub providers: Vec<ProviderOption>,
}

#[derive(Debug, Serialize)]
pub struct MessagingView {
    pub production: bool,
    /// Secrets are sealed at rest (`SECRETS_MASTER_KEYS` is set).
    pub secrets_encrypted: bool,
    pub email: ChannelView,
    pub sms: ChannelView,
    pub message_kinds: &'static [MessageKind],
}

fn secret_views(specs: &'static [SecretSpec], stored: &StoredProvider) -> Vec<SecretView> {
    specs
        .iter()
        .map(|spec| {
            let hint = stored.secret_hints.get(spec.name);
            SecretView {
                name: spec.name,
                label: spec.label,
                set: stored.secrets.get(spec.name).is_some_and(|v| !v.is_empty()),
                last4: hint
                    .and_then(|h| h.get("last4"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                set_at: hint
                    .and_then(|h| h.get("set_at"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
            }
        })
        .collect()
}

async fn channel_view(state: &AppState, channel: Channel) -> Result<ChannelView, ApiError> {
    let production = state.config.deployment.is_production();
    let store = state.storage.messaging();
    let stored = store.get(channel, SLOT_DEFAULT).await?;
    let status = store.delivery_status(channel).await?.map(|s| StatusView {
        provider: s.provider,
        last_success_at: s.last_success_at,
        last_failure_at: s.last_failure_at,
        last_error_class: s.last_error_class,
        last_error: s.last_error,
    });
    let runtime = state.messaging.channel(channel);
    let (saved, environment, providers) = match channel {
        Channel::Email => {
            let saved = stored.as_ref().map(|p| SavedView {
                provider: p.provider.clone(),
                settings: p.settings.clone(),
                secrets: EmailProviderKind::parse(&p.provider)
                    .map(|k| secret_views(email_secrets(k), p))
                    .unwrap_or_default(),
                updated_at: p.updated_at,
                updated_by: p.updated_by,
            });
            let env = &state.config.email;
            let environment = EnvironmentView {
                provider: env.effective_provider().map(EmailProviderKind::as_str),
                settings: serde_json::to_value(email_settings_of(env)).unwrap_or_default(),
                secrets: email_env_secrets(env)
                    .into_iter()
                    .map(|(name, set)| EnvSecret { name, set })
                    .collect(),
            };
            let providers = [
                EmailProviderKind::Resend,
                EmailProviderKind::Smtp,
                EmailProviderKind::Webhook,
                EmailProviderKind::Log,
            ]
            .into_iter()
            .map(|k| ProviderOption {
                id: k.as_str(),
                secrets: email_secrets(k),
                allowed: !(production && k == EmailProviderKind::Log),
            })
            .collect();
            (saved, environment, providers)
        }
        Channel::Sms => {
            let saved = stored.as_ref().map(|p| SavedView {
                provider: p.provider.clone(),
                settings: p.settings.clone(),
                secrets: SmsProviderKind::parse(&p.provider)
                    .map(|k| secret_views(sms_secrets(k), p))
                    .unwrap_or_default(),
                updated_at: p.updated_at,
                updated_by: p.updated_by,
            });
            let env = &state.config.sms;
            let environment = EnvironmentView {
                provider: env
                    .provider
                    .filter(|_| env.enabled)
                    .map(SmsProviderKind::as_str),
                settings: serde_json::to_value(sms_settings_of(env)).unwrap_or_default(),
                secrets: sms_env_secrets(env)
                    .into_iter()
                    .map(|(name, set)| EnvSecret { name, set })
                    .collect(),
            };
            let providers = [
                SmsProviderKind::Twilio,
                SmsProviderKind::Webhook,
                SmsProviderKind::MessageCentral,
                SmsProviderKind::Log,
            ]
            .into_iter()
            .map(|k| ProviderOption {
                id: k.as_str(),
                secrets: sms_secrets(k),
                allowed: !(production && k == SmsProviderKind::Log),
            })
            .collect();
            (saved, environment, providers)
        }
    };
    Ok(ChannelView {
        channel,
        source: runtime.source,
        provider: runtime.provider,
        load_error: runtime.error,
        saved,
        environment,
        status,
        providers,
    })
}

async fn view(state: &AppState) -> Result<MessagingView, ApiError> {
    Ok(MessagingView {
        production: state.config.deployment.is_production(),
        secrets_encrypted: state.storage.secret_box().is_enabled(),
        email: channel_view(state, Channel::Email).await?,
        sms: channel_view(state, Channel::Sms).await?,
        message_kinds: MESSAGE_KINDS,
    })
}

/// GET /admin/messaging
pub async fn get_messaging(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Result<Json<MessagingView>, ApiError> {
    Ok(Json(view(&state).await?))
}

// ---- save ----

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveBody {
    pub provider: String,
    #[serde(default)]
    pub settings: Option<Value>,
    /// New secret values by name. A name left out keeps the saved value when allowed.
    #[serde(default)]
    pub secrets: Option<Secrets>,
}

fn problems_error(problems: Vec<FieldProblem>) -> ApiError {
    let first = problems
        .first()
        .map(|p| p.message.clone())
        .unwrap_or_default();
    let field = problems.first().map(|p| p.field).unwrap_or_default();
    invalid(ErrorCode::InvalidMessagingSettings, first)
        .with_field("field", field)
        .with_field("problems", json!(problems))
}

/// What `merge_secrets` gives: the secrets to save, their hints, and the names typed anew.
struct Merged {
    secrets: Secrets,
    hints: Map<String, Value>,
    changed: Vec<&'static str>,
}

/// On the production deployment a webhook must not name `localhost` or a private, loopback or
/// reserved IP literal (the log streams' rule): the provider is called from inside the network.
fn private_webhook(production: bool, url: Option<&str>, problems: &mut Vec<FieldProblem>) {
    let Some(url) = url.filter(|_| production) else {
        return;
    };
    if problems.iter().any(|p| p.field == "webhook_url") {
        return;
    }
    if lullaby_core::net_guard::validate_stream_url(url).is_err() {
        problems.push(FieldProblem {
            field: "webhook_url",
            message:
                "The URL must not point at a private or reserved address on a production deployment"
                    .to_string(),
        });
    }
}

/// The secrets to save: the new ones sent, and each saved one that may be kept. A name the
/// provider does not take is refused. Returns the merged map, its hints, and the names that
/// changed.
fn merge_secrets(
    specs: &'static [SecretSpec],
    sent: Secrets,
    kept_from: Option<&StoredProvider>,
    may_keep: bool,
) -> Result<Merged, ApiError> {
    if let Some(unknown) = sent
        .keys()
        .find(|k| !specs.iter().any(|s| s.name == k.as_str()))
    {
        return Err(invalid(
            ErrorCode::UnknownSecret,
            format!("This provider takes no secret named {unknown}"),
        ));
    }
    let mut merged = Secrets::new();
    let mut hints = Map::new();
    let mut changed = Vec::new();
    let now = Utc::now().to_rfc3339();
    for spec in specs {
        match sent.get(spec.name).filter(|v| !v.is_empty()) {
            Some(value) => {
                merged.insert(spec.name.to_string(), value.clone());
                hints.insert(
                    spec.name.to_string(),
                    json!({ "last4": secret_hint(spec, value), "set_at": now }),
                );
                changed.push(spec.name);
            }
            None => {
                let kept = kept_from
                    .filter(|_| may_keep)
                    .and_then(|p| p.secrets.get(spec.name).map(|v| (v, p)));
                if let Some((value, p)) = kept {
                    merged.insert(spec.name.to_string(), value.clone());
                    if let Some(h) = p.secret_hints.get(spec.name) {
                        hints.insert(spec.name.to_string(), h.clone());
                    }
                }
            }
        }
    }
    Ok(Merged {
        secrets: merged,
        hints,
        changed,
    })
}

/// The names of the non-secret fields that differ between two settings objects.
fn changed_fields(old: Option<&Value>, new: &Value) -> Vec<String> {
    let empty = Map::new();
    let old = old.and_then(Value::as_object).unwrap_or(&empty);
    let new_map = new.as_object().unwrap_or(&empty);
    let mut names: Vec<String> = old
        .keys()
        .chain(new_map.keys())
        .filter(|k| old.get(*k) != new_map.get(*k))
        .cloned()
        .collect();
    names.sort();
    names.dedup();
    names
}

async fn audit(state: &AppState, headers: &HeaderMap, admin: Uuid, key: &str, metadata: Value) {
    let channel = metadata
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let event = AuditEvent::new(key)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("messaging_provider", channel))
        .metadata(metadata);
    console_audit::record(state, console_audit::with_request(event, headers)).await;
}

/// PUT /admin/messaging/:channel
pub async fn save_messaging(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(channel): Path<String>,
    headers: HeaderMap,
    body: Result<Json<SaveBody>, JsonRejection>,
) -> Result<Json<ChannelView>, ApiError> {
    let channel = parse_channel(&channel)?;
    let body = json_body(body)?;
    let production = state.config.deployment.is_production();
    let store = state.storage.messaging();
    let current = store.get(channel, SLOT_DEFAULT).await?;
    let raw_settings = body.settings.unwrap_or_else(|| json!({}));
    let sent = body.secrets.unwrap_or_default();

    let (provider_id, settings, secrets, hints, changed_secrets) = match channel {
        Channel::Email => {
            let kind = EmailProviderKind::parse(&body.provider).ok_or_else(|| {
                invalid(
                    ErrorCode::UnknownMessagingProvider,
                    "The email provider is resend, smtp, webhook or log",
                )
            })?;
            let parsed: EmailSettings = serde_json::from_value(raw_settings).map_err(|_| {
                invalid(
                    ErrorCode::InvalidSettings,
                    "settings has a field this channel does not take",
                )
            })?;
            let settings = normalize_email(kind, &parsed);
            let may_keep = current.as_ref().is_some_and(|p| {
                p.provider == kind.as_str()
                    && serde_json::from_value::<EmailSettings>(p.settings.clone())
                        .map(|old| {
                            email_destination(kind, &old) == email_destination(kind, &settings)
                        })
                        .unwrap_or(false)
            });
            let Merged {
                secrets,
                hints,
                changed,
            } = merge_secrets(email_secrets(kind), sent, current.as_ref(), may_keep)?;
            let mut problems = check_email(kind, &settings, &secrets, production);
            private_webhook(production, settings.webhook_url.as_deref(), &mut problems);
            if !problems.is_empty() {
                return Err(problems_error(problems));
            }
            // The same checks boot runs, and the transport must build.
            let config = email_config(&state.config.email, kind, &settings, &secrets);
            let boot = config.problems(production);
            if let Some(first) = boot.first() {
                return Err(invalid(ErrorCode::InvalidMessagingSettings, first.clone()));
            }
            if let Some(why) = lullaby_core::EmailService::setup_error_of(&config) {
                return Err(invalid(ErrorCode::InvalidMessagingSettings, why));
            }
            let settings = serde_json::to_value(&settings)
                .map_err(|_| ApiError::internal_from("could not encode the settings"))?;
            (kind.as_str(), settings, secrets, hints, changed)
        }
        Channel::Sms => {
            let kind = SmsProviderKind::parse(&body.provider).ok_or_else(|| {
                invalid(
                    ErrorCode::UnknownMessagingProvider,
                    "The SMS provider is twilio, webhook, message_central or log",
                )
            })?;
            let parsed: SmsSettings = serde_json::from_value(raw_settings).map_err(|_| {
                invalid(
                    ErrorCode::InvalidSettings,
                    "settings has a field this channel does not take",
                )
            })?;
            let settings = normalize_sms(kind, &parsed);
            let may_keep = current.as_ref().is_some_and(|p| {
                p.provider == kind.as_str()
                    && serde_json::from_value::<SmsSettings>(p.settings.clone())
                        .map(|old| sms_destination(kind, &old) == sms_destination(kind, &settings))
                        .unwrap_or(false)
            });
            let Merged {
                secrets,
                hints,
                changed,
            } = merge_secrets(sms_secrets(kind), sent, current.as_ref(), may_keep)?;
            let mut problems = check_sms(kind, &settings, &secrets, production);
            private_webhook(production, settings.webhook_url.as_deref(), &mut problems);
            if !problems.is_empty() {
                return Err(problems_error(problems));
            }
            let config = sms_config(&state.config.sms, kind, &settings, &secrets);
            if let Some(first) = config.problems(production).first() {
                return Err(invalid(ErrorCode::InvalidMessagingSettings, first.clone()));
            }
            let settings = serde_json::to_value(&settings)
                .map_err(|_| ApiError::internal_from("could not encode the settings"))?;
            (kind.as_str(), settings, secrets, hints, changed)
        }
    };

    let mut changed = changed_fields(current.as_ref().map(|p| &p.settings), &settings);
    let provider_changed = current.as_ref().is_none_or(|p| p.provider != provider_id);
    if provider_changed {
        changed.insert(0, "provider".to_string());
    }
    store
        .save(&SaveProvider {
            channel,
            slot: SLOT_DEFAULT,
            provider: provider_id,
            settings,
            secrets: &secrets,
            secret_hints: Value::Object(hints),
            updated_by: admin,
        })
        .await?;
    messaging_settings::apply(&state.messaging_targets()).await?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::MESSAGING_PROVIDER_SAVED,
        json!({
            "channel": channel.as_str(),
            "provider": provider_id,
            "changed": changed,
            "secrets_changed": changed_secrets,
        }),
    )
    .await;
    tracing::info!(user_id = %admin, channel = channel.as_str(), provider = provider_id, "Messaging provider saved");
    Ok(Json(channel_view(&state, channel).await?))
}

/// DELETE /admin/messaging/:channel
pub async fn reset_messaging(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(channel): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ChannelView>, ApiError> {
    let channel = parse_channel(&channel)?;
    let store = state.storage.messaging();
    let current = store.get(channel, SLOT_DEFAULT).await?;
    let Some(current) = current else {
        return Err(ApiError::from_code(
            ErrorCode::NothingSaved,
            "No provider is saved for this channel; it already runs from the environment",
        ));
    };
    store.delete(channel, SLOT_DEFAULT).await?;
    messaging_settings::apply(&state.messaging_targets()).await?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::MESSAGING_PROVIDER_REMOVED,
        json!({ "channel": channel.as_str(), "provider": current.provider }),
    )
    .await;
    tracing::info!(user_id = %admin, channel = channel.as_str(), "Messaging provider removed; the environment's is used");
    Ok(Json(channel_view(&state, channel).await?))
}

// ---- test ----

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestBody {
    pub to: String,
}

#[derive(Debug, Serialize)]
pub struct TestAnswer {
    pub ok: bool,
    pub provider: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_class: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// POST /admin/messaging/:channel/test
pub async fn test_messaging(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(channel): Path<String>,
    headers: HeaderMap,
    body: Result<Json<TestBody>, JsonRejection>,
) -> Result<Json<TestAnswer>, ApiError> {
    let channel = parse_channel(&channel)?;
    let to = json_body(body)?.to.trim().to_string();
    match channel {
        Channel::Email if to.chars().count() > 254 || !is_plain_address(&to) => {
            return Err(invalid(
                ErrorCode::InvalidTestRecipient,
                "Enter an email address to send the test to",
            ))
        }
        Channel::Sms if !is_e164(&to) => {
            return Err(invalid(
                ErrorCode::InvalidTestRecipient,
                "Enter a phone number in E.164 form, such as +14155550100",
            ))
        }
        _ => {}
    }
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(
            &format!("messaging_test:{admin}"),
            TEST_WINDOW_SECS,
            TESTS_PER_WINDOW,
        )
        .await?;
    if !allowed {
        return Err(ApiError::from_code(
            ErrorCode::RateLimited,
            "Too many test messages. Try again later.",
        )
        .with_retry_after(TEST_WINDOW_SECS));
    }
    let sent = match channel {
        Channel::Email => {
            tokio::time::timeout(TEST_DEADLINE, state.email_service.send_test(&to)).await
        }
        Channel::Sms => tokio::time::timeout(TEST_DEADLINE, state.sms_service.send_test(&to)).await,
    };
    let in_use = state.messaging.channel(channel).provider;
    let answer = match sent {
        Ok(Ok(provider)) => TestAnswer {
            ok: true,
            provider: Some(provider),
            error_class: None,
            error: None,
        },
        Ok(Err(failure)) => TestAnswer {
            ok: false,
            provider: in_use,
            error_class: Some(failure.class.as_str()),
            error: Some(failure.detail),
        },
        Err(_) => TestAnswer {
            ok: false,
            provider: in_use,
            error_class: Some("unavailable"),
            error: Some("timed out".to_string()),
        },
    };
    audit(
        &state,
        &headers,
        admin,
        audit_key::MESSAGING_TEST_SENT,
        json!({
            "channel": channel.as_str(),
            "provider": answer.provider,
            "ok": answer.ok,
            "error_class": answer.error_class,
        }),
    )
    .await;
    Ok(Json(answer))
}
