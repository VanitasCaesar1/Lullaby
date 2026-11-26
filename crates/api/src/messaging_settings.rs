//! The email and SMS providers in use: the one saved in the console for each channel, else the
//! one `config.toml` and the environment give (`lullaby_common::messaging`).
//!
//! [`apply`] reads the saved providers and hands each channel's config to the running services, so
//! a change takes effect without a restart. It runs at boot, after every console write on the
//! instance that made it, and on every instance when [`spawn_refresh`]'s poll sees the table's
//! fingerprint (`(max(version), count)`) move, so a change reaches every instance within
//! [`POLL_EVERY`]. A saved provider that cannot be used (its secrets do not open with the
//! configured master keys, or it no longer passes the checks) is not used: the channel runs from
//! the environment and the console shows why.
//!
//! [`DbObserver`] keeps the console's status line: the time of the last success and the last
//! failure of each channel, the failure's class and reason. Successes are written at most once a
//! minute per channel and instance, failures at most every five seconds, off the request path.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use lullaby_common::messaging::{
    email_config, normalize_email, normalize_sms, sms_config, Channel, DeliveryFailure,
    EmailSettings, SmsSettings, Source, SLOT_DEFAULT,
};
use lullaby_common::{Config, EmailConfig, EmailProviderKind, SmsConfig, SmsProviderKind};
use lullaby_core::{DeliveryObserver, EmailService, SmsService};
use lullaby_storage::messaging::{MessagingStore, StoredProvider};
use lullaby_storage::Storage;

/// How often each instance checks whether a saved provider changed.
pub const POLL_EVERY: Duration = Duration::from_secs(10);
/// The shortest gap between two writes of a channel's last success.
const SUCCESS_WRITE_EVERY: Duration = Duration::from_secs(60);
/// The shortest gap between two writes of a channel's last failure.
const FAILURE_WRITE_EVERY: Duration = Duration::from_secs(5);

const UNREADABLE: &str =
    "the saved secrets do not open with the configured master keys (SECRETS_MASTER_KEYS)";

/// What one channel runs on, as the last [`apply`] left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelState {
    pub source: Source,
    /// The provider's config name, `None` when the channel is off.
    pub provider: Option<&'static str>,
    /// Why a saved provider is not in use (it is saved but cannot be used). Fixed-form text.
    pub error: Option<String>,
}

/// The messaging state of this instance.
pub struct Runtime {
    email: RwLock<ChannelState>,
    sms: RwLock<ChannelState>,
    fingerprint: Mutex<Option<(i64, i64)>>,
    /// Serialises [`apply`]: a poll and a write never interleave their swaps.
    applying: tokio::sync::Mutex<()>,
}

fn env_state(provider: Option<&'static str>) -> ChannelState {
    ChannelState {
        source: if provider.is_some() {
            Source::Environment
        } else {
            Source::None
        },
        provider,
        error: None,
    }
}

fn env_sms_provider(c: &SmsConfig) -> Option<&'static str> {
    c.provider
        .filter(|_| c.enabled)
        .map(SmsProviderKind::as_str)
}

impl Runtime {
    /// The state before anything was read: both channels on the environment.
    pub fn from_config(config: &Config) -> Self {
        Self {
            email: RwLock::new(env_state(
                config
                    .email
                    .effective_provider()
                    .map(EmailProviderKind::as_str),
            )),
            sms: RwLock::new(env_state(env_sms_provider(&config.sms))),
            fingerprint: Mutex::new(None),
            applying: tokio::sync::Mutex::new(()),
        }
    }

    pub fn channel(&self, channel: Channel) -> ChannelState {
        let lock = match channel {
            Channel::Email => &self.email,
            Channel::Sms => &self.sms,
        };
        match lock.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    fn set(&self, channel: Channel, state: ChannelState) {
        let lock = match channel {
            Channel::Email => &self.email,
            Channel::Sms => &self.sms,
        };
        match lock.write() {
            Ok(mut g) => *g = state,
            Err(p) => *p.into_inner() = state,
        }
    }

    fn set_fingerprint(&self, fp: (i64, i64)) {
        match self.fingerprint.lock() {
            Ok(mut g) => *g = Some(fp),
            Err(p) => *p.into_inner() = Some(fp),
        }
    }

    fn fingerprint(&self) -> Option<(i64, i64)> {
        match self.fingerprint.lock() {
            Ok(g) => *g,
            Err(p) => *p.into_inner(),
        }
    }
}

/// The email config a saved provider makes, checked, or why it cannot be used.
pub fn saved_email_config(
    base: &EmailConfig,
    stored: &StoredProvider,
    production: bool,
) -> Result<EmailConfig, String> {
    if stored.secrets_unreadable {
        return Err(UNREADABLE.to_string());
    }
    let provider = EmailProviderKind::parse(&stored.provider)
        .ok_or_else(|| "the saved provider is unknown".to_string())?;
    let settings: EmailSettings = serde_json::from_value(stored.settings.clone())
        .map_err(|_| "the saved settings are not readable".to_string())?;
    let config = email_config(
        base,
        provider,
        &normalize_email(provider, &settings),
        &stored.secrets,
    );
    let problems = config.problems(production);
    if !problems.is_empty() {
        return Err(format!(
            "the saved provider no longer passes the checks: {}",
            problems.join("; ")
        ));
    }
    if let Some(reason) = EmailService::setup_error_of(&config) {
        return Err(reason);
    }
    Ok(config)
}

/// The SMS config a saved provider makes, checked, or why it cannot be used.
pub fn saved_sms_config(
    base: &SmsConfig,
    stored: &StoredProvider,
    production: bool,
) -> Result<SmsConfig, String> {
    if stored.secrets_unreadable {
        return Err(UNREADABLE.to_string());
    }
    let provider = SmsProviderKind::parse(&stored.provider)
        .ok_or_else(|| "the saved provider is unknown".to_string())?;
    let settings: SmsSettings = serde_json::from_value(stored.settings.clone())
        .map_err(|_| "the saved settings are not readable".to_string())?;
    let config = sms_config(
        base,
        provider,
        &normalize_sms(provider, &settings),
        &stored.secrets,
    );
    let problems = config.problems(production);
    if !problems.is_empty() {
        return Err(format!(
            "the saved provider no longer passes the checks: {}",
            problems.join("; ")
        ));
    }
    Ok(config)
}

/// The services and the runtime state [`apply`] works on.
pub struct Targets<'a> {
    pub config: &'a Config,
    pub storage: &'a Storage,
    pub email: &'a EmailService,
    pub sms: &'a SmsService,
    pub runtime: &'a Runtime,
}

/// Read the saved providers and put each channel on its saved provider, or on the environment's.
/// An error is a read that failed (the database): nothing is changed then.
pub async fn apply(t: &Targets<'_>) -> lullaby_common::Result<()> {
    let _one_at_a_time = t.runtime.applying.lock().await;
    let store = t.storage.messaging();
    let fingerprint = store.fingerprint().await?;
    let production = t.config.deployment.is_production();

    // Email.
    let (config, state) = match store.get(Channel::Email, SLOT_DEFAULT).await {
        Ok(Some(stored)) => match saved_email_config(&t.config.email, &stored, production) {
            Ok(config) => {
                let provider = config.effective_provider().map(EmailProviderKind::as_str);
                (
                    config,
                    ChannelState {
                        source: Source::Database,
                        provider,
                        error: None,
                    },
                )
            }
            Err(why) => unusable(Channel::Email, &t.config.email, why),
        },
        Ok(None) => env_email(&t.config.email),
        Err(e) => return Err(e),
    };
    if let Err(why) = t.email.reconfigure(config) {
        tracing::error!(reason = %why, "Email provider could not be set up; keeping the one in use");
    } else {
        t.runtime.set(Channel::Email, state);
    }

    // SMS.
    let (config, state) = match store.get(Channel::Sms, SLOT_DEFAULT).await {
        Ok(Some(stored)) => match saved_sms_config(&t.config.sms, &stored, production) {
            Ok(config) => {
                let provider = config.provider.map(SmsProviderKind::as_str);
                (
                    config,
                    ChannelState {
                        source: Source::Database,
                        provider,
                        error: None,
                    },
                )
            }
            Err(why) => unusable_sms(&t.config.sms, why),
        },
        Ok(None) => (
            t.config.sms.clone(),
            env_state(env_sms_provider(&t.config.sms)),
        ),
        Err(e) => return Err(e),
    };
    let warm = config.provider == Some(SmsProviderKind::MessageCentral);
    t.sms.reconfigure(config);
    t.runtime.set(Channel::Sms, state);
    if warm {
        t.sms.warmup().await;
    }

    t.runtime.set_fingerprint(fingerprint);
    Ok(())
}

fn env_email(base: &EmailConfig) -> (EmailConfig, ChannelState) {
    (
        base.clone(),
        env_state(base.effective_provider().map(EmailProviderKind::as_str)),
    )
}

fn unusable(channel: Channel, base: &EmailConfig, why: String) -> (EmailConfig, ChannelState) {
    tracing::error!(
        channel = channel.as_str(),
        reason = %why,
        "The saved email provider cannot be used; the environment's is used instead"
    );
    let (config, mut state) = env_email(base);
    state.error = Some(why);
    (config, state)
}

fn unusable_sms(base: &SmsConfig, why: String) -> (SmsConfig, ChannelState) {
    tracing::error!(
        reason = %why,
        "The saved SMS provider cannot be used; the environment's is used instead"
    );
    let mut state = env_state(env_sms_provider(base));
    state.error = Some(why);
    (base.clone(), state)
}

/// [`apply`] when the table's fingerprint moved since the last one. Errors are logged.
pub async fn apply_if_changed(t: &Targets<'_>) {
    let now = match t.storage.messaging().fingerprint().await {
        Ok(fp) => fp,
        Err(e) => {
            tracing::warn!(error = %e, "Messaging: could not read the fingerprint");
            return;
        }
    };
    if t.runtime.fingerprint() == Some(now) {
        return;
    }
    if let Err(e) = apply(t).await {
        tracing::warn!(error = %e, "Messaging: reload failed; keeping the providers in use");
    } else {
        tracing::info!("Messaging providers reloaded");
    }
}

/// Poll the fingerprint every [`POLL_EVERY`] until `shutdown` turns true.
pub fn spawn_refresh(
    state: crate::AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(POLL_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tick.tick() => apply_if_changed(&state.messaging_targets()).await,
            }
        }
    })
}

/// Writes each channel's delivery outcomes to `messaging_delivery_status`, throttled.
pub struct DbObserver {
    store: Arc<MessagingStore>,
    last_write: Mutex<HashMap<(Channel, bool), Instant>>,
}

impl DbObserver {
    pub fn new(store: MessagingStore) -> Self {
        Self {
            store: Arc::new(store),
            last_write: Mutex::new(HashMap::new()),
        }
    }

    /// Whether a write of this outcome is due, and if so take the slot.
    fn due(&self, channel: Channel, ok: bool) -> bool {
        let gap = if ok {
            SUCCESS_WRITE_EVERY
        } else {
            FAILURE_WRITE_EVERY
        };
        let mut map = match self.last_write.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let now = Instant::now();
        match map.get(&(channel, ok)) {
            Some(at) if now.duration_since(*at) < gap => false,
            _ => {
                map.insert((channel, ok), now);
                true
            }
        }
    }
}

impl DeliveryObserver for DbObserver {
    fn record(
        &self,
        channel: Channel,
        provider: &'static str,
        outcome: Result<(), &DeliveryFailure>,
    ) {
        if !self.due(channel, outcome.is_ok()) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let store = Arc::clone(&self.store);
        let failure = outcome.err().cloned();
        handle.spawn(async move {
            if let Err(e) = store
                .record_delivery(channel, provider, failure.as_ref().map_or(Ok(()), Err))
                .await
            {
                tracing::warn!(error = %e, "Messaging: could not record a delivery outcome");
            }
        });
    }
}
