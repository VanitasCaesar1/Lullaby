//! The deployment's branding (`branding_settings`, one row), each app's (`client_branding`) and
//! the uploaded brand files (`branding_assets`). See `lullaby_common::branding`.
//!
//! Every write takes a new `version` from one sequence; [`BrandingStore::deployment_version`] is
//! what each instance polls to reload the deployment brand it caches. App rows are read when a
//! page for the app is served and are not cached.

use chrono::{DateTime, Utc};
use lullaby_common::branding::texts::Texts;
use lullaby_common::branding::BrandSettings;
use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

/// The id of the one deployment row.
pub const DEPLOYMENT: &str = "deployment";

fn db(what: &'static str) -> impl FnOnce(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

fn decode<T: serde::de::DeserializeOwned>(v: serde_json::Value, what: &str) -> Result<T> {
    serde_json::from_value(v).map_err(|e| Error::Storage(format!("{what} is malformed: {e}")))
}

fn encode<T: serde::Serialize>(v: &T) -> Result<serde_json::Value> {
    serde_json::to_value(v).map_err(|e| Error::Storage(format!("Failed to encode branding: {e}")))
}

/// The deployment's stored layer.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StoredBrand {
    pub settings: BrandSettings,
    pub texts: Texts,
    pub version: i64,
    pub updated_by: Option<Uuid>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// An app's stored layer.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredClientBrand {
    pub client_id: String,
    pub settings: BrandSettings,
    pub version: i64,
    pub updated_by: Option<Uuid>,
    pub updated_at: DateTime<Utc>,
}

/// An uploaded file, without its bytes.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, serde::Serialize)]
pub struct AssetMeta {
    /// The SHA-256 of the bytes, hex.
    pub id: String,
    pub content_type: String,
    pub extension: String,
    pub byte_size: i32,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

impl AssetMeta {
    /// The address the pages use: `/branding/assets/<sha256>.<ext>`.
    pub fn path(&self) -> String {
        format!("/branding/assets/{}.{}", self.id, self.extension)
    }
}

/// A file to store.
pub struct NewAsset<'a> {
    pub id: &'a str,
    pub content_type: &'a str,
    pub extension: &'a str,
    pub bytes: &'a [u8],
    pub created_by: Uuid,
}

#[derive(sqlx::FromRow)]
struct DeploymentRow {
    settings: serde_json::Value,
    texts: serde_json::Value,
    version: i64,
    updated_by: Option<Uuid>,
    updated_at: DateTime<Utc>,
    scales: Option<serde_json::Value>,
    contract_version: i32,
}

/// The layer's settings with the scales and the CSS contract kept beside them (their own columns).
fn with_layer_columns(
    mut settings: BrandSettings,
    scales: Option<serde_json::Value>,
    contract_version: i32,
) -> BrandSettings {
    // Scales that no longer parse (an older shape) are regenerated on the next save; until then the
    // brand is resolved without them.
    settings.scales = scales.and_then(|v| serde_json::from_value(v).ok());
    settings.contract_version = u32::try_from(contract_version).ok();
    settings
}

/// The scales and contract version a save writes (`NULL` scales when the layer has none; contract 1 by default).
fn layer_columns(settings: &BrandSettings) -> Result<(Option<serde_json::Value>, i32)> {
    let scales = settings.scales.as_ref().map(encode).transpose()?;
    let version = i32::try_from(settings.contract_version.unwrap_or(1)).unwrap_or(1);
    Ok((scales, version))
}

impl TryFrom<DeploymentRow> for StoredBrand {
    type Error = Error;
    fn try_from(r: DeploymentRow) -> Result<Self> {
        Ok(StoredBrand {
            settings: with_layer_columns(
                decode(r.settings, "branding_settings.settings")?,
                r.scales,
                r.contract_version,
            ),
            texts: decode(r.texts, "branding_settings.texts")?,
            version: r.version,
            updated_by: r.updated_by,
            updated_at: Some(r.updated_at),
        })
    }
}

#[derive(sqlx::FromRow)]
struct ClientRow {
    client_id: String,
    settings: serde_json::Value,
    version: i64,
    updated_by: Option<Uuid>,
    updated_at: DateTime<Utc>,
    scales: Option<serde_json::Value>,
    contract_version: i32,
}

impl TryFrom<ClientRow> for StoredClientBrand {
    type Error = Error;
    fn try_from(r: ClientRow) -> Result<Self> {
        Ok(StoredClientBrand {
            client_id: r.client_id,
            settings: with_layer_columns(
                decode(r.settings, "client_branding.settings")?,
                r.scales,
                r.contract_version,
            ),
            version: r.version,
            updated_by: r.updated_by,
            updated_at: r.updated_at,
        })
    }
}

const ASSET_META: &str = "id, content_type, extension, byte_size, created_by, created_at";

pub struct BrandingStore {
    pool: PgPool,
}

impl BrandingStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Create the deployment row, empty, if it is not there (at boot). Config fills everything an
    /// empty row leaves unset.
    pub async fn ensure_deployment_row(&self) -> Result<()> {
        sqlx::query("INSERT INTO branding_settings (id) VALUES ($1) ON CONFLICT (id) DO NOTHING")
            .bind(DEPLOYMENT)
            .execute(&self.pool)
            .await
            .map_err(db("create the branding row"))?;
        Ok(())
    }

    /// The deployment's layer; the empty layer (version 0) when the row is absent.
    pub async fn deployment(&self) -> Result<StoredBrand> {
        let row: Option<DeploymentRow> = sqlx::query_as(
            "SELECT settings, texts, version, updated_by, updated_at, scales, contract_version \
             FROM branding_settings WHERE id = $1",
        )
        .bind(DEPLOYMENT)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("read branding"))?;
        row.map(StoredBrand::try_from)
            .transpose()
            .map(Option::unwrap_or_default)
    }

    /// Replace the deployment's layer.
    pub async fn save_deployment(
        &self,
        settings: &BrandSettings,
        texts: &Texts,
        updated_by: Uuid,
    ) -> Result<StoredBrand> {
        let (scales, contract_version) = layer_columns(settings)?;
        let row: DeploymentRow = sqlx::query_as(
            "INSERT INTO branding_settings (id, settings, texts, updated_by, scales, contract_version) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (id) DO UPDATE SET settings = EXCLUDED.settings, \
                 texts = EXCLUDED.texts, updated_by = EXCLUDED.updated_by, updated_at = now(), \
                 scales = EXCLUDED.scales, contract_version = EXCLUDED.contract_version, \
                 version = nextval('branding_version_seq') \
             RETURNING settings, texts, version, updated_by, updated_at, scales, contract_version",
        )
        .bind(DEPLOYMENT)
        .bind(encode(settings)?)
        .bind(encode(texts)?)
        .bind(updated_by)
        .bind(scales)
        .bind(contract_version)
        .fetch_one(&self.pool)
        .await
        .map_err(db("save branding"))?;
        row.try_into()
    }

    /// The deployment row's version (0 when absent): moves on every deployment write.
    pub async fn deployment_version(&self) -> Result<i64> {
        let v: Option<i64> =
            sqlx::query_scalar("SELECT version FROM branding_settings WHERE id = $1")
                .bind(DEPLOYMENT)
                .fetch_optional(&self.pool)
                .await
                .map_err(db("read branding version"))?;
        Ok(v.unwrap_or(0))
    }

    /// An app's own layer, if it has one.
    pub async fn client(&self, client_id: &str) -> Result<Option<StoredClientBrand>> {
        let row: Option<ClientRow> = sqlx::query_as(
            "SELECT client_id, settings, version, updated_by, updated_at, scales, contract_version \
             FROM client_branding WHERE client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("read app branding"))?;
        row.map(StoredClientBrand::try_from).transpose()
    }

    /// Replace an app's own layer. `None` when there is no such app.
    pub async fn save_client(
        &self,
        client_id: &str,
        settings: &BrandSettings,
        updated_by: Uuid,
    ) -> Result<Option<StoredClientBrand>> {
        let (scales, contract_version) = layer_columns(settings)?;
        let row: Option<ClientRow> = sqlx::query_as(
            "INSERT INTO client_branding (client_id, settings, updated_by, scales, contract_version) \
             SELECT id, $2, $3, $4, $5 FROM oauth_clients WHERE id = $1 \
             ON CONFLICT (client_id) DO UPDATE SET settings = EXCLUDED.settings, \
                 updated_by = EXCLUDED.updated_by, updated_at = now(), \
                 scales = EXCLUDED.scales, contract_version = EXCLUDED.contract_version, \
                 version = nextval('branding_version_seq') \
             RETURNING client_id, settings, version, updated_by, updated_at, scales, contract_version",
        )
        .bind(client_id)
        .bind(encode(settings)?)
        .bind(updated_by)
        .bind(scales)
        .bind(contract_version)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("save app branding"))?;
        row.map(StoredClientBrand::try_from).transpose()
    }

    /// Remove an app's own layer. False when it had none.
    pub async fn delete_client(&self, client_id: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM client_branding WHERE client_id = $1")
            .bind(client_id)
            .execute(&self.pool)
            .await
            .map_err(db("delete app branding"))?;
        Ok(done.rows_affected() > 0)
    }

    /// Store a file. Storing the same bytes again is not an error: the existing row is returned
    /// and `created` is false.
    pub async fn put_asset(&self, a: &NewAsset<'_>) -> Result<(AssetMeta, bool)> {
        let size = i32::try_from(a.bytes.len())
            .map_err(|_| Error::Validation("file too large".to_string()))?;
        let inserted: Option<AssetMeta> = sqlx::query_as(&format!(
            "INSERT INTO branding_assets (id, content_type, extension, byte_size, bytes, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO NOTHING RETURNING {ASSET_META}"
        ))
        .bind(a.id)
        .bind(a.content_type)
        .bind(a.extension)
        .bind(size)
        .bind(a.bytes)
        .bind(a.created_by)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("store brand asset"))?;
        if let Some(meta) = inserted {
            return Ok((meta, true));
        }
        let existing: AssetMeta = sqlx::query_as(&format!(
            "SELECT {ASSET_META} FROM branding_assets WHERE id = $1"
        ))
        .bind(a.id)
        .fetch_one(&self.pool)
        .await
        .map_err(db("read brand asset"))?;
        Ok((existing, false))
    }

    /// A file's type and bytes.
    pub async fn asset(&self, id: &str) -> Result<Option<(AssetMeta, Vec<u8>)>> {
        #[derive(sqlx::FromRow)]
        struct Full {
            #[sqlx(flatten)]
            meta: AssetMeta,
            bytes: Vec<u8>,
        }
        let row: Option<Full> = sqlx::query_as(&format!(
            "SELECT {ASSET_META}, bytes FROM branding_assets WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("read brand asset"))?;
        Ok(row.map(|r| (r.meta, r.bytes)))
    }

    /// Every file, newest first.
    pub async fn assets(&self) -> Result<Vec<AssetMeta>> {
        sqlx::query_as(&format!(
            "SELECT {ASSET_META} FROM branding_assets ORDER BY created_at DESC, id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db("list brand assets"))
    }

    /// How many files are stored.
    pub async fn asset_count(&self) -> Result<i64> {
        sqlx::query_scalar("SELECT count(*) FROM branding_assets")
            .fetch_one(&self.pool)
            .await
            .map_err(db("count brand assets"))
    }

    /// Whether the deployment's or any app's branding names `path`.
    pub async fn asset_in_use(&self, path: &str) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM branding_settings WHERE strpos(settings::text, $1) > 0) \
                 OR EXISTS (SELECT 1 FROM client_branding WHERE strpos(settings::text, $1) > 0)",
        )
        .bind(path)
        .fetch_one(&self.pool)
        .await
        .map_err(db("check brand asset use"))
    }

    /// The stored settings of the deployment and of every app, as JSON text, for finding which
    /// files are in use.
    pub async fn all_settings_text(&self) -> Result<Vec<String>> {
        sqlx::query_scalar(
            "SELECT settings::text FROM branding_settings \
             UNION ALL SELECT settings::text FROM client_branding",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db("read branding"))
    }

    /// Remove a file. False when there was none.
    pub async fn delete_asset(&self, id: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM branding_assets WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db("delete brand asset"))?;
        Ok(done.rows_affected() > 0)
    }
}
