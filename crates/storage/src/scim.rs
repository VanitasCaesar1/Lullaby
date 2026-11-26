//! SCIM directories, tokens, directory users, groups, members, the recompute queue and request
//! errors (enterprise SSO phase E, E1a; migration 092).
//!
//! The name `DirectoryStore` already belongs to backendgo's seat API (`directory.rs`); this store
//! is the SCIM one. "The directory" in comments here means the SCIM directory.
//!
//! Every write that must share a transaction with a step-up spend or an audit row takes the
//! caller's connection (`*_in`). A token is stored only as the SHA-256 hex of the `tscim_` secret.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use treato_common::Error;
use uuid::Uuid;

/// Live (not revoked) tokens one directory may hold, so a secret can be rotated without a gap.
pub const MAX_LIVE_TOKENS: i64 = 2;
/// Tokens one setup link may make in all, revoked ones counted: each one mails the owners, so a
/// link must not make and revoke them without end.
pub const LINK_TOKEN_CAP: i64 = 5;

fn storage_err(what: &'static str) -> impl FnOnce(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

/// The three states of a directory (E5a moves between them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryState {
    Observing,
    Authoritative,
    Paused,
}

impl DirectoryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observing => "observing",
            Self::Authoritative => "authoritative",
            Self::Paused => "paused",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "observing" => Some(Self::Observing),
            "authoritative" => Some(Self::Authoritative),
            "paused" => Some(Self::Paused),
            _ => None,
        }
    }
}

/// Who gets a seat (QE: `mapped_groups` by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeatRule {
    MappedGroups,
    All,
}

impl SeatRule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MappedGroups => "mapped_groups",
            Self::All => "all",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "mapped_groups" => Some(Self::MappedGroups),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

const DIRECTORY_COLUMNS: &str = "id, organization_id, state, resume_state, seat_rule, dry_run_at, \
     dry_run_by, authoritative_at, authoritative_by, created_by, created_at, updated_at";

/// One `scim_directories` row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ScimDirectory {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub state: String,
    pub resume_state: Option<String>,
    pub seat_rule: String,
    pub dry_run_at: Option<DateTime<Utc>>,
    pub dry_run_by: Option<Uuid>,
    pub authoritative_at: Option<DateTime<Utc>>,
    pub authoritative_by: Option<Uuid>,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ScimDirectory {
    pub fn state(&self) -> DirectoryState {
        DirectoryState::parse(&self.state).unwrap_or(DirectoryState::Paused)
    }

    pub fn seat_rule(&self) -> SeatRule {
        SeatRule::parse(&self.seat_rule).unwrap_or(SeatRule::MappedGroups)
    }
}

const TOKEN_COLUMNS: &str =
    "id, directory_id, label, created_by, via_setup_link, created_at, last_used_at, revoked_at";

/// One `scim_tokens` row. The hash is deliberately not here.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ScimToken {
    pub id: Uuid,
    pub directory_id: Uuid,
    pub label: Option<String>,
    pub created_by: Option<Uuid>,
    /// The setup link that made the token (`created_by` is then `None`): a link id is not a user
    /// id. `None` for a token a person made.
    pub via_setup_link: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// What a live token authenticates: its own id and the directory (with its organization and state).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct TokenAuth {
    /// The stored hash, returned so the caller can compare it in constant time.
    pub token_hash: String,
    pub token_id: Uuid,
    pub directory_id: Uuid,
    pub organization_id: Uuid,
    pub state: String,
}

const USER_COLUMNS: &str =
    "id, directory_id, user_id, user_name, external_id, work_email, active, \
     display_name, link_state, resource, created_at, updated_at, deactivated_at, deleted_at";

/// One `scim_users` row.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct ScimUser {
    pub id: Uuid,
    pub directory_id: Uuid,
    /// The Treato account this directory user is linked to or created for.
    pub user_id: Option<Uuid>,
    pub user_name: String,
    pub external_id: Option<String>,
    pub work_email: Option<String>,
    pub active: bool,
    pub display_name: Option<String>,
    /// `pending_create`, `created`, `linked`, `pending_link`, `unlinked` or `conflict`.
    pub link_state: String,
    pub resource: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deactivated_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,
}

/// One equality of a user filter. The only text in a statement is a column name chosen by the
/// variant; every value is a bind. A filter is a conjunction of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserCond {
    /// Case-insensitive.
    UserName(String),
    ExternalId(String),
    /// Lower case, as stored in `work_email`.
    WorkEmail(String),
    Active(bool),
    /// Case-insensitive.
    DisplayName(String),
    /// The link state (the owner's view filters by it; a SCIM filter never names it).
    LinkState(String),
}

/// A page of a directory's live users.
#[derive(Debug, Clone, Default)]
pub struct UserQuery {
    pub conditions: Vec<UserCond>,
    /// Rows to skip.
    pub offset: i64,
    /// Rows to return (0 returns only the total).
    pub limit: i64,
}

/// One equality of a group filter (see [`UserCond`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupCond {
    /// Case-insensitive.
    DisplayName(String),
    ExternalId(String),
}

/// A page of a directory's live groups.
#[derive(Debug, Clone, Default)]
pub struct GroupQuery {
    pub conditions: Vec<GroupCond>,
    pub offset: i64,
    pub limit: i64,
}

/// A member of a group, for the group's `members` attribute: the directory user's id and a label.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct GroupMemberRef {
    pub group_id: Uuid,
    pub scim_user_id: Uuid,
    pub label: String,
}

/// What a membership change did, for the queue and the audit row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberChange {
    pub added: Vec<Uuid>,
    pub removed: Vec<Uuid>,
}

/// A group a directory user belongs to, for the user's `groups` attribute.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct UserGroupRef {
    pub scim_user_id: Uuid,
    pub group_id: Uuid,
    pub display_name: String,
}

/// Directory users by link state (`scim_users.link_state`), live rows only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserCounts {
    pub total: i64,
    pub active: i64,
    pub pending_create: i64,
    pub created: i64,
    pub linked: i64,
    pub pending_link: i64,
    pub unlinked: i64,
    pub conflict: i64,
}

/// The recompute queue across every directory, for the metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueStats {
    pub pending: i64,
    pub failed: i64,
    /// Seconds the oldest pending or processing row has waited (0 when none).
    pub oldest_pending_secs: i64,
    /// Seconds since the oldest deactivation whose seat change is still waiting (0 when none).
    pub oldest_deactivation_waiting_secs: i64,
}

/// A group of a directory with what the owner's view shows of it.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupSummary {
    pub group: ScimGroup,
    /// Live members.
    pub members: i64,
    pub mappings: Vec<GroupMapping>,
}

/// One group-to-role mapping (E8), with the role's name.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct GroupMapping {
    pub id: Uuid,
    pub group_key: String,
    pub role_id: Uuid,
    pub role_name: String,
    pub grants_admin: bool,
}

/// What the Q1 rule reads about an account the directory deactivated (see
/// `handlers/scim_deactivate.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReachFacts {
    /// The account is managed by this organization.
    pub managed_by_this_org: bool,
    /// The account has an active seat in another organization.
    pub other_active_seat: bool,
    /// The account has a phone credential (or phone number): it may be a person's own sign-in.
    pub has_phone: bool,
    /// The account has a live Health session or an active consent given through the Health app.
    pub health_session_or_consent: bool,
}

/// A role a mapping would name, with what the mapping rules need to know about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingRole {
    pub id: Uuid,
    pub name: String,
    /// The role belongs to this organization's own template (`ORG_TEMPLATE_SQL`).
    pub in_template: bool,
    pub scopes: Vec<String>,
}

/// What a switch to authoritative would do, read without changing anything (the dry run).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DryRunReport {
    /// People the directory wants who have no seat yet, those it will create an account for
    /// included.
    pub would_create_seat: i64,
    /// People who hold no account yet (`pending_create`, address on an approved domain, no
    /// account holds it now) and get one at the switch, whether or not they get a seat.
    pub would_create_account: i64,
    /// People the directory does not want who hold an active seat now.
    pub would_suspend: i64,
    /// People held by the directory who are exempt (the owners): never touched.
    pub exempt: i64,
    /// Directory people waiting to confirm an existing account.
    pub pending_link: i64,
    /// Directory people whose address is unverified or shared.
    pub conflict: i64,
    /// Active seats whose person has no directory user, the first 100.
    pub unknown_seats: Vec<UnknownSeat>,
    pub unknown_seat_total: i64,
    /// The live tokens a setup link made (never a secret): they would gain a seat's authority at
    /// the switch, so the switch is refused until they are revoked.
    pub setup_link_tokens: Vec<ScimToken>,
}

/// An active seat whose person the directory does not know.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct UnknownSeat {
    pub user_id: Uuid,
    pub email: String,
    pub exempt: bool,
}

/// A claimed recompute row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct QueueRow {
    pub id: i64,
    pub directory_id: Uuid,
    pub scim_user_id: Uuid,
    /// Attempts made, this one included.
    pub attempts: i32,
}

/// A row left `processing` this long is taken again (its worker died).
pub const QUEUE_LEASE_SECS: i64 = 300;

/// What `sync_seat_in` did to a person's seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeatSync {
    Created,
    Lifted,
    Suspended,
    Unchanged,
}

/// What `update_user_in` writes: the whole projected state of a directory user.
#[derive(Debug, Clone)]
pub struct UserUpdate<'a> {
    pub user_id: Option<Uuid>,
    pub user_name: &'a str,
    pub external_id: Option<&'a str>,
    pub work_email: Option<&'a str>,
    pub active: bool,
    pub display_name: Option<&'a str>,
    pub link_state: &'a str,
    pub resource: &'a Value,
}

/// What `insert_user_in` stores.
#[derive(Debug, Clone)]
pub struct NewScimUser<'a> {
    pub directory_id: Uuid,
    pub user_id: Option<Uuid>,
    pub user_name: &'a str,
    pub external_id: Option<&'a str>,
    pub work_email: Option<&'a str>,
    pub active: bool,
    pub display_name: Option<&'a str>,
    pub link_state: &'a str,
    pub resource: &'a Value,
}

const GROUP_COLUMNS: &str =
    "id, directory_id, display_name, external_id, resource, created_at, updated_at, deleted_at";

/// One `scim_groups` row.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct ScimGroup {
    pub id: Uuid,
    pub directory_id: Uuid,
    pub display_name: String,
    pub external_id: Option<String>,
    pub resource: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

/// One row of `scim_request_errors`.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ScimRequestError {
    pub id: i64,
    pub directory_id: Uuid,
    pub token_id: Option<Uuid>,
    pub at: DateTime<Utc>,
    pub method: String,
    pub route: String,
    pub status: i32,
    pub scim_type: Option<String>,
    pub detail: Option<String>,
}

/// What `record_request_error` stores.
#[derive(Debug, Clone)]
pub struct NewRequestError<'a> {
    pub directory_id: Uuid,
    pub token_id: Option<Uuid>,
    pub method: &'a str,
    pub route: &'a str,
    pub status: i32,
    pub scim_type: Option<&'a str>,
    pub detail: Option<&'a str>,
}

/// Why creating a directory failed.
#[derive(Debug, thiserror::Error)]
pub enum CreateDirectoryError {
    /// The organization already has one (`organization_id` is unique).
    #[error("the organization already has a directory")]
    Exists,
    #[error("no such organization")]
    OrganizationNotFound,
    #[error(transparent)]
    Storage(#[from] Error),
}

/// Why creating a token failed.
#[derive(Debug, thiserror::Error)]
pub enum CreateTokenError {
    /// The directory already holds [`MAX_LIVE_TOKENS`] live tokens.
    #[error("the directory already holds the most live tokens")]
    TooMany,
    /// One setup link has already made [`LINK_TOKEN_CAP`] tokens.
    #[error("the setup link has made the most tokens it may")]
    LinkLimit,
    /// The setup link is no longer live (revoked, finished or expired), or is not this
    /// organization's: a link makes nothing after Finish or a revoke.
    #[error("the setup link is not live")]
    LinkNotLive,
    /// A setup link asked for a token while the directory is not `observing`.
    #[error("the directory is not observing")]
    NotObserving,
    #[error("no such directory")]
    DirectoryNotFound,
    #[error(transparent)]
    Storage(#[from] Error),
}

/// Which unique rule a user write broke.
#[derive(Debug, thiserror::Error)]
pub enum UserWriteError {
    #[error("another live directory user has this userName")]
    UserNameTaken,
    #[error("another live directory user has this externalId")]
    ExternalIdTaken,
    /// Another live directory user of the directory already holds this Treato account.
    #[error("another live directory user already holds this account")]
    AccountTaken,
    #[error("no such directory")]
    DirectoryNotFound,
    #[error(transparent)]
    Storage(#[from] Error),
}

/// Why a group write failed.
#[derive(Debug, thiserror::Error)]
pub enum GroupWriteError {
    #[error("another live group has this externalId")]
    ExternalIdTaken,
    #[error("no such directory")]
    DirectoryNotFound,
    /// A member row can only join a group and a user of one directory.
    #[error("the user or the group belongs to another directory")]
    ForeignMember,
    #[error(transparent)]
    Storage(#[from] Error),
}

/// The one exemption predicate, as a SQL boolean expression: `user` owns the organization
/// (`organizations.owner_id`) or holds an `owner` role row in it. Every site that decides whether
/// the directory may touch a seat (`is_exempt`, the dry run, the unknown-seat list) builds on this
/// and nothing else, so they cannot disagree. Founder 2 Nov 2026: owners only, as Slack and Okta
/// do. An `admin` row (`manual` or `idp`) and a custom role with an administrative scope are not
/// exempt. `org` and `user` are SQL expressions of type uuid, never request input.
/// Whether the directory person `su` sits in a live group that a mapping of organization `$1`
/// names: the dry run's "mapped" test (as [`ScimStore::in_mapped_group`] reads it).
const MAPPED_SQL: &str = "EXISTS (SELECT 1 FROM scim_group_members m \
                              JOIN scim_groups g ON g.id = m.group_id AND g.directory_id = m.directory_id \
                              JOIN org_idp_group_roles r ON r.organization_id = $1 \
                               AND r.group_key = COALESCE(g.external_id, g.id::text) \
                             WHERE m.scim_user_id = su.id AND g.deleted_at IS NULL)";

fn exempt_sql(org: &str, user: &str) -> String {
    format!(
        "(EXISTS (SELECT 1 FROM organizations o WHERE o.id = {org} AND o.owner_id = {user}) \
          OR EXISTS (SELECT 1 FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id \
                      WHERE mr.organization_id = {org} AND mr.user_id = {user} AND r.name = 'owner'))"
    )
}

/// [`ScimStore::is_exempt`] on the caller's connection, without the lock (see
/// [`ScimStore::is_exempt_locked_in`] for the one a decision must use).
pub(crate) async fn is_exempt_in(
    conn: &mut PgConnection,
    organization_id: Uuid,
    user_id: Uuid,
) -> Result<bool, Error> {
    sqlx::query_scalar(&format!("SELECT {}", exempt_sql("$1::uuid", "$2::uuid")))
        .bind(organization_id)
        .bind(user_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("read the exemption"))
}

// Where a person STOPS being exempt (the `owner` role row dropped by any writer, `owner_id`
// changed) the recompute worker must look at them again. That is a trigger (migration 099,
// `scim_enqueue_account`), not a call in each writer: the console's role editor, the SSO role
// change, a backendgo seat write and a transfer of ownership all pass through those two places.

/// Whether the organization's directory decides seats now, or will when it resumes: `authoritative`,
/// or `paused` from `authoritative`.
pub(crate) async fn directory_decides_seats_in(
    conn: &mut PgConnection,
    organization_id: Uuid,
) -> Result<bool, Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scim_directories WHERE organization_id = $1 \
            AND (state = 'authoritative' OR (state = 'paused' AND resume_state = 'authoritative')))",
    )
    .bind(organization_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(storage_err("read the directory's state"))
}

fn constraint(e: &sqlx::Error) -> Option<&str> {
    match e {
        sqlx::Error::Database(db) => db.constraint(),
        _ => None,
    }
}

fn is_foreign_key_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.code().as_deref() == Some("23503"))
}

pub struct ScimStore {
    pool: PgPool,
}

impl ScimStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    // ---- directories -------------------------------------------------------------------

    /// Create the organization's directory in `observing` on the caller's transaction.
    pub async fn create_directory_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        created_by: Option<Uuid>,
    ) -> Result<ScimDirectory, CreateDirectoryError> {
        let res = sqlx::query_as::<_, ScimDirectory>(&format!(
            "INSERT INTO scim_directories (organization_id, created_by) VALUES ($1, $2) \
             RETURNING {DIRECTORY_COLUMNS}"
        ))
        .bind(organization_id)
        .bind(created_by)
        .fetch_one(&mut *conn)
        .await;
        match res {
            Ok(d) => Ok(d),
            Err(e) if constraint(&e) == Some("scim_directories_organization_id_key") => {
                Err(CreateDirectoryError::Exists)
            }
            Err(e) if is_foreign_key_violation(&e) => {
                Err(CreateDirectoryError::OrganizationNotFound)
            }
            Err(e) => Err(Error::Storage(format!("Failed to create the directory: {e}")).into()),
        }
    }

    pub async fn directory(&self, id: Uuid) -> Result<Option<ScimDirectory>, Error> {
        sqlx::query_as::<_, ScimDirectory>(&format!(
            "SELECT {DIRECTORY_COLUMNS} FROM scim_directories WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("read the directory"))
    }

    pub async fn directory_for_org(
        &self,
        organization_id: Uuid,
    ) -> Result<Option<ScimDirectory>, Error> {
        sqlx::query_as::<_, ScimDirectory>(&format!(
            "SELECT {DIRECTORY_COLUMNS} FROM scim_directories WHERE organization_id = $1"
        ))
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("read the organization's directory"))
    }

    // ---- tokens ------------------------------------------------------------------------

    /// Create a token on the caller's transaction. The directory row is locked first, so two
    /// concurrent creates cannot both see one live token and both insert a second. `token_hash`
    /// is the SHA-256 hex of the secret.
    pub async fn create_token_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        token_hash: &str,
        label: Option<&str>,
        created_by: Option<Uuid>,
    ) -> Result<ScimToken, CreateTokenError> {
        self.insert_token_in(conn, directory_id, token_hash, label, created_by, None)
            .await
    }

    /// [`create_token_in`](Self::create_token_in) for a setup link: no user is named, the link is,
    /// and the link may have made at most [`LINK_TOKEN_CAP`] tokens (counted under the same lock).
    pub async fn create_link_token_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        token_hash: &str,
        label: Option<&str>,
        link_id: Uuid,
    ) -> Result<ScimToken, CreateTokenError> {
        self.insert_token_in(conn, directory_id, token_hash, label, None, Some(link_id))
            .await
    }

    async fn insert_token_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        token_hash: &str,
        label: Option<&str>,
        created_by: Option<Uuid>,
        via_setup_link: Option<Uuid>,
    ) -> Result<ScimToken, CreateTokenError> {
        let locked: Option<String> =
            sqlx::query_scalar("SELECT state FROM scim_directories WHERE id = $1 FOR UPDATE")
                .bind(directory_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(storage_err("lock the directory"))?;
        let Some(state) = locked else {
            return Err(CreateTokenError::DirectoryNotFound);
        };
        // A setup link's token only watches (T-D2): it is made only while the directory is
        // `observing`, read under the lock the owner's switch also takes, so a link cannot mint
        // for a directory that decides seats (or is paused to go back to deciding them).
        if let Some(link) = via_setup_link {
            if state != DirectoryState::Observing.as_str() {
                return Err(CreateTokenError::NotObserving);
            }
            // The link's row is locked for the rest of the transaction and re-checked live, so a
            // mint cannot land after a revoke or Finish (they update this row), and Finish waits
            // for a mint in flight: the summary it reads afterwards counts the token. The lock
            // order is the directory, then the link; nothing locks them the other way round.
            let live: Option<Uuid> = sqlx::query_scalar(
                "SELECT l.id FROM setup_links l \
                   JOIN scim_directories d ON d.organization_id = l.organization_id \
                  WHERE l.id = $1 AND d.id = $2 AND l.revoked_at IS NULL AND l.expires_at > NOW() \
                    FOR UPDATE OF l",
            )
            .bind(link)
            .bind(directory_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(storage_err("lock the setup link"))?;
            if live.is_none() {
                return Err(CreateTokenError::LinkNotLive);
            }
        }
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM scim_tokens WHERE directory_id = $1 AND revoked_at IS NULL",
        )
        .bind(directory_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("count the directory's tokens"))?;
        if live >= MAX_LIVE_TOKENS {
            return Err(CreateTokenError::TooMany);
        }
        if let Some(link) = via_setup_link {
            let made: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM scim_tokens WHERE via_setup_link = $1")
                    .bind(link)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(storage_err("count the setup link's tokens"))?;
            if made >= LINK_TOKEN_CAP {
                return Err(CreateTokenError::LinkLimit);
            }
        }
        let token = sqlx::query_as::<_, ScimToken>(&format!(
            "INSERT INTO scim_tokens (directory_id, token_hash, label, created_by, via_setup_link) \
             VALUES ($1, $2, $3, $4, $5) RETURNING {TOKEN_COLUMNS}"
        ))
        .bind(directory_id)
        .bind(token_hash)
        .bind(label)
        .bind(created_by)
        .bind(via_setup_link)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("create the token"))?;
        Ok(token)
    }

    /// Revoke one token of the directory on the caller's transaction. `None` when it is not this
    /// directory's, or already revoked.
    pub async fn revoke_token_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        token_id: Uuid,
    ) -> Result<Option<ScimToken>, Error> {
        sqlx::query_as::<_, ScimToken>(&format!(
            "UPDATE scim_tokens SET revoked_at = NOW() \
              WHERE id = $1 AND directory_id = $2 AND revoked_at IS NULL \
          RETURNING {TOKEN_COLUMNS}"
        ))
        .bind(token_id)
        .bind(directory_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("revoke the token"))
    }

    /// [`revoke_token_in`](Self::revoke_token_in) for a setup link: only a token that link made.
    /// Another link's token and a person's are `None`, as if they did not exist.
    pub async fn revoke_link_token_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        token_id: Uuid,
        link_id: Uuid,
    ) -> Result<Option<ScimToken>, Error> {
        sqlx::query_as::<_, ScimToken>(&format!(
            "UPDATE scim_tokens SET revoked_at = NOW() \
              WHERE id = $1 AND directory_id = $2 AND via_setup_link = $3 AND revoked_at IS NULL \
          RETURNING {TOKEN_COLUMNS}"
        ))
        .bind(token_id)
        .bind(directory_id)
        .bind(link_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("revoke the setup link's token"))
    }

    /// The live tokens a setup link made, oldest first. Read on the caller's connection so the
    /// switch to `authoritative` sees them under the directory lock it already holds.
    pub async fn live_link_tokens_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
    ) -> Result<Vec<ScimToken>, Error> {
        sqlx::query_as::<_, ScimToken>(&format!(
            "SELECT {TOKEN_COLUMNS} FROM scim_tokens \
              WHERE directory_id = $1 AND via_setup_link IS NOT NULL AND revoked_at IS NULL \
              ORDER BY created_at, id"
        ))
        .bind(directory_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err("list the setup links' live tokens"))
    }

    pub async fn tokens(&self, directory_id: Uuid) -> Result<Vec<ScimToken>, Error> {
        sqlx::query_as::<_, ScimToken>(&format!(
            "SELECT {TOKEN_COLUMNS} FROM scim_tokens WHERE directory_id = $1 ORDER BY created_at"
        ))
        .bind(directory_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("list the directory's tokens"))
    }

    /// The directory a live token belongs to. A revoked or unknown hash finds nothing.
    pub async fn find_live_token(&self, token_hash: &str) -> Result<Option<TokenAuth>, Error> {
        sqlx::query_as::<_, TokenAuth>(
            "SELECT t.token_hash, t.id AS token_id, d.id AS directory_id, d.organization_id, d.state \
               FROM scim_tokens t JOIN scim_directories d ON d.id = t.directory_id \
              WHERE t.token_hash = $1 AND t.revoked_at IS NULL",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("look up the token"))
    }

    /// Stamp `last_used_at`, at most once a minute per token.
    pub async fn touch_token(&self, token_id: Uuid) -> Result<(), Error> {
        sqlx::query(
            "UPDATE scim_tokens SET last_used_at = NOW() \
              WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL '1 minute')",
        )
        .bind(token_id)
        .execute(&self.pool)
        .await
        .map_err(storage_err("stamp the token"))?;
        Ok(())
    }

    // ---- users -------------------------------------------------------------------------

    /// Insert a directory user on the caller's connection.
    pub async fn insert_user_in(
        &self,
        conn: &mut PgConnection,
        new: &NewScimUser<'_>,
    ) -> Result<ScimUser, UserWriteError> {
        let res = sqlx::query_as::<_, ScimUser>(&format!(
            "INSERT INTO scim_users \
                 (directory_id, user_id, user_name, external_id, work_email, active, display_name, \
                  link_state, resource, deactivated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $6 THEN NULL ELSE NOW() END) \
             RETURNING {USER_COLUMNS}"
        ))
        .bind(new.directory_id)
        .bind(new.user_id)
        .bind(new.user_name)
        .bind(new.external_id)
        .bind(new.work_email)
        .bind(new.active)
        .bind(new.display_name)
        .bind(new.link_state)
        .bind(new.resource)
        .fetch_one(&mut *conn)
        .await;
        res.map_err(map_user_error)
    }

    /// Lock the address for the rest of the caller's transaction, so two directory creates for
    /// one address take turns: the second sees the account the first made.
    pub async fn lock_email_in(&self, conn: &mut PgConnection, email: &str) -> Result<(), Error> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("scim_email:{email}"))
            .execute(&mut *conn)
            .await
            .map_err(storage_err("lock the address"))?;
        Ok(())
    }

    /// The live user of this directory, locked for the rest of the caller's transaction. `None`
    /// for another directory's id and for a deleted user.
    pub async fn live_user_for_update_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ScimUser>, Error> {
        sqlx::query_as::<_, ScimUser>(&format!(
            "SELECT {USER_COLUMNS} FROM scim_users \
              WHERE id = $1 AND directory_id = $2 AND deleted_at IS NULL FOR UPDATE"
        ))
        .bind(id)
        .bind(directory_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("lock the directory user"))
    }

    /// Write a live directory user's projected state and document. `deactivated_at` is stamped
    /// when it turns inactive and cleared when it turns active.
    pub async fn update_user_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        id: Uuid,
        u: &UserUpdate<'_>,
    ) -> Result<Option<ScimUser>, UserWriteError> {
        let res = sqlx::query_as::<_, ScimUser>(&format!(
            "UPDATE scim_users SET user_id = $3, user_name = $4, external_id = $5, \
                    work_email = $6, active = $7, display_name = $8, link_state = $9, \
                    resource = $10, updated_at = NOW(), \
                    deactivated_at = CASE WHEN $7 THEN NULL \
                                          WHEN scim_users.active THEN NOW() \
                                          ELSE scim_users.deactivated_at END \
              WHERE id = $1 AND directory_id = $2 AND deleted_at IS NULL \
          RETURNING {USER_COLUMNS}"
        ))
        .bind(id)
        .bind(directory_id)
        .bind(u.user_id)
        .bind(u.user_name)
        .bind(u.external_id)
        .bind(u.work_email)
        .bind(u.active)
        .bind(u.display_name)
        .bind(u.link_state)
        .bind(u.resource)
        .fetch_optional(&mut *conn)
        .await;
        res.map_err(map_user_error)
    }

    /// Remove a directory user from every group (a deleted user leaves them).
    pub async fn remove_memberships_of_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        scim_user_id: Uuid,
    ) -> Result<u64, Error> {
        let r = sqlx::query(
            "DELETE FROM scim_group_members WHERE directory_id = $1 AND scim_user_id = $2",
        )
        .bind(directory_id)
        .bind(scim_user_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("remove the user from its groups"))?;
        Ok(r.rows_affected())
    }

    /// One live or deleted user of this directory; another directory's id is `None`.
    pub async fn user(&self, directory_id: Uuid, id: Uuid) -> Result<Option<ScimUser>, Error> {
        sqlx::query_as::<_, ScimUser>(&format!(
            "SELECT {USER_COLUMNS} FROM scim_users WHERE id = $1 AND directory_id = $2"
        ))
        .bind(id)
        .bind(directory_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("read the directory user"))
    }

    /// The live users of a directory matching every condition, oldest first, and the total
    /// before paging.
    pub async fn list_users(
        &self,
        directory_id: Uuid,
        query: &UserQuery,
    ) -> Result<(i64, Vec<ScimUser>), Error> {
        fn push_conditions<'a>(
            qb: &mut sqlx::QueryBuilder<'a, sqlx::Postgres>,
            conditions: &'a [UserCond],
        ) {
            for cond in conditions {
                match cond {
                    UserCond::UserName(v) => {
                        qb.push(" AND lower(user_name) = lower(")
                            .push_bind(v)
                            .push(")");
                    }
                    UserCond::ExternalId(v) => {
                        qb.push(" AND external_id = ").push_bind(v);
                    }
                    UserCond::WorkEmail(v) => {
                        qb.push(" AND work_email = ").push_bind(v);
                    }
                    UserCond::Active(v) => {
                        qb.push(" AND active = ").push_bind(*v);
                    }
                    UserCond::DisplayName(v) => {
                        qb.push(" AND lower(display_name) = lower(")
                            .push_bind(v)
                            .push(")");
                    }
                    UserCond::LinkState(v) => {
                        qb.push(" AND link_state = ").push_bind(v);
                    }
                }
            }
        }
        let mut count = sqlx::QueryBuilder::new(
            "SELECT COUNT(*) FROM scim_users WHERE deleted_at IS NULL AND directory_id = ",
        );
        count.push_bind(directory_id);
        push_conditions(&mut count, &query.conditions);
        let total: i64 = count
            .build_query_scalar()
            .fetch_one(&self.pool)
            .await
            .map_err(storage_err("count the directory's users"))?;
        if query.limit <= 0 {
            return Ok((total, Vec::new()));
        }
        let mut list = sqlx::QueryBuilder::new(format!(
            "SELECT {USER_COLUMNS} FROM scim_users WHERE deleted_at IS NULL AND directory_id = "
        ));
        list.push_bind(directory_id);
        push_conditions(&mut list, &query.conditions);
        list.push(" ORDER BY created_at, id OFFSET ")
            .push_bind(query.offset.max(0))
            .push(" LIMIT ")
            .push_bind(query.limit);
        let rows = list
            .build_query_as::<ScimUser>()
            .fetch_all(&self.pool)
            .await
            .map_err(storage_err("list the directory's users"))?;
        Ok((total, rows))
    }

    /// Up to `limit` live directory users of this directory whose work address is `email` (lower
    /// case), oldest first.
    pub async fn live_users_by_email(
        &self,
        directory_id: Uuid,
        email: &str,
        limit: i64,
    ) -> Result<Vec<ScimUser>, Error> {
        sqlx::query_as::<_, ScimUser>(&format!(
            "SELECT {USER_COLUMNS} FROM scim_users \
              WHERE directory_id = $1 AND work_email = $2 AND deleted_at IS NULL \
              ORDER BY created_at, id LIMIT $3"
        ))
        .bind(directory_id)
        .bind(email)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("find the directory user by address"))
    }

    /// The account now proved or linked: every live directory user of this organization that held
    /// it (a `created` user) becomes `linked`. Returns `(directory id, directory user id)` for each,
    /// so the caller can queue them.
    pub async fn mark_linked_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<Vec<(Uuid, Uuid)>, Error> {
        sqlx::query_as(
            "UPDATE scim_users su SET link_state = 'linked', updated_at = NOW() \
               FROM scim_directories d \
              WHERE su.directory_id = d.id AND d.organization_id = $1 AND su.user_id = $2 \
                AND su.deleted_at IS NULL AND su.link_state <> 'linked' \
          RETURNING su.directory_id, su.id",
        )
        .bind(organization_id)
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err("mark the directory user linked"))
    }

    /// A person proved the account that holds `email`: each live `pending_link` directory user of
    /// this organization with that work address now holds the account and is `linked`. A user
    /// whose directory already has another live user holding the account is left as it is.
    /// Returns `(directory id, directory user id)` for each, to queue.
    pub async fn link_pending_by_email_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        email: &str,
        user_id: Uuid,
    ) -> Result<Vec<(Uuid, Uuid)>, Error> {
        sqlx::query_as(
            "UPDATE scim_users su SET user_id = $3, link_state = 'linked', updated_at = NOW() \
               FROM scim_directories d \
              WHERE su.directory_id = d.id AND d.organization_id = $1 AND su.work_email = $2 \
                AND su.link_state = 'pending_link' AND su.deleted_at IS NULL \
                AND NOT EXISTS (SELECT 1 FROM scim_users o \
                                 WHERE o.directory_id = su.directory_id AND o.user_id = $3 \
                                   AND o.deleted_at IS NULL) \
          RETURNING su.directory_id, su.id",
        )
        .bind(organization_id)
        .bind(email)
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err("link the pending directory user"))
    }

    /// The account turned out to be held verified by another person: the organization's directory
    /// users that held it become `conflict` and let go of it.
    pub async fn mark_conflict_for_account(
        &self,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<u64, Error> {
        let r = sqlx::query(
            "UPDATE scim_users su SET link_state = 'conflict', user_id = NULL, updated_at = NOW() \
               FROM scim_directories d \
              WHERE su.directory_id = d.id AND d.organization_id = $1 AND su.user_id = $2 \
                AND su.deleted_at IS NULL",
        )
        .bind(organization_id)
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(storage_err("mark the directory user in conflict"))?;
        Ok(r.rows_affected())
    }

    /// The live directory user of this directory that holds this account, if any.
    pub async fn live_user_for_account(
        &self,
        directory_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<ScimUser>, Error> {
        sqlx::query_as::<_, ScimUser>(&format!(
            "SELECT {USER_COLUMNS} FROM scim_users \
              WHERE directory_id = $1 AND user_id = $2 AND deleted_at IS NULL"
        ))
        .bind(directory_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("find the directory user of the account"))
    }

    /// Whether a person is exempt from the directory in this organization: they own it
    /// (`owner_id`) or hold an `owner` role row, and nobody else. An `admin` row of either
    /// provenance and a custom role with an administrative scope leave the seat in the
    /// directory's hands. Founder 2 Nov 2026: owners only, as Slack and Okta do. Read from the
    /// role rows alone (the legacy `role` text is not consulted). The dry run uses the same
    /// predicate ([`exempt_sql`]).
    pub async fn is_exempt(&self, organization_id: Uuid, user_id: Uuid) -> Result<bool, Error> {
        sqlx::query_scalar(&format!("SELECT {}", exempt_sql("$1::uuid", "$2::uuid")))
            .bind(organization_id)
            .bind(user_id)
            .fetch_one(&self.pool)
            .await
            .map_err(storage_err("read the exemption"))
    }

    /// The exemption, read for a decision on the caller's transaction: the organization row is
    /// taken `FOR SHARE` first (a transfer of ownership holds it `FOR UPDATE`, so one in flight is
    /// waited for and the answer holds until this transaction ends), then the seat row `FOR
    /// UPDATE` (a seat write that drops an `owner` row holds it, and queues the person after it;
    /// see migration 099), then the predicate is read in a fresh statement.
    pub async fn is_exempt_locked_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<bool, Error> {
        sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR SHARE")
            .bind(organization_id)
            .execute(&mut *conn)
            .await
            .map_err(storage_err("lock the organization"))?;
        sqlx::query(
            "SELECT 1 FROM organization_members WHERE organization_id = $1 AND user_id = $2 \
             FOR UPDATE",
        )
        .bind(organization_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("lock the seat"))?;
        is_exempt_in(conn, organization_id, user_id).await
    }

    /// Whether somebody the directory may not touch holds an active seat: matches the exemption
    /// and has `status = 'active'`. Without one, an authoritative directory could deactivate every
    /// person and nobody could pause, resume or switch it back.
    pub async fn has_active_exempt_seat(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
    ) -> Result<bool, Error> {
        sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM organization_members om \
              WHERE om.organization_id = $1 AND om.status = 'active' AND {})",
            exempt_sql("$1::uuid", "om.user_id")
        ))
        .bind(organization_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("read the owners' seats"))
    }

    /// The directory's seat rule, read on the caller's transaction **without a lock**. A rule change
    /// holds the directory row `FOR UPDATE` and then queues every person (`enqueue_all_in`), which
    /// waits on a pending row a request holds; a request that holds its person and waited here for
    /// the directory row would close a lock cycle. Reading the old rule is harmless: the change
    /// queues everyone after it, and the worker applies the new rule then. `None` for an unknown
    /// directory.
    pub async fn seat_rule_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
    ) -> Result<Option<SeatRule>, Error> {
        let rule: Option<String> =
            sqlx::query_scalar("SELECT seat_rule FROM scim_directories WHERE id = $1")
                .bind(directory_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(storage_err("read the seat rule"))?;
        Ok(rule.and_then(|r| SeatRule::parse(&r)))
    }

    /// The directory user, deleted or not, locked for the rest of the caller's transaction. `None`
    /// for another directory's id.
    pub async fn user_any_for_update_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ScimUser>, Error> {
        sqlx::query_as::<_, ScimUser>(&format!(
            "SELECT {USER_COLUMNS} FROM scim_users WHERE id = $1 AND directory_id = $2 FOR UPDATE"
        ))
        .bind(id)
        .bind(directory_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("lock the directory user"))
    }

    /// Whether a live person of the directory holds the account, on the caller's connection.
    pub async fn live_user_holds_account_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        user_id: Uuid,
    ) -> Result<bool, Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scim_users \
              WHERE directory_id = $1 AND user_id = $2 AND deleted_at IS NULL)",
        )
        .bind(directory_id)
        .bind(user_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("find the directory user of the account"))
    }

    /// What the account-suspension rule needs to know about `user_id`, for `organization_id`.
    pub async fn account_reach(
        &self,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<ReachFacts, Error> {
        let (managed, other, phone, health): (bool, bool, bool, bool) = sqlx::query_as(
            "SELECT \
               EXISTS (SELECT 1 FROM users WHERE id = $2 AND managed_by_org_id = $1), \
               EXISTS (SELECT 1 FROM organization_members \
                        WHERE user_id = $2 AND organization_id <> $1 AND status = 'active'), \
               EXISTS (SELECT 1 FROM users WHERE id = $2 AND phone IS NOT NULL) \
                 OR EXISTS (SELECT 1 FROM user_credentials \
                             WHERE user_id = $2 AND credential_type = 'phone' AND detached_at IS NULL), \
               EXISTS (SELECT 1 FROM health_refresh_tokens \
                        WHERE user_id = $2 AND spent_at IS NULL AND absolute_expires_at > NOW()) \
                 OR EXISTS (SELECT 1 FROM consents \
                             WHERE user_id = $2 AND channel = 'health_app' AND withdrawn_at IS NULL)",
        )
        .bind(organization_id)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(storage_err("read the account's reach"))?;
        Ok(ReachFacts {
            managed_by_this_org: managed,
            other_active_seat: other,
            has_phone: phone,
            health_session_or_consent: health,
        })
    }

    /// Suspend the person's active seat because the directory deactivated them, on the caller's
    /// transaction. A seat already suspended (by an administrator) is left as it is. The
    /// `authz_outbox` trigger queues the seat key. Whether this call suspended it.
    pub async fn suspend_seat_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<bool, Error> {
        let r = sqlx::query(
            "UPDATE organization_members SET status = 'suspended', suspended_source = 'directory' \
              WHERE organization_id = $1 AND user_id = $2 AND status = 'active'",
        )
        .bind(organization_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("suspend the seat"))?;
        Ok(r.rows_affected() == 1)
    }

    /// Lift a seat suspension the directory made (and only that kind), on the caller's
    /// transaction. Whether a seat was lifted.
    pub async fn lift_seat_suspension_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<bool, Error> {
        let r = sqlx::query(
            "UPDATE organization_members SET status = 'active', suspended_source = NULL \
              WHERE organization_id = $1 AND user_id = $2 AND status = 'suspended' \
                AND suspended_source = 'directory'",
        )
        .bind(organization_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("lift the seat suspension"))?;
        Ok(r.rows_affected() == 1)
    }

    /// Whether the person's seat is suspended and the directory suspended it.
    pub async fn seat_suspended_by_directory(
        &self,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<bool, Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM organization_members \
              WHERE organization_id = $1 AND user_id = $2 AND status = 'suspended' \
                AND suspended_source = 'directory')",
        )
        .bind(organization_id)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(storage_err("read the seat's suspension"))
    }

    /// The live groups of these directory users.
    pub async fn groups_of_users(
        &self,
        directory_id: Uuid,
        user_ids: &[Uuid],
    ) -> Result<Vec<UserGroupRef>, Error> {
        sqlx::query_as::<_, UserGroupRef>(
            "SELECT m.scim_user_id, g.id AS group_id, g.display_name \
               FROM scim_group_members m JOIN scim_groups g \
                 ON g.id = m.group_id AND g.directory_id = m.directory_id \
              WHERE m.directory_id = $1 AND m.scim_user_id = ANY($2) AND g.deleted_at IS NULL \
              ORDER BY g.display_name, g.id",
        )
        .bind(directory_id)
        .bind(user_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("read the users' groups"))
    }

    /// Set the account a directory user holds and its link state, on the caller's connection.
    /// A second live directory user of the same directory cannot hold the account.
    pub async fn set_link_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        id: Uuid,
        user_id: Option<Uuid>,
        link_state: &str,
    ) -> Result<Option<ScimUser>, UserWriteError> {
        let res = sqlx::query_as::<_, ScimUser>(&format!(
            "UPDATE scim_users SET user_id = $3, link_state = $4, updated_at = NOW() \
              WHERE id = $1 AND directory_id = $2 AND deleted_at IS NULL \
          RETURNING {USER_COLUMNS}"
        ))
        .bind(id)
        .bind(directory_id)
        .bind(user_id)
        .bind(link_state)
        .fetch_optional(&mut *conn)
        .await;
        res.map_err(map_user_error)
    }

    /// Soft-delete a directory user (QE4): `deleted_at` is set and `resource` emptied; the row
    /// keeps `user_id` until erasure. `None` when it is not this directory's or already deleted.
    pub async fn soft_delete_user_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ScimUser>, Error> {
        sqlx::query_as::<_, ScimUser>(&format!(
            "UPDATE scim_users SET deleted_at = NOW(), resource = '{{}}'::jsonb, active = FALSE, \
                    deactivated_at = COALESCE(deactivated_at, NOW()), updated_at = NOW() \
              WHERE id = $1 AND directory_id = $2 AND deleted_at IS NULL \
          RETURNING {USER_COLUMNS}"
        ))
        .bind(id)
        .bind(directory_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("delete the directory user"))
    }

    // ---- groups and members ------------------------------------------------------------

    pub async fn insert_group_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        display_name: &str,
        external_id: Option<&str>,
        resource: &Value,
    ) -> Result<ScimGroup, GroupWriteError> {
        let res = sqlx::query_as::<_, ScimGroup>(&format!(
            "INSERT INTO scim_groups (directory_id, display_name, external_id, resource) \
             VALUES ($1, $2, $3, $4) RETURNING {GROUP_COLUMNS}"
        ))
        .bind(directory_id)
        .bind(display_name)
        .bind(external_id)
        .bind(resource)
        .fetch_one(&mut *conn)
        .await;
        match res {
            Ok(g) => Ok(g),
            Err(e) if constraint(&e) == Some("uq_scim_group_external") => {
                Err(GroupWriteError::ExternalIdTaken)
            }
            Err(e) if is_foreign_key_violation(&e) => Err(GroupWriteError::DirectoryNotFound),
            Err(e) => Err(Error::Storage(format!("Failed to create the group: {e}")).into()),
        }
    }

    /// The live group of this directory, locked for the rest of the caller's transaction. `None`
    /// for another directory's id and for a deleted group.
    pub async fn live_group_for_update_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        id: Uuid,
    ) -> Result<Option<ScimGroup>, Error> {
        sqlx::query_as::<_, ScimGroup>(&format!(
            "SELECT {GROUP_COLUMNS} FROM scim_groups \
              WHERE id = $1 AND directory_id = $2 AND deleted_at IS NULL FOR UPDATE"
        ))
        .bind(id)
        .bind(directory_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("lock the group"))
    }

    /// Write a live group's name, external id and document.
    pub async fn update_group_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        id: Uuid,
        display_name: &str,
        external_id: Option<&str>,
        resource: &Value,
    ) -> Result<Option<ScimGroup>, GroupWriteError> {
        let res = sqlx::query_as::<_, ScimGroup>(&format!(
            "UPDATE scim_groups SET display_name = $3, external_id = $4, resource = $5, \
                    updated_at = NOW() \
              WHERE id = $1 AND directory_id = $2 AND deleted_at IS NULL \
          RETURNING {GROUP_COLUMNS}"
        ))
        .bind(id)
        .bind(directory_id)
        .bind(display_name)
        .bind(external_id)
        .bind(resource)
        .fetch_optional(&mut *conn)
        .await;
        match res {
            Ok(g) => Ok(g),
            Err(e) if constraint(&e) == Some("uq_scim_group_external") => {
                Err(GroupWriteError::ExternalIdTaken)
            }
            Err(e) => Err(Error::Storage(format!("Failed to write the group: {e}")).into()),
        }
    }

    /// Soft-delete a group (its document is emptied; its members leave it). The users who were in
    /// it, so the caller can queue them. `None` when it is not this directory's or already deleted.
    pub async fn soft_delete_group_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        id: Uuid,
    ) -> Result<Option<Vec<Uuid>>, Error> {
        let gone: Option<Uuid> = sqlx::query_scalar(
            "UPDATE scim_groups SET deleted_at = NOW(), resource = '{}'::jsonb, updated_at = NOW() \
              WHERE id = $1 AND directory_id = $2 AND deleted_at IS NULL RETURNING id",
        )
        .bind(id)
        .bind(directory_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("delete the group"))?;
        if gone.is_none() {
            return Ok(None);
        }
        let members: Vec<Uuid> = sqlx::query_scalar(
            "DELETE FROM scim_group_members WHERE directory_id = $1 AND group_id = $2 \
             RETURNING scim_user_id",
        )
        .bind(directory_id)
        .bind(id)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err("remove the group's members"))?;
        Ok(Some(members))
    }

    /// Which of these ids are live users of this directory.
    pub async fn live_user_ids_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        ids: &[Uuid],
    ) -> Result<Vec<Uuid>, Error> {
        sqlx::query_scalar(
            "SELECT id FROM scim_users \
              WHERE directory_id = $1 AND id = ANY($2) AND deleted_at IS NULL",
        )
        .bind(directory_id)
        .bind(ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err("check the group's members"))
    }

    /// Make the group's members exactly `wanted` (live users of this directory, checked by the
    /// caller), on the caller's transaction. What changed.
    pub async fn set_members_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        group_id: Uuid,
        wanted: &[Uuid],
    ) -> Result<MemberChange, Error> {
        let removed: Vec<Uuid> = sqlx::query_scalar(
            "DELETE FROM scim_group_members \
              WHERE directory_id = $1 AND group_id = $2 AND scim_user_id <> ALL($3) \
          RETURNING scim_user_id",
        )
        .bind(directory_id)
        .bind(group_id)
        .bind(wanted)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err("remove group members"))?;
        let added: Vec<Uuid> = sqlx::query_scalar(
            "INSERT INTO scim_group_members (directory_id, group_id, scim_user_id) \
             SELECT $1, $2, u FROM unnest($3::uuid[]) AS u \
             ON CONFLICT (group_id, scim_user_id) DO NOTHING RETURNING scim_user_id",
        )
        .bind(directory_id)
        .bind(group_id)
        .bind(wanted)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err("add group members"))?;
        Ok(MemberChange { added, removed })
    }

    /// The live groups of a directory matching every condition, oldest first, and the total.
    pub async fn list_groups(
        &self,
        directory_id: Uuid,
        query: &GroupQuery,
    ) -> Result<(i64, Vec<ScimGroup>), Error> {
        fn push_conditions<'a>(
            qb: &mut sqlx::QueryBuilder<'a, sqlx::Postgres>,
            conditions: &'a [GroupCond],
        ) {
            for cond in conditions {
                match cond {
                    GroupCond::DisplayName(v) => {
                        qb.push(" AND lower(display_name) = lower(")
                            .push_bind(v)
                            .push(")");
                    }
                    GroupCond::ExternalId(v) => {
                        qb.push(" AND external_id = ").push_bind(v);
                    }
                }
            }
        }
        let mut count = sqlx::QueryBuilder::new(
            "SELECT COUNT(*) FROM scim_groups WHERE deleted_at IS NULL AND directory_id = ",
        );
        count.push_bind(directory_id);
        push_conditions(&mut count, &query.conditions);
        let total: i64 = count
            .build_query_scalar()
            .fetch_one(&self.pool)
            .await
            .map_err(storage_err("count the directory's groups"))?;
        if query.limit <= 0 {
            return Ok((total, Vec::new()));
        }
        let mut list = sqlx::QueryBuilder::new(format!(
            "SELECT {GROUP_COLUMNS} FROM scim_groups WHERE deleted_at IS NULL AND directory_id = "
        ));
        list.push_bind(directory_id);
        push_conditions(&mut list, &query.conditions);
        list.push(" ORDER BY created_at, id OFFSET ")
            .push_bind(query.offset.max(0))
            .push(" LIMIT ")
            .push_bind(query.limit);
        let rows = list
            .build_query_as::<ScimGroup>()
            .fetch_all(&self.pool)
            .await
            .map_err(storage_err("list the directory's groups"))?;
        Ok((total, rows))
    }

    /// A page of the directory's live groups with their member counts and mappings. A mapping is
    /// keyed by the group's external id, else by its own id.
    pub async fn group_summaries(
        &self,
        organization_id: Uuid,
        directory_id: Uuid,
        offset: i64,
        limit: i64,
    ) -> Result<(i64, Vec<GroupSummary>), Error> {
        let (total, groups) = self
            .list_groups(
                directory_id,
                &GroupQuery {
                    conditions: Vec::new(),
                    offset,
                    limit,
                },
            )
            .await?;
        let ids: Vec<Uuid> = groups.iter().map(|g| g.id).collect();
        let counts: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT m.group_id, COUNT(*) FROM scim_group_members m JOIN scim_users u \
                 ON u.id = m.scim_user_id AND u.directory_id = m.directory_id \
              WHERE m.directory_id = $1 AND m.group_id = ANY($2) AND u.deleted_at IS NULL \
              GROUP BY m.group_id",
        )
        .bind(directory_id)
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("count the groups' members"))?;
        let mappings: Vec<GroupMapping> = sqlx::query_as(
            "SELECT g.id, g.group_key, g.role_id, r.name AS role_name, g.grants_admin \
               FROM org_idp_group_roles g JOIN roles r ON r.id = g.role_id \
              WHERE g.organization_id = $1 ORDER BY r.name, g.id",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("read the group mappings"))?;
        Ok((
            total,
            groups
                .into_iter()
                .map(|group| {
                    let key = group
                        .external_id
                        .clone()
                        .unwrap_or_else(|| group.id.to_string());
                    GroupSummary {
                        members: counts
                            .iter()
                            .find(|(id, _)| *id == group.id)
                            .map_or(0, |(_, n)| *n),
                        mappings: mappings
                            .iter()
                            .filter(|m| m.group_key == key)
                            .cloned()
                            .collect(),
                        group,
                    }
                })
                .collect(),
        ))
    }

    /// The live members of these groups, with a label (the user's display name, else its
    /// userName).
    pub async fn members_of_groups(
        &self,
        directory_id: Uuid,
        group_ids: &[Uuid],
    ) -> Result<Vec<GroupMemberRef>, Error> {
        sqlx::query_as::<_, GroupMemberRef>(
            "SELECT m.group_id, u.id AS scim_user_id, COALESCE(u.display_name, u.user_name) AS label \
               FROM scim_group_members m JOIN scim_users u \
                 ON u.id = m.scim_user_id AND u.directory_id = m.directory_id \
              WHERE m.directory_id = $1 AND m.group_id = ANY($2) AND u.deleted_at IS NULL \
              ORDER BY u.created_at, u.id",
        )
        .bind(directory_id)
        .bind(group_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("read the groups' members"))
    }

    pub async fn group(&self, directory_id: Uuid, id: Uuid) -> Result<Option<ScimGroup>, Error> {
        sqlx::query_as::<_, ScimGroup>(&format!(
            "SELECT {GROUP_COLUMNS} FROM scim_groups WHERE id = $1 AND directory_id = $2"
        ))
        .bind(id)
        .bind(directory_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("read the group"))
    }

    /// Add a directory user to a group. Both must belong to `directory_id`: the composite
    /// foreign keys refuse anything else. Adding a member twice changes nothing and returns false.
    pub async fn add_member_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        group_id: Uuid,
        scim_user_id: Uuid,
    ) -> Result<bool, GroupWriteError> {
        let res = sqlx::query(
            "INSERT INTO scim_group_members (directory_id, group_id, scim_user_id) \
             VALUES ($1, $2, $3) ON CONFLICT (group_id, scim_user_id) DO NOTHING",
        )
        .bind(directory_id)
        .bind(group_id)
        .bind(scim_user_id)
        .execute(&mut *conn)
        .await;
        match res {
            Ok(r) => Ok(r.rows_affected() == 1),
            Err(e) if is_foreign_key_violation(&e) => Err(GroupWriteError::ForeignMember),
            Err(e) => Err(Error::Storage(format!("Failed to add the group member: {e}")).into()),
        }
    }

    pub async fn member_ids(&self, directory_id: Uuid, group_id: Uuid) -> Result<Vec<Uuid>, Error> {
        sqlx::query_scalar(
            "SELECT scim_user_id FROM scim_group_members WHERE directory_id = $1 AND group_id = $2",
        )
        .bind(directory_id)
        .bind(group_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("list the group's members"))
    }

    /// Directory users by link state, for the owner's summary (deleted rows are not counted).
    pub async fn user_counts(&self, directory_id: Uuid) -> Result<UserCounts, Error> {
        let rows: Vec<(String, bool, i64)> = sqlx::query_as(
            "SELECT link_state, active, COUNT(*) FROM scim_users \
              WHERE directory_id = $1 AND deleted_at IS NULL GROUP BY link_state, active",
        )
        .bind(directory_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("count the directory's users"))?;
        let mut counts = UserCounts::default();
        for (state, active, n) in rows {
            counts.total += n;
            if active {
                counts.active += n;
            }
            match state.as_str() {
                "pending_create" => counts.pending_create += n,
                "created" => counts.created += n,
                "linked" => counts.linked += n,
                "pending_link" => counts.pending_link += n,
                "unlinked" => counts.unlinked += n,
                "conflict" => counts.conflict += n,
                _ => {}
            }
        }
        Ok(counts)
    }

    /// Live groups of a directory.
    pub async fn group_count(&self, directory_id: Uuid) -> Result<i64, Error> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM scim_groups WHERE directory_id = $1 AND deleted_at IS NULL",
        )
        .bind(directory_id)
        .fetch_one(&self.pool)
        .await
        .map_err(storage_err("count the directory's groups"))
    }

    // ---- recompute queue ---------------------------------------------------------------

    /// The queue's depth and ages across every directory.
    pub async fn queue_stats(&self) -> Result<QueueStats, Error> {
        let (pending, failed, oldest): (i64, i64, Option<i64>) = sqlx::query_as(
            "SELECT COUNT(*) FILTER (WHERE status IN ('pending', 'processing')), \
                    COUNT(*) FILTER (WHERE status = 'failed'), \
                    (EXTRACT(EPOCH FROM (NOW() - MIN(created_at) \
                         FILTER (WHERE status IN ('pending', 'processing')))))::bigint \
               FROM scim_recompute_queue",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(storage_err("read the queue statistics"))?;
        let waiting: Option<i64> = sqlx::query_scalar(
            "SELECT (EXTRACT(EPOCH FROM (NOW() - MIN(u.deactivated_at))))::bigint \
               FROM scim_users u \
              WHERE u.deactivated_at IS NOT NULL AND u.deleted_at IS NULL \
                AND EXISTS (SELECT 1 FROM scim_recompute_queue q \
                             WHERE q.scim_user_id = u.id AND q.status IN ('pending', 'processing'))",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(storage_err("read the oldest waiting deactivation"))?;
        Ok(QueueStats {
            pending,
            failed,
            oldest_pending_secs: oldest.unwrap_or(0).max(0),
            oldest_deactivation_waiting_secs: waiting.unwrap_or(0).max(0),
        })
    }

    /// Claim up to `limit` due rows of **authoritative** directories: pending ones whose time
    /// has come at `now`, and processing ones whose lease ran out. A row of an `observing` or
    /// `paused` directory waits unchanged. Each claimed row is `processing` with one more attempt,
    /// so a change made from now on queues a fresh pending row. `FOR UPDATE SKIP LOCKED`: two
    /// workers never take one row.
    /// `only_directory` limits the claim to one directory (the worker passes `None`; a test that
    /// shares a database with others passes its own).
    pub async fn claim_due(
        &self,
        now: DateTime<Utc>,
        limit: i64,
        only_directory: Option<Uuid>,
    ) -> Result<Vec<QueueRow>, Error> {
        sqlx::query_as::<_, QueueRow>(
            "UPDATE scim_recompute_queue SET status = 'processing', attempts = attempts + 1, \
                    claimed_at = $1 \
              WHERE id IN ( \
                    SELECT q.id FROM scim_recompute_queue q \
                      JOIN scim_directories d ON d.id = q.directory_id \
                     WHERE d.state = 'authoritative' \
                       AND ($4::uuid IS NULL OR q.directory_id = $4) \
                       AND ((q.status = 'pending' AND q.next_attempt_at <= $1) \
                         OR (q.status = 'processing' \
                             AND q.claimed_at < $1 - make_interval(secs => $3))) \
                     ORDER BY q.id LIMIT $2 \
                       FOR UPDATE OF q SKIP LOCKED) \
          RETURNING id, directory_id, scim_user_id, attempts",
        )
        .bind(now)
        .bind(limit)
        .bind(QUEUE_LEASE_SECS as f64)
        .bind(only_directory)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("claim recompute rows"))
    }

    pub async fn mark_done(&self, id: i64) -> Result<(), Error> {
        sqlx::query(
            "UPDATE scim_recompute_queue SET status = 'done', last_error = NULL WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(storage_err("close a recompute row"))?;
        Ok(())
    }

    /// Put a failed row back for `retry_at`, or close it when a newer pending row for the same
    /// user exists (that row computes the current state anyway), so the one-pending-row index
    /// never blocks a retry.
    pub async fn mark_retry(
        &self,
        id: i64,
        error: &str,
        retry_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        let error: String = error.chars().take(500).collect();
        let moved = sqlx::query(
            "UPDATE scim_recompute_queue q SET status = 'pending', next_attempt_at = $3, last_error = $2 \
              WHERE q.id = $1 AND NOT EXISTS ( \
                    SELECT 1 FROM scim_recompute_queue p \
                     WHERE p.scim_user_id = q.scim_user_id AND p.status = 'pending')",
        )
        .bind(id)
        .bind(&error)
        .bind(retry_at)
        .execute(&self.pool)
        .await
        .map_err(storage_err("retry a recompute row"))?;
        if moved.rows_affected() == 0 {
            sqlx::query(
                "UPDATE scim_recompute_queue SET status = 'done', \
                        last_error = 'superseded by a newer change' WHERE id = $1",
            )
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(storage_err("close a superseded recompute row"))?;
        }
        Ok(())
    }

    /// Give up on a row; the daily pass puts its user back.
    pub async fn mark_failed(&self, id: i64, error: &str) -> Result<(), Error> {
        let error: String = error.chars().take(500).collect();
        sqlx::query(
            "UPDATE scim_recompute_queue SET status = 'failed', last_error = $2 WHERE id = $1",
        )
        .bind(id)
        .bind(error)
        .execute(&self.pool)
        .await
        .map_err(storage_err("fail a recompute row"))?;
        Ok(())
    }

    /// The daily pass: every user with a `failed` row gets a fresh pending row (when it has none)
    /// and the failed row is closed, so a row is put back once. Returns how many users.
    pub async fn requeue_failed(&self) -> Result<u64, Error> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin the daily pass"))?;
        let rows: Vec<(i64, Uuid, Uuid)> = sqlx::query_as(
            "UPDATE scim_recompute_queue SET status = 'done', \
                    last_error = 'requeued by the daily pass' \
              WHERE status = 'failed' RETURNING id, directory_id, scim_user_id",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(storage_err("close the failed recompute rows"))?;
        for (_, directory_id, scim_user_id) in &rows {
            self.enqueue_in(&mut tx, *directory_id, *scim_user_id)
                .await?;
        }
        tx.commit()
            .await
            .map_err(storage_err("commit the daily pass"))?;
        Ok(rows.len() as u64)
    }

    /// Queue every live user of the directory (the switch to authoritative, and a mapping or seat
    /// rule change), on the caller's transaction. One pending row per user at most. Returns how
    /// many rows were added.
    pub async fn enqueue_all_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
    ) -> Result<u64, Error> {
        let r = sqlx::query(
            "INSERT INTO scim_recompute_queue (directory_id, scim_user_id) \
             SELECT directory_id, id FROM scim_users \
              WHERE directory_id = $1 AND deleted_at IS NULL \
             ON CONFLICT (scim_user_id) WHERE status = 'pending' DO NOTHING",
        )
        .bind(directory_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("queue every directory user"))?;
        Ok(r.rows_affected())
    }

    /// Whether the person is in at least one group that a mapping names (a mapping is keyed by
    /// the group's external id, else its own id).
    pub async fn in_mapped_group(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        directory_id: Uuid,
        scim_user_id: Uuid,
    ) -> Result<bool, Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM scim_group_members m \
                              JOIN scim_groups g ON g.id = m.group_id AND g.directory_id = m.directory_id \
                              JOIN org_idp_group_roles r ON r.organization_id = $1 \
                               AND r.group_key = COALESCE(g.external_id, g.id::text) \
                             WHERE m.directory_id = $2 AND m.scim_user_id = $3 AND g.deleted_at IS NULL)",
        )
        .bind(organization_id)
        .bind(directory_id)
        .bind(scim_user_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("read the person's mapped groups"))
    }

    /// Make the person's seat what the directory wants, on the caller's transaction (the seat row
    /// is locked): a wanted person without a seat gets one (role `member`); a wanted person whose
    /// seat the **directory** suspended gets it back; an unwanted person's active seat is suspended
    /// (source `directory`). A seat an administrator suspended is never touched. The
    /// `authz_outbox` triggers queue the seat key on a real change.
    pub async fn sync_seat_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        user_id: Uuid,
        wanted: bool,
    ) -> Result<SeatSync, Error> {
        let seat: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT status, suspended_source FROM organization_members \
              WHERE organization_id = $1 AND user_id = $2 FOR UPDATE",
        )
        .bind(organization_id)
        .bind(user_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("lock the seat"))?;
        match (seat, wanted) {
            (None, true) => {
                sqlx::query(
                    "INSERT INTO organization_members (organization_id, user_id, role, status) \
                     VALUES ($1, $2, 'member', 'active') \
                     ON CONFLICT (organization_id, user_id) DO NOTHING",
                )
                .bind(organization_id)
                .bind(user_id)
                .execute(&mut *conn)
                .await
                .map_err(storage_err("make the seat"))?;
                Ok(SeatSync::Created)
            }
            (Some((status, source)), true)
                if status == "suspended" && source.as_deref() == Some("directory") =>
            {
                self.lift_seat_suspension_in(conn, organization_id, user_id)
                    .await?;
                Ok(SeatSync::Lifted)
            }
            (Some((status, _)), false) if status == "active" => {
                self.suspend_seat_in(conn, organization_id, user_id).await?;
                Ok(SeatSync::Suspended)
            }
            _ => Ok(SeatSync::Unchanged),
        }
    }

    /// The role a mapping names, for `organization_id`: its name, whether it belongs to the
    /// organization's own template, and its scopes. `None` for an unknown role id.
    pub async fn role_for_mapping(
        &self,
        organization_id: Uuid,
        role_id: Uuid,
    ) -> Result<Option<MappingRole>, Error> {
        let row: Option<(Uuid, String, Option<bool>)> = sqlx::query_as(&format!(
            "SELECT r.id, r.name, (r.org_type = {}) \
               FROM roles r LEFT JOIN organizations o ON o.id = $1 WHERE r.id = $2",
            crate::organizations::ORG_TEMPLATE_SQL
        ))
        .bind(organization_id)
        .bind(role_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("read the role"))?;
        let Some((id, name, in_template)) = row else {
            return Ok(None);
        };
        let scopes: Vec<String> = sqlx::query_scalar(
            "SELECT s.name FROM organization_role_scopes rs \
               JOIN organization_scopes s ON s.id = rs.scope_id WHERE rs.org_role_id = $1 ORDER BY s.name",
        )
        .bind(role_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("read the role's scopes"))?;
        Ok(Some(MappingRole {
            id,
            name,
            in_template: in_template.unwrap_or(false),
            scopes,
        }))
    }

    /// The organization's group-to-role mappings, with role names.
    pub async fn mappings(&self, organization_id: Uuid) -> Result<Vec<GroupMapping>, Error> {
        sqlx::query_as::<_, GroupMapping>(
            "SELECT g.id, g.group_key, g.role_id, r.name AS role_name, g.grants_admin \
               FROM org_idp_group_roles g JOIN roles r ON r.id = g.role_id \
              WHERE g.organization_id = $1 ORDER BY r.name, g.group_key, g.id",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("read the group mappings"))
    }

    /// Make a mapping (idempotent on group key and role), on the caller's transaction.
    pub async fn upsert_mapping_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        group_key: &str,
        role_id: Uuid,
        grants_admin: bool,
        created_by: Option<Uuid>,
    ) -> Result<GroupMapping, Error> {
        sqlx::query_as::<_, GroupMapping>(
            "WITH m AS (INSERT INTO org_idp_group_roles \
                            (organization_id, group_key, role_id, grants_admin, created_by) \
                        VALUES ($1, $2, $3, $4, $5) \
                        ON CONFLICT (organization_id, group_key, role_id) \
                        DO UPDATE SET grants_admin = EXCLUDED.grants_admin \
                        RETURNING id, group_key, role_id, grants_admin) \
             SELECT m.id, m.group_key, m.role_id, r.name AS role_name, m.grants_admin \
               FROM m JOIN roles r ON r.id = m.role_id",
        )
        .bind(organization_id)
        .bind(group_key)
        .bind(role_id)
        .bind(grants_admin)
        .bind(created_by)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("make the group mapping"))
    }

    /// Delete a mapping of this organization by id, on the caller's transaction. The deleted row.
    pub async fn delete_mapping_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        mapping_id: Uuid,
    ) -> Result<Option<(String, bool)>, Error> {
        sqlx::query_as(
            "DELETE FROM org_idp_group_roles WHERE id = $1 AND organization_id = $2 \
          RETURNING group_key, grants_admin",
        )
        .bind(mapping_id)
        .bind(organization_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("delete the group mapping"))
    }

    /// A mapping or the seat rule changed: the dry run no longer describes what a switch would do,
    /// so the 24 hours start again.
    pub async fn clear_dry_run_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
    ) -> Result<(), Error> {
        sqlx::query("UPDATE scim_directories SET dry_run_at = NULL, dry_run_by = NULL, updated_at = NOW() WHERE id = $1")
            .bind(directory_id)
            .execute(&mut *conn)
            .await
            .map_err(storage_err("clear the dry run"))?;
        Ok(())
    }

    /// The live directory users in the groups a mapping key names (the external id, else the
    /// group's own id).
    pub async fn users_in_groups_keyed_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        group_key: &str,
    ) -> Result<Vec<Uuid>, Error> {
        sqlx::query_scalar(
            "SELECT DISTINCT m.scim_user_id FROM scim_group_members m \
               JOIN scim_groups g ON g.id = m.group_id AND g.directory_id = m.directory_id \
               JOIN scim_users u ON u.id = m.scim_user_id AND u.directory_id = m.directory_id \
              WHERE m.directory_id = $1 AND g.deleted_at IS NULL AND u.deleted_at IS NULL \
                AND COALESCE(g.external_id, g.id::text) = $2",
        )
        .bind(directory_id)
        .bind(group_key)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err("read the group's people"))
    }

    /// The roles the person's groups give: never `owner`, and `admin` only through a mapping that
    /// says `grants_admin`.
    pub async fn desired_role_ids_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        directory_id: Uuid,
        scim_user_id: Uuid,
    ) -> Result<Vec<Uuid>, Error> {
        sqlx::query_scalar(
            "SELECT DISTINCT r.role_id FROM scim_group_members m \
               JOIN scim_groups g ON g.id = m.group_id AND g.directory_id = m.directory_id \
               JOIN org_idp_group_roles r ON r.organization_id = $1 \
                AND r.group_key = COALESCE(g.external_id, g.id::text) \
               JOIN roles ro ON ro.id = r.role_id \
              WHERE m.directory_id = $2 AND m.scim_user_id = $3 AND g.deleted_at IS NULL \
                AND ro.name <> 'owner' AND (ro.name <> 'admin' OR r.grants_admin)",
        )
        .bind(organization_id)
        .bind(directory_id)
        .bind(scim_user_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(storage_err("read the roles the person's groups give"))
    }

    /// Make the person's `idp` role rows exactly `desired`, on the caller's transaction: rows the
    /// directory wrote and no longer wants go; wanted ones are added. A `manual` row is never
    /// touched (a wanted role the person already holds manually stays manual), and the legacy
    /// `role` and `roles` columns follow. Whether any row changed.
    pub async fn sync_idp_roles_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        user_id: Uuid,
        desired: &[Uuid],
    ) -> Result<bool, Error> {
        let removed = sqlx::query(
            "DELETE FROM organization_member_roles \
              WHERE organization_id = $1 AND user_id = $2 AND granted_via = 'idp' \
                AND role_id <> ALL($3)",
        )
        .bind(organization_id)
        .bind(user_id)
        .bind(desired)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("remove the directory's roles"))?
        .rows_affected();
        let added = sqlx::query(
            "INSERT INTO organization_member_roles (organization_id, user_id, role_id, granted_via) \
             SELECT $1, $2, r, 'idp' FROM unnest($3::uuid[]) AS r ON CONFLICT DO NOTHING",
        )
        .bind(organization_id)
        .bind(user_id)
        .bind(desired)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("add the directory's roles"))?
        .rows_affected();
        if removed + added > 0 {
            crate::organizations::sync_legacy_member_columns(conn, organization_id, user_id)
                .await?;
        }
        Ok(removed + added > 0)
    }

    /// `(status, suspended_source)` of the person's seat.
    pub async fn seat_state(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<(String, Option<String>)>, Error> {
        sqlx::query_as(
            "SELECT status, suspended_source FROM organization_members \
              WHERE organization_id = $1 AND user_id = $2",
        )
        .bind(organization_id)
        .bind(user_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("read the seat"))
    }

    /// What a switch to authoritative would do under `seat_rule`, without changing anything.
    pub async fn dry_run(
        &self,
        organization_id: Uuid,
        directory_id: Uuid,
        seat_rule: SeatRule,
    ) -> Result<DryRunReport, Error> {
        // One row per live directory person who holds an account.
        let held_sql = format!(
            "SELECT su.active, {mapped}, \
                    EXISTS (SELECT 1 FROM organization_members om \
                             WHERE om.organization_id = $1 AND om.user_id = su.user_id \
                               AND om.status = 'active'), \
                    {exempt} \
               FROM scim_users su \
              WHERE su.directory_id = $2 AND su.deleted_at IS NULL AND su.user_id IS NOT NULL \
                AND su.link_state IN ('created', 'linked')",
            mapped = MAPPED_SQL,
            exempt = exempt_sql("$1::uuid", "su.user_id"),
        );
        // One row per live directory person who holds an account.
        let held: Vec<(bool, bool, bool, bool)> = sqlx::query_as(&held_sql)
            .bind(organization_id)
            .bind(directory_id)
            .fetch_all(&self.pool)
            .await
            .map_err(storage_err("read the dry run"))?;
        let mut report = DryRunReport::default();
        for (active, mapped, has_active_seat, exempt) in held {
            if exempt {
                report.exempt += 1;
                continue;
            }
            let wanted = active && (seat_rule == SeatRule::All || mapped);
            if wanted && !has_active_seat {
                report.would_create_seat += 1;
            } else if !wanted && has_active_seat {
                report.would_suspend += 1;
            }
        }
        // People the directory stored while it only observed (`pending_create`) hold no account
        // yet. The recompute worker matches each again at the switch and, when no account holds
        // the address (and the domain is still approved), creates the managed account whether or
        // not the seat rule wants the person; it then gives the seat the rule wants. Counting
        // only the holders (as this once did) said 0 for the common first switch.
        let pending_sql = format!(
            "SELECT su.active, {mapped} \
               FROM scim_users su \
              WHERE su.directory_id = $2 AND su.deleted_at IS NULL AND su.user_id IS NULL \
                AND su.link_state = 'pending_create' AND su.work_email IS NOT NULL \
                AND split_part(su.work_email, '@', 2) IN \
                    (SELECT lower(dv.domain) FROM domain_verifications dv \
                      WHERE dv.organization_id = $1 AND dv.verified AND dv.approved_at IS NOT NULL) \
                AND NOT EXISTS (SELECT 1 FROM users u WHERE lower(u.email) = su.work_email \
                                   AND u.status <> 'deleted') \
                AND NOT EXISTS (SELECT 1 FROM user_credentials c JOIN users u ON u.id = c.user_id \
                                 WHERE c.credential_type = 'email' \
                                   AND c.identifier_normalized = su.work_email \
                                   AND c.detached_at IS NULL AND u.status <> 'deleted')",
            mapped = MAPPED_SQL,
        );
        let pending: Vec<(bool, bool)> = sqlx::query_as(&pending_sql)
            .bind(organization_id)
            .bind(directory_id)
            .fetch_all(&self.pool)
            .await
            .map_err(storage_err("read the dry run's pending people"))?;
        for (active, mapped) in pending {
            report.would_create_account += 1;
            if active && (seat_rule == SeatRule::All || mapped) {
                report.would_create_seat += 1;
            }
        }
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(storage_err("read the setup links' tokens"))?;
        report.setup_link_tokens = self.live_link_tokens_in(&mut conn, directory_id).await?;
        drop(conn);
        let counts = self.user_counts(directory_id).await?;
        report.pending_link = counts.pending_link;
        report.conflict = counts.conflict;
        let unknown_where = "om.organization_id = $1 AND om.status = 'active' \
             AND NOT EXISTS (SELECT 1 FROM scim_users su WHERE su.directory_id = $2 \
                               AND su.user_id = om.user_id AND su.deleted_at IS NULL)";
        report.unknown_seat_total = sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM organization_members om WHERE {unknown_where}"
        ))
        .bind(organization_id)
        .bind(directory_id)
        .fetch_one(&self.pool)
        .await
        .map_err(storage_err("count the unknown seats"))?;
        report.unknown_seats = sqlx::query_as::<_, UnknownSeat>(&format!(
            "SELECT om.user_id, u.email, \
                    {exempt} AS exempt \
               FROM organization_members om JOIN users u ON u.id = om.user_id \
              WHERE {unknown_where} ORDER BY om.joined_at, om.user_id LIMIT 100",
            exempt = exempt_sql("$1::uuid", "om.user_id"),
        ))
        .bind(organization_id)
        .bind(directory_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("list the unknown seats"))?;
        Ok(report)
    }

    /// Stamp the dry run (when and by whom), on the caller's transaction.
    pub async fn stamp_dry_run_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        by: Uuid,
    ) -> Result<(), Error> {
        sqlx::query("UPDATE scim_directories SET dry_run_at = NOW(), dry_run_by = $2, updated_at = NOW() WHERE id = $1")
            .bind(directory_id)
            .bind(by)
            .execute(&mut *conn)
            .await
            .map_err(storage_err("stamp the dry run"))?;
        Ok(())
    }

    /// Whether an organization auto-join (JIT) domain is set.
    pub async fn has_jit_domain(&self, organization_id: Uuid) -> Result<bool, Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM organization_jit_domains WHERE organization_id = $1)",
        )
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await
        .map_err(storage_err("read the auto-join domains"))
    }

    /// The directory, locked for the rest of the caller's transaction.
    pub async fn directory_for_update_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
    ) -> Result<Option<ScimDirectory>, Error> {
        sqlx::query_as::<_, ScimDirectory>(&format!(
            "SELECT {DIRECTORY_COLUMNS} FROM scim_directories WHERE id = $1 FOR UPDATE"
        ))
        .bind(directory_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("lock the directory"))
    }

    /// Move a (locked) directory to `state` with the `resume_state` the move needs, stamping
    /// `authoritative_at` and `authoritative_by` when it becomes authoritative.
    pub async fn set_state_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        state: DirectoryState,
        resume_state: Option<DirectoryState>,
        by: Uuid,
    ) -> Result<ScimDirectory, Error> {
        sqlx::query_as::<_, ScimDirectory>(&format!(
            "UPDATE scim_directories SET state = $2, resume_state = $3, updated_at = NOW(), \
                    authoritative_at = CASE WHEN $2 = 'authoritative' THEN NOW() ELSE authoritative_at END, \
                    authoritative_by = CASE WHEN $2 = 'authoritative' THEN $4 ELSE authoritative_by END \
              WHERE id = $1 RETURNING {DIRECTORY_COLUMNS}"
        ))
        .bind(directory_id)
        .bind(state.as_str())
        .bind(resume_state.map(DirectoryState::as_str))
        .bind(by)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err("move the directory"))
    }

    /// Change the seat rule (and clear the dry run), on the caller's transaction.
    pub async fn set_seat_rule_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        rule: SeatRule,
    ) -> Result<(), Error> {
        sqlx::query("UPDATE scim_directories SET seat_rule = $2, dry_run_at = NULL, dry_run_by = NULL, updated_at = NOW() WHERE id = $1")
            .bind(directory_id)
            .bind(rule.as_str())
            .execute(&mut *conn)
            .await
            .map_err(storage_err("change the seat rule"))?;
        Ok(())
    }

    /// Failed queue rows of a directory (the owner's console shows the count).
    pub async fn failed_count(&self, directory_id: Uuid) -> Result<i64, Error> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM scim_recompute_queue WHERE directory_id = $1 AND status = 'failed'",
        )
        .bind(directory_id)
        .fetch_one(&self.pool)
        .await
        .map_err(storage_err("count the failed recomputes"))
    }

    /// Queue one recompute for a directory user: a second change while a row is pending queues
    /// nothing. Returns true when a row was added. The queue row names the user through the
    /// composite key, so a user of another directory is refused.
    pub async fn enqueue_in(
        &self,
        conn: &mut PgConnection,
        directory_id: Uuid,
        scim_user_id: Uuid,
    ) -> Result<bool, Error> {
        let r = sqlx::query(
            "INSERT INTO scim_recompute_queue (directory_id, scim_user_id) VALUES ($1, $2) \
             ON CONFLICT (scim_user_id) WHERE status = 'pending' DO NOTHING",
        )
        .bind(directory_id)
        .bind(scim_user_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("queue the recompute"))?;
        Ok(r.rows_affected() == 1)
    }

    /// Pending queue rows of a directory.
    pub async fn pending_count(&self, directory_id: Uuid) -> Result<i64, Error> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM scim_recompute_queue WHERE directory_id = $1 AND status = 'pending'",
        )
        .bind(directory_id)
        .fetch_one(&self.pool)
        .await
        .map_err(storage_err("count the pending recomputes"))
    }

    // ---- request errors ----------------------------------------------------------------

    /// Record a failed SCIM request. Holds no attribute value and no address.
    pub async fn record_request_error(&self, e: &NewRequestError<'_>) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO scim_request_errors \
                 (directory_id, token_id, method, route, status, scim_type, detail) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(e.directory_id)
        .bind(e.token_id)
        .bind(e.method)
        .bind(e.route)
        .bind(e.status)
        .bind(e.scim_type)
        .bind(e.detail)
        .execute(&self.pool)
        .await
        .map_err(storage_err("record the request error"))?;
        Ok(())
    }

    /// The newest request errors of a directory, newest first.
    pub async fn last_request_errors(
        &self,
        directory_id: Uuid,
        limit: i64,
    ) -> Result<Vec<ScimRequestError>, Error> {
        sqlx::query_as::<_, ScimRequestError>(
            "SELECT id, directory_id, token_id, at, method, route, status, scim_type, detail \
               FROM scim_request_errors WHERE directory_id = $1 ORDER BY at DESC, id DESC LIMIT $2",
        )
        .bind(directory_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_err("read the request errors"))
    }
}

fn map_user_error(e: sqlx::Error) -> UserWriteError {
    match constraint(&e) {
        Some("uq_scim_users_user_name") => UserWriteError::UserNameTaken,
        Some("uq_scim_users_external") => UserWriteError::ExternalIdTaken,
        Some("uq_scim_users_account") => UserWriteError::AccountTaken,
        _ if is_foreign_key_violation(&e) => UserWriteError::DirectoryNotFound,
        _ => Error::Storage(format!("Failed to write the directory user: {e}")).into(),
    }
}
