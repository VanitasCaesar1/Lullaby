# Bulk user import with password hashes

*   **Author:** Claude Code (EGM design template), for the Treato founders
*   **Status:** **Deferred, do not build as written** (6 Nov 2026). Two fresh-context reviews were run against `main` at `53eae77`: a design critique and a codebase check. Their verdicts were "not approvable" and "not ready". Revision 1 (2026-11-01) stays below for reference. Before any revision 2:
    *   **A real source must be named** (Q-I1). No customer has asked to migrate a password store.
    *   **The importer keeps a working key** (design B1). An imported password must work at most once, with a code to the person's own address and a forced new password.
    *   **Accounts can be hijacked before their owner arrives** (design B2). Contacts are imported unverified, with no phone sign-in until proven.
    *   **"No clinic creates accounts for its patients" must be structural, not a checkbox** (design B3). For example, only addresses on a contracted organisation's verified domain, and no phone-only rows.
    *   **Imported people need a breach check and a way out.** Run the breach check at first sign-in, send a mandatory notice with a "delete this" link, and erase unclaimed accounts.
    *   **The import's output must not leak.** No `exists` in the downloadable report, and no `public_metadata` or `external_id` in v1.
    *   **The design is stale against the code.** The stored-hash cost ceilings in I1 already exist in `crates/auth/src/password.rs` (`parse_stored`, `HashRefusal`), so revision 2 must extend that parser, not add a second one. Since 30 Oct a password needs a proven address. And the per-IP admin rate tier (30 a minute) caps the batch rate.
    *   **Simpler options come first:** SSO with automatic account creation (JIT) or bulk invitations for an organisation's staff, and an operator-run one-off migration for a store Treato runs.
*   **Date:** 2026-11-01
*   **Parent:** `docs/PARITY_PLAN.md` Wave 2 item 1 ("bulk export as CSV; bulk import with password hashes (needs design)"); `docs/USER_METADATA.md` (create and invite, metadata, export); `docs/ADMIN_CONSOLE_SECURITY.md` (step-up, audit actor); `docs/designs/console-access.md`; the sibling addendum `docs/designs/console-team-roles-and-custom-roles.md` (the route table that decides who may import). Clerk and WorkOS both offer import with hashes; the vendor side is product knowledge, not re-checked.
*   **Evidence level:** source read on local `main` at `ae4e469` (1 Nov 2026; `e828d74` landed while this was written) in a working tree that holds another agent's uncommitted edits. Read: `crates/auth/src/password.rs` (all of it), `crates/api/src/handlers/admin_users.rs` (`create_user` 410-560, `build_account`, `send_invitation`, `export_users`, `check_target`, the metadata checks), `login.rs` (the password path 680-830, the unknown-identifier hash 430), `phone.rs` 714, `account.rs`, `reauth.rs`, `password_change.rs`, `sign_in_breach.rs` (by reference), `crates/storage/src/users.rs` (`create_in`, `stats`), `user_admin.rs`, `credentials.rs` (`create_in`), `crates/common/src/user.rs` (`has_password`), `mobile_auth.rs` (`valid_idempotency_key`, `valid_step_up_purpose`), `audit.rs` (keys), `Cargo.toml` and `Cargo.lock` (which crates exist), `console_guard.rs` (`ConsolePurpose`, step-up rules). Not read: crates.io pages for `csv`, `bcrypt` and `pbkdf2` (versions, maintenance and licences are I1's and I3's to read), any real source system's export format, and the legal text of the DPDP Act. No code was built or run. Source is not deployment proof.

## Overview

An administrator should be able to move a population of people who already have accounts elsewhere (a legacy login store, or the staff of a hospital that is switching to Treato ID) into Treato ID **without making them choose new passwords**. The file carries each person's contact, name and the **password hash** their old system stored; Treato ID stores it as it is, verifies it at their first sign-in, and replaces it with its own Argon2id hash the moment it has verified it. Nobody is mailed a reset link they may ignore, and no plaintext password ever passes through anyone's hands.

The work has three parts: (1) teach `PasswordService` to verify the formats migrations actually bring (bcrypt and PBKDF2 beside the Argon2 it verifies today), with hard ceilings on the cost parameters in a stored hash, and to upgrade the stored hash on the first correct sign-in; (2) an import API with a **dry run**, per-row results, a **batch** that spends one step-up proof and takes chunks of up to 500 rows with idempotency keys, and an audit trail with no values in it; (3) the console screen and the DPDP handling around it.

It is **not** a way for a clinic to create accounts for its patients. A patient owns their identity (founder, 22 Oct 2026); an import never creates a seat, never names an organization, and the batch carries an attestation that says so.

## Problem (from the code as it is)

*   **What Treato ID can verify today.** `PasswordService::verify` (`crates/auth/src/password.rs` 82-100) parses the stored string with `argon2::password_hash::PasswordHash::new` and calls `Argon2::default().verify_password`. The algorithm, version and cost come from the stored string. So it verifies **only the Argon2 family**: `$argon2id$`, `$argon2i$` and `$argon2d$` PHC strings (version 0x10 or 0x13) at **any** `m`, `t`, `p` the crate accepts. Anything else is `Ok(false)` ("Invalid credentials") if it parses as PHC and `Err(Validation("Invalid password hash"))` if it does not, which the login handler turns into a `500` (`login.rs` 694-705). A bcrypt (`$2b$`), PBKDF2, scrypt or a bare hex digest stored in `users.password_hash` would silently never sign anyone in.
*   **No ceiling on a stored hash's cost.** Because the cost is read from the string, a hash with `m=4194304` (4 GiB) makes one login allocate 4 GiB; the global semaphore (`hash_permits`, at least 2) bounds how many run at once, not how big each is. Today nothing but a hand-edited row can plant one; an import would make it one request away.
*   **No rehash.** There is no "needs rehash" check anywhere. `login.rs` 694 verifies and moves on; the constants `ARGON2_M_COST_KIB` 19,456, `T` 2, `P` 1 are used only by `hash`. A weaker or foreign hash would stay for ever.
*   **One account can be created at a time, and it takes a plaintext password.** `POST /admin/users` (`admin_users.rs` 410-560) accepts a plaintext `password`, checks the policy and the breach list, hashes it, sets `must_reset_password` (the person must choose another at first sign-in), and cleans up a half-made account by deleting it (`create_user` 515-545). `build_account` writes the credential rows and can mark them verified; there is no connection-scoped variant, so a row cannot be one transaction. `UserStore::create_in` and `CredentialStore::create_in` exist on a `PgConnection` (used by `sso_flow::commit`), `UserAdminStore::add_contact_credential` does not have one.
*   **Duplicate detection is split.** `contact_taken` (`admin_users.rs` 285-315) checks `users.email` or `users.phone` and then a **verified** credential row; unverified credential rows do not block. A unique violation on create is `UserAlreadyExists`.
*   **No batch, no per-row result, no idempotency.** There is no import route, no table, and no `Idempotency-Key` handling on the console. `valid_idempotency_key` (22 to 200 printable ASCII characters, `mobile_auth.rs`) exists for Health's flows.
*   **Step-up is one proof for one request.** The Wave 2 repair finding 5 (a bulk suspend spending one proof on N requests so only the first user was suspended, fixed in `75ba999`) says what to avoid; `POST /admin/users/bulk-status` takes up to 100 accounts under one proof by design.
*   **The export has no hash, by rule.** `docs/USER_METADATA.md`: "No password hash, secret, token or metadata" in `GET /admin/users/export`. An import is the opposite direction and has to keep the same discipline: no hash in a response, a log or an audit row.
*   **Dependencies.** `Cargo.lock` has `argon2` and `sha1` but no `csv`, `bcrypt`, `pbkdf2` or `scrypt` crate; the CSV export is hand-written (`csv_field`).

## Goals

*   An Admin can import up to 25,000 people per batch from JSON or CSV, in chunks of at most 500 rows, after a dry run of every chunk, spending one step-up proof per batch.
*   A person whose hash is argon2, bcrypt or PBKDF2 (SHA-256 or SHA-512) signs in with their old password; the stored hash becomes Argon2id on that sign-in, once, safely under concurrency.
*   Every row has an outcome (`created`, `exists`, `conflict`, `invalid` with a code, `duplicate_in_file`); a failed row never stops the others; a retried chunk returns the same answer and creates nothing twice.
*   An import never changes an existing account: not its password, contacts, verification or metadata.
*   No hash, no password and no contact value appears in a response (after the dry run's own echo of row numbers), a log line, an audit row or a result table.
*   Hostile hash parameters cannot make a login take unbounded memory or time.

## Non-Goals

*   **Importing patients for a clinic, seats, organizations, roles or memberships.** Rows have no such columns; an unknown column is refused. People join organizations by invitation (Wave 2).
*   **Updating existing accounts** ("upsert"). An existing account is `exists` and untouched.
*   **Importing MFA factors, passkeys, sessions or tokens.**
*   **A fully general hash zoo.** Not in v1: scrypt, Firebase's modified scrypt, `ssha`, MD5, SHA-1 and unsalted digests (the last three are **refused as unsafe**, not "not yet"). Q-I1.
*   **Sending any SMS.** No new SMS feature (founder, 29 Oct 2026); a phone number is stored (and may be marked verified) and nothing is sent to it.
*   **Streaming or background jobs.** A batch is a sequence of requests the console drives; there is no server-side job queue and no file stored on the server.
*   **A user-facing import** (self-service migration). Admin console only.
*   **Re-hashing everyone proactively.** Hashes upgrade at sign-in; nobody's plaintext is available otherwise.

## Critical User Journeys (CUJs)

### CUJ 1: Moving a hospital's staff

*   **Given**: Apollo is switching to Treato ID. Its IT lead exported 3,200 staff from the old directory with bcrypt hashes. A Treato admin, Kavya, holds the console role `admin` and a passkey.
*   **When**: she opens Users, Import, picks the file, maps the columns, and the console splits it into seven chunks of at most 500 rows and dry-runs each. The report says 3,171 would be created, 22 already have accounts, 5 rows are invalid (row numbers and codes, no values). She fixes the five, confirms with her passkey and states the basis and the source system. The console opens the batch and applies the chunks.
*   **Then**: 3,193 accounts exist with a bcrypt hash and the contacts marked as the file said; each is audited as created by Kavya through an import. An hour later Dr. Rao signs in with her old password; the server verifies the bcrypt hash and writes an Argon2id one.

### CUJ 2: The same file again

*   **Given**: the console crashed after chunk 4.
*   **When**: Kavya reopens, the console resends chunk 4 with the same idempotency key.
*   **Then**: the stored per-row results come back (`created`, `exists`, `invalid` as before) and no account is created twice; chunks 5 to 7 then run.

### CUJ 3: A row collides with a real person

*   **Given**: row 812 carries `priya@apollo.in` and a hash; Priya already has a Treato account with a different password.
*   **When**: the chunk runs.
*   **Then**: the row is `exists`; her password, email and verification are exactly as before. An import cannot be used to set a password on someone else's account.

### CUJ 4: A hostile hash

*   **Given**: a file whose row carries an argon2 hash with `m=4294967295`.
*   **When**: the dry run reads it.
*   **Then**: that row is `invalid` with `hash_cost_too_high`; it is never stored. The same ceilings apply to a hash found in the database by another route (`verify` refuses it without allocating).

### CUJ 5: Checking the mapping before committing

*   **Given**: Kavya is not sure the PBKDF2 columns were converted correctly.
*   **When**: she types a known test password for row 3 into the dry run's "check a sample" box.
*   **Then**: the answer is `matches: true` or `false`; the password is never stored or logged; the box is rate limited.

## Technical Plan (Architecture)

### I.1 What can be verified, and the ceilings

A new module `crates/auth/src/password_legacy.rs` and `PasswordService::verify` dispatching on the stored string's prefix:

| Prefix | Format | Verifier | Ceilings enforced at import **and** at verify |
|---|---|---|---|
| `$argon2id$`, `$argon2i$`, `$argon2d$` | PHC | the existing `argon2` path | `m` at most 65,536 KiB (64 MiB), `t` at most 10, `p` at most 8; version 0x10 or 0x13; salt 8 to 64 bytes; output 16 to 64 bytes |
| `$2a$`, `$2b$`, `$2y$` | bcrypt modular crypt, exactly 60 characters | the `bcrypt` crate | cost 6 to 14 (`$2x$`, `$2$` and costs outside refused) |
| `$pbkdf2-sha256$`, `$pbkdf2-sha512$` | PHC (`i=<n>`, optional `l=<n>`) | the `pbkdf2` crate with `hmac` and `sha2` (in tree) | iterations 10,000 to 1,000,000; salt 8 to 64 bytes; output 16 to 64 bytes |

Everything else is `unsupported_hash_algorithm`; unsalted or fast digests (`md5`, `sha1`, `sha256` bare hex, `{SSHA}`) are `hash_not_acceptable`. v1 takes only **self-describing strings** (PHC or modular crypt), so a source that stores salt, iterations and digest in separate fields (Keycloak) is converted to a PHC string in file preparation; `docs/USER_IMPORT.md` shows the conversions and the import tool never invents a parameter. Maximum hash length 200 bytes, no NUL, printable ASCII.

*   **Parse once, in one place.** `LegacyHash::parse(&str) -> Result<LegacyHash, HashRefusal>` returns the kind and parameters or a refusal with a stable code (`unsupported_hash_algorithm`, `hash_not_acceptable`, `invalid_hash_format`, `hash_cost_too_high`, `hash_cost_too_low`). The importer and `verify` both call it, so what the importer accepts is exactly what login can verify, and the ceilings cannot drift apart.
*   **`verify` is hardened for every stored hash.** It calls `LegacyHash::parse` first; a hash over a ceiling answers `Ok(false)` after logging a warning with the user id (never the hash), **without allocating**. This closes today's hole for a hand-planted row as well. The unknown-identifier path (`UNKNOWN_IDENTIFIER_HASH`, `login.rs` 430) is unchanged.
*   **bcrypt's 72-byte limit** is the source system's behaviour: the first 72 bytes of the password are used, as the libraries that produced the hash did; a test pins it. The service's own 1,024-byte cap stays.
*   **`PasswordService::needs_rehash(&str) -> bool`** is true unless the string starts with our exact prefix (`$argon2id$v=19$m=19456,t=2,p=1$`, the one `hash_uses_pinned_argon2id_params` pins). A cheaper or foreign hash is upgraded; an Argon2id at our parameters is not.
*   **New dependencies** (`bcrypt`, `pbkdf2`, with a one-line reason each in the manifest; `hmac` and `sha2`, `subtle` already in the tree for constant-time comparison): maintained RustCrypto or widely used crates, not hand-written primitives, per the repo's rule. Their current versions, licences (`THIRD_PARTY_LICENSES.md` is updated) and `cargo audit` result are read in I1; this revision did not read crates.io.

### I.2 Rehash on the first correct sign-in

At the two password sign-in sites that already hold the plaintext after a correct verify, `login.rs` 694 and the phone-with-password path `phone.rs` 714:

1.  `if PasswordService::needs_rehash(&user.password_hash)`, hash the **verified** plaintext with `hash_async` (the global semaphore applies) and write it with **compare-and-swap**: `UPDATE users SET password_hash = $new, updated_at = NOW() WHERE id = $1 AND password_hash = $old`. Two concurrent sign-ins both compute; one row matches; the other updates nothing and is not an error (the repo's "atomic consumes" rule).
2.  A failure to rehash (a database error, the semaphore closed) is logged with the user id and does **not** fail the sign-in: the person typed the right password. The next sign-in tries again.
3.  The rehash happens after the password is verified and before the MFA gate, because the password is correct either way; a wrong password never reaches it. It does not touch `password_changed_at` (the person did not change anything), `must_reset_password` or the lockout book.
4.  Other verify sites (`account.rs` 239 and 255, `email_change.rs` 253, `reauth.rs` 192, `account_deletion_otp.rs` 426, `password_change.rs` 184) call `verify_async`, which now understands legacy hashes, and do **not** rehash (they are not sign-ins; the next sign-in will). A change-password on an imported account verifies the old one with the legacy verifier and writes an Argon2id hash through the existing path.

### I.3 The file: columns, rows, errors

**Formats.** `application/json` body `{"rows": [ {...}, ... ]}` or `text/csv` with a header row, UTF-8 (a BOM is ignored), comma separated, RFC 4180 quoting. Parsed with the `csv` crate (added in I3 with a reason; the existing export is hand-written and has no reader) or `serde_json`; nothing else. Row 1 of a CSV is the header and the first data row is **row 1** in every result.

**Columns** (JSON keys are the same). All optional except that a row needs `email` or `phone`:

| Column | Rule |
|---|---|
| `email` | cleaned like `POST /admin/users` (`clean_email`: lowercased, at most 254 characters, one `@`); not `@treato.local` |
| `phone` | cleaned like `clean_phone`, E.164 |
| `name` | at most 100 characters (`clean_name`) |
| `email_verified`, `phone_verified` | booleans (`true/false/1/0/yes/no`), `true` only with the matching contact |
| `password_hash` | one of I.1's formats; absent means a passwordless account (a code, a link or a passkey) |
| `must_reset_password` | boolean, default `false` (Q-I3); `true` makes the first correct password go through `/login/password-change` as `POST /admin/users` does |
| `external_id` | opaque text at most 200 characters, kept in `private_metadata.import.external_id` and used for nothing else (not for matching) |
| `public_metadata`, `private_metadata` | JSON objects within the existing limits (1,024 and 4,096 bytes, depth 6). The key `import` is **reserved** in `private_metadata` (the server writes `{batch, external_id}` there); a row that sets it is `invalid_metadata` |

An unknown column, a duplicate column, an over-long cell (4 KiB) or a body over 1 MiB is `400 invalid_import` for the request, not a row error. A seat, organization, role or password (plaintext) column is an unknown column by this rule.

**Row result codes** (stable; the console maps them to text): outcomes `created`, `exists` (an account already holds the email or the phone, or a verified credential row does: `contact_taken`), `conflict` (the email belongs to one account and the phone to another), `duplicate_in_file` (a later row with an email or phone an earlier row of **this chunk** already used; across chunks the second is `exists`), `invalid` with `code` one of `contact_required`, `invalid_email`, `invalid_phone`, `name_too_long`, `verified_without_contact`, `invalid_hash_format`, `unsupported_hash_algorithm`, `hash_not_acceptable`, `hash_cost_too_high`, `hash_cost_too_low`, `invalid_metadata`, `metadata_too_large`, `invalid_boolean`, `cell_too_long`.

**The digest.** `sha256` of the canonical form of a chunk's parsed rows (fields in a fixed order, normalised values, `verify_sample` excluded). It ties a commit to the dry run that looked at exactly these rows.

### I.4 The dry run

`POST /admin/user-imports/dry-run` (Admin; `Cache-Control: no-store`; at most 500 rows). It parses, validates, and for each row looks up the contact (`contact_taken`) without writing. The answer is `{rows: [{row, outcome, code?}], counts: {would_create, exists, conflict, invalid, duplicate_in_file}, digest}`. It echoes **row numbers and codes only**, never a value. It stores `user_import:dry:<admin id>:<digest>` in the cache for 1 hour (`503` when the cache cannot be written, fail closed, as the OTP service does).

**Check a sample.** An optional `verify_sample: {row: n, password: "..."}` verifies that password against row `n`'s hash with `PasswordService::verify_async` and adds `{row, matches}` to the answer; the password is not stored, not logged and not part of the digest; the dry run is limited to 20 samples per admin per hour (`429`), and a request with a sample is not cached as a dry run (so the sample's password cannot ride the same cache key).

### I.5 The batch and its chunks

Why batches: a 25,000-row file is 50 chunks; one step-up proof per chunk would be 50 dialogs, and one proof for the whole job spent at the start (the same trade `bulk-status` makes for 100 accounts) is bounded by the batch's limits.

1.  **Open.** `POST /admin/user-imports {label, expected_rows, attest}` (Admin role; step-up `console_users_import`, a new `ConsolePurpose`, spent with the layer or `StepUp::require` before anything is written; `expected_rows` 1 to 25,000). `attest` is `{basis: "consent" | "legitimate_use" | "other", source_system: <text, at most 100>, no_clinic_patient_lists: true}`; `no_clinic_patient_lists` must be `true` (`400 attestation_required`). The answer is `201 {batch_id, expires_at, max_chunk_rows: 500}`. The batch is bound to the admin **and the session** that opened it, lives 2 hours, and an admin may hold **one open batch** (`409 batch_open`).
2.  **Apply a chunk.** `POST /admin/user-imports/:batch_id/chunks` with a required `Idempotency-Key` header (`valid_idempotency_key`, 22 to 200 characters; the console uses `<batch id>:<chunk index>`, which is always long enough) and at most 500 rows, **after** a dry run of exactly those rows (the digest must be in the cache: `409 dry_run_required`). It checks that the caller is the opener, the session is the opening session, the batch is open and unexpired, and the running total stays within `expected_rows` (`409 batch_rows_exceeded`) and the daily budget (below). Rows are processed **in file order, each in its own transaction** that holds: the user row (`UserStore::create_in`; role `user`; `password_hash` as given, `must_reset_password` as given; `email_verified` and `phone_verified` as given), the credential rows (`CredentialStore::create_in`, verified as given; a new `UserAdminStore::add_contact_credential_in` carries `add_contact_credential`'s logic onto the connection), the metadata (`private_metadata.import = {batch, external_id}` merged with the row's own, size-checked after the merge), and the `user_import_rows` result row. A failed row rolls back only itself. The answer is `200 {chunk_key, counts, rows: [{row, outcome, code?, user_id?}]}`.
3.  **Idempotency.** A chunk is `(batch_id, chunk_key = the Idempotency-Key)`. The same key with the same digest returns the stored rows (`Idempotent-Replayed: true`); the same key with another digest is `409 idempotency_key_reused`. A chunk that crashed halfway resumes **row by row**: a row with a stored result is not processed again, so a replay never double-creates and never reports `exists` for a row it created itself.
4.  **Close.** `POST /admin/user-imports/:batch_id/close` ends it early; an expired batch is closed by the next request that reads it. `GET /admin/user-imports/:batch_id` returns the counts and the per-row results (row number, outcome, code, user id; no value).

**Limits (first guesses, constants in one place):** 500 rows and 1 MiB per chunk (axum's `DefaultBodyLimit` set on these routes); 50 chunks and 25,000 rows per batch; one chunk per 2 seconds per admin; 25,000 created rows per admin per day; 100,000 per day across the platform (a cache counter; with no cache the route refuses, `503`); a platform alert (`Security.Spike`-style, to `PLATFORM_ALERT_EMAIL`) at 80% of the platform cap. The numbers are Q-free defaults to tune from the first real import.

**No hashing at import.** The hash arrives hashed; creating 500 accounts costs 500 inserts, not 500 Argon2 runs, so the semaphore and CPU are not touched. The cost moves to each person's first sign-in (a bcrypt or PBKDF2 verify plus one Argon2id hash).

### I.6 What an import writes and what fires

*   **Accounts** are ordinary: role `user`, no `managed_by_org_id`, no seat, no org link, no SSO link, `status` active, `password_changed_at` null, email and phone as the file said. An imported verified email on an organization's governed domain is exactly an account that already has that address: the organization's sign-in policy and the first-link proof (phase A) apply to it as to any other account on that domain.
*   **Audit** (keys in `crates/common/src/audit.rs`, registered in `EVENT_ONLY` or `key::ALL` and the `webhook.rs` table): per person, the existing `User.Created` with `{source: "import", has_password, batch}` and the admin as actor, so webhooks and anything that consumes user creation (backendgo's mirror, if it subscribes) see imported people the way they see console-created ones; per chunk `Admin.UserImport.ChunkApplied` and per batch `Admin.UserImport.BatchOpened` and `.BatchClosed` (event-only; metadata counts, `source_system`, `basis`, never a label's free text, a contact or a hash). The audit write for the batch opening is **fail closed** (no row, no batch), as the export's is.
*   **Webhooks:** 500 `User.Created` deliveries per chunk enter the delivery queue; the chunk rate limit bounds the flood; the delivery worker's retry rules are unchanged.
*   **Metrics:** `treato_id_user_import_rows_total{outcome}` and `treato_id_legacy_password_hashes` (a gauge from `SELECT count(*) FROM users WHERE password_hash <> '' AND password_hash NOT LIKE '$argon2id$v=19$m=19456,t=2,p=1$%'`, refreshed with `GET /admin/stats`, so the console can show how many imported hashes remain).

### I.7 Notice to the people imported

Treato ID creates an account for a person who did not ask for it at Treato. One email per person who has an address, sent after their row is created, says: an account exists at Treato ID, who created it (the organization named in `attest.source_system`), how to sign in (their old password, or "email me a code"), and how to ask for deletion (the existing rights-request route, `account/rights-requests`). `EmailTemplate::ImportedAccountNotice`; no SMS; a send failure does not fail the row and is counted in the chunk's `notified` field; at most 500 per chunk, on the existing email queue. Q-I2 asks whether it goes by default.

### I.8 DPDP and data handling (not legal advice)

*   **Lawful basis and notice.** The importer names the basis in the attestation (`consent`, `legitimate_use`, `other`) and the source system; both are stored in the batch row and the audit event, with no free text about a person. Whether those bases are enough, and whether the I.7 email satisfies notice, is the same question the brain's Q9 (managed accounts) puts to a lawyer, and the same lawyer should answer it before the first production import. **Unverified here:** the Act's text was not read.
*   **Minimisation.** Only the columns above are accepted; no date of birth, address, identifier or clinical field can be imported. Unknown columns fail the request instead of being ignored and stored.
*   **No patient lists.** The attestation, the absence of organization columns and the role being `user` implement "no patient belongs to a clinic". A person who is a patient at a clinic is a person with their own account; a clinic does not create it.
*   **Children.** The file cannot say a person is a minor; the attestation covers staff and existing account holders, and the console text says imported lists must not include minors. (`is_minor` stays false; a minor found later is flagged through the existing minor route.)
*   **Retention.** `user_import_rows` and `user_import_chunks` hold row numbers, outcomes, codes and user ids, not contacts, hashes or names; retention class `user_import_batches` of 90 days (with a `legal_basis`) deletes them. The password hash lives in `users.password_hash` like any other and is replaced at first sign-in; the legacy-hash gauge shows what has not been.
*   **Erasure.** An erased account's `user_import_rows.user_id` is set to `NULL` in the erasure transaction (`ERASURE_EXTRA_TABLES` style) and `private_metadata` is erased with the account (`ERASED_TABLES`).
*   **Cross-border.** The file travels over TLS to the server and is not stored; the console holds it in the browser only. A file the operator keeps on their own machine is theirs.

### I.9 UI

Users page, "Import" (Admin and Owner only; `GET /admin/console-roles` hides it for others): choose a CSV or JSON file, a column-mapping step (header names to the allowed columns, with the unknown ones listed and blocking), dry-run all chunks with a progress bar and an aggregate report, the per-row error list as a downloadable CSV of **row number and code only**, the attestation fields and the step-up dialog (`StepUpFields`, purpose `console_users_import`), the apply progress with a resume after a reload (the console keeps the batch id and chunk index in `sessionStorage`, never the file), and a final summary with the legacy-hash count. The console never stores the file or a hash beyond the chunk in memory. New `web/src/lib/userImport.ts` (parse, map, chunk, digest-free error text) with Vitest; `auth-ui` is loaded first.

## Data model and migrations

Numbers are taken at commit time (`<n1>`, `<n2>`) above the highest version on local and on `origin/main` (`git fetch origin` first, `repo-workflow` rule 2; HEAD has 079), never renumbering a taken one. Each file carries a manual rollback note; `crates/storage/tests/upgrade_from_deployed.rs` covers each.

| Commit | Migration | Contents |
|---|---|---|
| I4 | `<n1>_user_imports.sql` | `user_import_batches (id UUID PK DEFAULT gen_random_uuid(), created_by UUID NOT NULL, session_id UUID NOT NULL, label TEXT CHECK (char_length(label) <= 100), basis TEXT NOT NULL CHECK (basis IN ('consent','legitimate_use','other')), source_system TEXT NOT NULL CHECK (char_length(source_system) BETWEEN 1 AND 100), expected_rows INT NOT NULL CHECK (expected_rows BETWEEN 1 AND 25000), applied_rows INT NOT NULL DEFAULT 0, created_rows INT NOT NULL DEFAULT 0, exists_rows INT NOT NULL DEFAULT 0, invalid_rows INT NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed','expired')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), expires_at TIMESTAMPTZ NOT NULL, closed_at TIMESTAMPTZ)`; `CREATE UNIQUE INDEX uq_user_import_open_batch ON user_import_batches (created_by) WHERE status = 'open'`; `user_import_chunks (batch_id UUID NOT NULL REFERENCES user_import_batches ON DELETE CASCADE, chunk_key TEXT NOT NULL CHECK (char_length(chunk_key) BETWEEN 22 AND 200), digest TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY (batch_id, chunk_key))`; `user_import_rows (batch_id UUID NOT NULL, chunk_key TEXT NOT NULL, row_no INT NOT NULL CHECK (row_no BETWEEN 1 AND 500), outcome TEXT NOT NULL CHECK (outcome IN ('created','exists','conflict','invalid','duplicate_in_file')), code TEXT, user_id UUID, PRIMARY KEY (batch_id, chunk_key, row_no), FOREIGN KEY (batch_id, chunk_key) REFERENCES user_import_chunks ON DELETE CASCADE)`. No contact, name, hash or label text in the rows table. No foreign key on `created_by` or `user_id` (an erased user must not break the story; erasure nulls `user_id`). The chunk row is inserted **first** in the chunk's first row transaction (`ON CONFLICT DO NOTHING`), so row results always have a parent. Rollback: roll the code back, then `DROP TABLE user_import_rows, user_import_chunks, user_import_batches`; created accounts remain (they are ordinary accounts). |
| I10 | `<n2>_user_import_retention.sql` | the `retention_policies` row for class `user_import_batches` (90 days, with `legal_basis`); `retention::class::ALL` grows in Rust. |

No change to `users`: the hash goes into the existing `password_hash` column, and the rehash is a compare-and-swap `UPDATE`.

## Alternatives Considered

### A: Re-hash at import by asking the source for plaintext

*   **Rejected** on principle: plaintext passwords never travel.

### B: Force every imported person to reset their password

*   **Pros**: no foreign hashes at all, no new verifiers, every password policy and breach check applies. **Cons**: the point of "import with hashes" is that people keep signing in; a forced reset is a campaign that thousands of staff ignore until they are locked out of the doctor app. **Rejected as the default**; offered per row and per file (`must_reset_password`, Q-I3).

### C: Verify foreign hashes and migrate only on login, without an import API

*   **Cons**: the hashes still have to get into `users`; that needs the API.

### D: One request, one proof, no batch

*   **Pros**: simpler. **Cons**: 25,000 rows in one request is a timeout and a memory spike, and per-chunk proofs are 50 dialogs. **Rejected** for the batch with one proof, bounded by time, session, rows and one open batch.

### E: Stage the file on the server and process it as a background job

*   **Pros**: resumable by construction, no console loop. **Cons**: hashes (and contacts) at rest in a staging table, a job queue, and retention for the staging data. **Rejected**: stateless chunks with a result table that holds no values.

### F: Upsert (update an existing account's password hash if the file has one)

*   **Cons**: it is an account-takeover primitive (set the hash of anyone's account to one the importer can verify). **Rejected**; `exists` is final.

### G: Accept every hash a vendor accepts (MD5, SHA-1, unsalted, SSHA)

*   **Cons**: Treato ID would store and verify fast, guessable digests. **Rejected**: those rows are refused with `hash_not_acceptable`; a source that only has them needs the reset-link route (Alternative B) for those people.

### H: A CSV-only importer

*   **Cons**: JSON carries metadata cleanly. **Rejected**: both, one parser each, one row model.

## Threats and mitigations

| # | Threat | Control | Residual |
|---|---|---|---|
| TI1 | Account takeover: import sets a password or contact on an existing account | no update path; `exists` is final; a test creates an account, imports a conflicting row, and diffs the whole `users` row, credentials and metadata | none known |
| TI2 | A hostile hash makes login allocate memory or burn CPU | `LegacyHash::parse` ceilings at import and in `verify`; the existing semaphore; a hash over a ceiling answers `Ok(false)` without allocating | a hash within the ceilings still costs up to 64 MiB or 1,000,000 PBKDF2 rounds per verify; two at a time at most (the semaphore) |
| TI3 | Hashes or contacts in logs, audit rows, results or error text | `Debug` for rows and requests prints `<redacted>`; no handler logs a request body, and I6's test captures the log output of a whole import and asserts it holds no contact or hash; responses carry row numbers and codes; audit metadata is counts and enums; the results table has no values; error text never echoes a cell | the operator's own copy of the file and the browser's memory |
| TI4 | Verified flags assert ownership of a mailbox or number | Admin role, one step-up per batch, attestation, audit with the admin as actor, per-day caps, verified contacts are what `create_user` already allows one at a time | an admin who lies; the audit story names them |
| TI5 | Account enumeration through `exists` | Admin only, audited per chunk, rate limited, row numbers not values | an admin learns which of their own file's rows exist, which they can already do by search |
| TI6 | File bombs: huge bodies, deep JSON, huge cells, quote bombs | 1 MiB body, 500 rows, 4 KiB cells, depth 6 on metadata, a strict parser, no streaming | none known |
| TI7 | A replayed or reordered chunk double-creates | `(batch, chunk_key)` with digest; row-level results; a unique contact on `users`; per-row transaction | none |
| TI8 | Half-made accounts | one transaction per row; no cleanup-by-delete path | none |
| TI9 | Timing shows who was imported (bcrypt versus Argon2 cost) | cost ceilings keep bcrypt and PBKDF2 near Argon2's order of time; the unknown-identifier path stays an Argon2 verify | a measurable difference for some cost choices; a person's existence is also visible through other, rate-limited routes |
| TI10 | Weak or default imported passwords | the existing breach check at sign-in (`sign_in_breach`) forces the second factor for people who have one and alerts; `must_reset_password` per row or file; Argon2 upgrade | a weak password that is in no breach list |
| TI11 | Patients or minors imported by a clinic | attestation, no org columns, role `user`, console text; the lawyer question (I.8) | an admin who attests falsely |
| TI12 | Webhook and email floods | chunk rate limit, daily caps, platform alert at 80% | a legitimate large import is slow by design |
| TI13 | `private_metadata.import` spoofed to look like a batch | the key is reserved; the server writes it after the row's own metadata is checked | none |
| TI14 | A Support or Read-only account imports | the route table (sibling addendum) lists the four routes as Admin; the sweep test covers them | none |
| TI15 | A stolen console session imports | step-up per batch, bound to the session; one open batch; 2-hour life; the admin MFA rule | an attacker who also passes a step-up |
| TI16 | Rehash race or loss | compare-and-swap on the old hash; a failure is logged and retried at the next sign-in | none |

## Detailed Implementation Plan

One task per commit, in this order. Each commit passes the repo gates (`repo-workflow`), adds a test that fails before it, runs `security-review` for handler, middleware, auth and storage changes, and loads `auth-ui` for `web/`; DB tests use `treato_test_*` with `TREATO_REQUIRE_DB=1`; nothing is pushed. **Readiness rule (phase A's):** before each commit, re-grep its call sites, constructors, JSON-asserting tests and pinned-column tests at the current `main`; line hints are to `ae4e469` and move. I1 and I2 are valuable on their own (they harden `verify` and make any later foreign hash usable) and ship first.

| # | What | Test that fails first | Files and symbols |
|---|---|---|---|
| I1 | **Legacy hash verifiers and ceilings.** `LegacyHash::parse`, `HashRefusal`, bcrypt and PBKDF2 verification, `needs_rehash`, `verify` hardened for every stored hash; add `bcrypt` and `pbkdf2` (and `csv` waits for I3) with reasons; `THIRD_PARTY_LICENSES.md`; `cargo audit` | `verify_refuses_a_stored_argon2_hash_with_an_absurd_cost_without_allocating` (fails today: it would try 4 GiB); `a_bcrypt_2b_hash_verifies_and_a_wrong_password_does_not`; `bcrypt_cost_over_14_or_under_6_is_refused`; `a_password_over_72_bytes_matches_its_72_byte_prefix`; `a_pbkdf2_sha256_and_sha512_phc_hash_verifies`; `pbkdf2_iterations_over_1_000_000_are_refused`; `argon2i_and_argon2d_hashes_verify_within_the_ceilings`; `md5_sha1_ssha_and_bare_hex_are_hash_not_acceptable`; `an_unknown_prefix_is_unsupported_hash_algorithm`; `a_nul_or_a_201_byte_hash_is_invalid_hash_format`; `needs_rehash_is_false_only_for_our_exact_argon2id_prefix`; `the_unknown_identifier_hash_still_costs_one_argon2_verify` | `crates/auth/src/password.rs` (`verify` 82, `needs_rehash`), new `crates/auth/src/password_legacy.rs`, `crates/auth/Cargo.toml`, root `Cargo.toml`, `Cargo.lock`, `THIRD_PARTY_LICENSES.md`, `lib.rs` |
| I2 | **Rehash on the first correct sign-in**, with the compare-and-swap writer | `a_correct_bcrypt_password_signs_in_and_the_stored_hash_becomes_argon2id`; `a_wrong_password_leaves_the_hash`; `two_concurrent_sign_ins_rehash_once_and_both_succeed`; `a_rehash_failure_does_not_fail_the_sign_in_and_is_logged_without_the_hash`; `the_rehash_does_not_touch_password_changed_at_or_the_lockout_book`; `a_sign_in_that_still_owes_mfa_rehashes_after_the_password_is_correct`; `the_phone_password_path_rehashes_too`; `change_password_on_an_imported_account_verifies_the_legacy_hash` | `handlers/login.rs` (694-705, after the unknown-identifier branch), `handlers/phone.rs` (714), `storage/src/users.rs` (`upgrade_password_hash(user_id, old, new) -> bool`), `account.rs` (test only) |
| I3 | **The row model, pure.** CSV and JSON parsing, column rules, per-row validation with the codes, limits, the canonical digest; `Debug` redaction; add `csv` with a reason | `an_unknown_or_duplicate_column_is_400_invalid_import`; `an_organization_role_or_plaintext_password_column_is_unknown`; `row_1_is_the_first_data_row_of_a_csv`; `each_invalid_code_is_produced_by_its_own_fixture` (one table test, all 14 codes); `verified_without_a_contact_is_invalid`; `the_import_key_in_private_metadata_is_reserved`; `a_4097_byte_cell_or_a_1_mib_plus_body_is_refused`; `a_bom_and_crlf_are_accepted`; `duplicate_in_file_is_flagged_within_a_chunk`; `the_digest_ignores_the_verify_sample_and_changes_with_any_cell`; `debug_output_never_contains_a_hash_or_a_contact` | new `crates/api/src/user_import/{mod,rows,csv}.rs`, `crates/api/Cargo.toml`, `admin_users.rs` (`clean_email`, `clean_phone`, `clean_name`, `check_metadata` made `pub(crate)`) |
| I4 | **Storage and migration.** `UserImportStore`: open a batch (one open per admin), record a chunk and rows, read results, counters, close and expire; `UserAdminStore::add_contact_credential_in` | `one_open_batch_per_admin_under_concurrent_opens`; `a_chunk_key_with_another_digest_is_refused`; `a_row_result_cannot_exist_without_its_chunk`; `deleting_a_batch_cascades_chunks_and_rows`; `the_rows_table_has_no_value_columns` (a schema test reading `information_schema`); `add_contact_credential_in_matches_the_pool_version_on_a_connection` | migration `<n1>`, new `crates/storage/src/user_imports.rs`, `user_admin.rs` (`add_contact_credential` 357), `lib.rs`, `crates/storage/tests/user_imports.rs`, `upgrade_from_deployed.rs` |
| I5 | **The dry run:** `POST /admin/user-imports/dry-run`, the digest cache, the sample check, rate limits | `a_dry_run_reports_created_exists_conflict_and_invalid_rows_by_number_and_code_only`; `a_dry_run_writes_no_user_credential_or_audit_user_row`; `the_sample_check_says_matches_true_and_false_and_stores_nothing`; `the_twenty_first_sample_in_an_hour_is_429`; `a_request_with_a_sample_is_not_cached_as_a_dry_run`; `a_cache_outage_is_503`; `a_hash_over_a_ceiling_is_hash_cost_too_high`; `support_and_read_only_are_refused` | new `handlers/user_import.rs`, `routes.rs` (admin class), `console_guard.rs` (the route-table row: Admin), `ratelimit.rs`, a body-limit layer, `console_api_tests.rs` |
| I6 | **The batch and the chunks:** open with the `console_users_import` step-up and the attestation, apply a chunk with an idempotency key, per-row transactions, limits, audit keys, close | `opening_a_batch_needs_a_proof_and_the_attestation`; `a_chunk_without_a_matching_dry_run_is_409_dry_run_required`; `a_chunk_from_another_admin_or_session_is_refused`; `an_expired_or_closed_batch_refuses_chunks`; `created_accounts_have_role_user_no_seat_no_link_and_the_hash_as_given`; `an_existing_account_is_exists_and_the_whole_row_is_unchanged` (CUJ 3 and TI1); `a_replayed_chunk_returns_the_stored_rows_and_creates_nothing`; `a_crash_mid_chunk_resumes_row_by_row` (simulated by pre-inserting two row results); `the_same_key_with_another_digest_is_409_idempotency_key_reused`; `a_failed_row_does_not_stop_the_chunk`; `the_batch_total_cannot_exceed_expected_rows`; `the_daily_cap_is_429_and_a_cache_outage_is_503`; `user_created_events_carry_source_import_and_no_hash`; `the_batch_opening_audit_is_fail_closed`; `no_log_line_contains_a_contact_or_a_hash` | `handlers/user_import.rs`, `console_guard.rs` (`ConsolePurpose::UsersImport`, `ALL`), `crates/common/src/mobile_auth.rs` (`valid_step_up_purpose`), `crates/common/src/audit.rs` and `webhook.rs` (keys), `storage/user_imports.rs`, web `StepUpPurpose` |
| I7 | **Summary, close, and the legacy-hash count:** `GET .../:batch_id`, `POST .../close`, the gauge in `GET /admin/stats` and the metric | `the_summary_lists_rows_by_number_outcome_and_code_only`; `close_ends_the_batch_and_frees_the_admins_slot`; `an_expired_batch_is_closed_on_read`; `the_legacy_hash_count_falls_after_a_rehash`; `the_count_ignores_passwordless_accounts` | `handlers/user_import.rs`, `admin_stats.rs`, `storage/users.rs` (`legacy_hash_count`), `metrics.rs` |
| I8 | **The notice email** (default per Q-I2) | `each_created_person_with_an_email_gets_one_notice_and_a_failed_send_does_not_fail_the_row`; `a_phone_only_person_gets_nothing_and_no_sms_is_sent`; `the_notice_names_the_source_system_and_the_rights_request_route`; `a_replayed_chunk_sends_no_second_notice` | `email.rs` (`EmailTemplate::ImportedAccountNotice`), `handlers/user_import.rs`, `storage/user_imports.rs` (a `notified` flag on the row result) |
| I9 | **Console UI** | Vitest for `web/src/lib/userImport.ts` (column mapping, chunking at 500, resume state, error-code text, the "row number and code only" CSV download); typecheck and build; screenshots at 1280 and 768, light and dark | new `web/src/pages/dashboard/user-parts/ImportSheet.tsx`, `web/src/lib/userImport.ts`, `pages/dashboard/Users.tsx`, `web/src/lib/api.ts`, `StepUpFields.tsx`; `auth-ui` first |
| I10 | **Retention, erasure, DPDP docs** | `an_erased_user_has_user_id_nulled_in_import_rows_and_the_proof_lists_the_table`; `batches_older_than_90_days_are_purged_with_their_rows`; `the_retention_class_has_a_legal_basis` | migration `<n2>`, `retention.rs`, `erasure.rs` (`ERASURE_EXTRA_TABLES`, the proof), `docs/USER_IMPORT.md` (new, with the Keycloak and Auth0 conversions and the DPDP section), `docs/USER_METADATA.md` pointer, brain notes labelled `planned` |

## Rollout and rollback

*   **Rollout.** I1 and I2 change behaviour for every sign-in only in two ways: a stored hash over a ceiling now answers "wrong password" without allocating, and a non-Argon2id-at-our-parameters hash is upgraded on a correct sign-in (an existing account whose hash predates the current parameters is upgraded the same way, which is intended). The import routes are admin routes and change nothing until used. The web bundle and server ship together.
*   **Rollback.** The previous build verifies Argon2 only, so an imported bcrypt or PBKDF2 account cannot sign in until the roll-forward; accounts already upgraded to Argon2id are unaffected. Before redeploying the previous build, list affected accounts with the legacy-hash count query and warn the hospital. The tables are ignored by the previous build.
*   **No switch.** There is no feature flag. The founders' rule against switches holds; the controls are the role, the step-up, the caps and the attestation.

## Open Questions

Each has a recommendation used as the default.

*   **Q-I1. Where do the first imported people come from, and in what hash format?** The code can verify argon2, bcrypt and PBKDF2 (SHA-256 and SHA-512) from self-describing strings. **Recommendation:** ask which source system comes first before I1 starts; if it is a system that stores scrypt (Firebase) or a Keycloak-style split-field PBKDF2, add the scrypt verifier or the conversion note first. Do not add MD5, SHA-1 or unsalted formats.
*   **Q-I2. Should each imported person get a notice email by default?** **Recommendation:** yes (I.7). A person who did not create an account should be told it exists and how to delete it; the cost is one email per person, no SMS. The lawyer's answer on notice (I.8) may make it mandatory.
*   **Q-I3. Should imported people be forced to choose a new password at first sign-in?** **Recommendation:** no by default (`must_reset_password` false), available per row and per file. The sign-in breach check already forces the second factor for people with one when a password is known-breached, and the upgrade to Argon2id removes the foreign hash at first use. A source known to hold default or shared passwords should set it per row.

## What this addendum did not verify

*   Any source system's export format, and whether the first real file is bcrypt, PBKDF2 or something else (Q-I1).
*   The `bcrypt`, `pbkdf2` and `csv` crates: versions, licences, maintenance, how `bcrypt` treats a password over 72 bytes, whether `pbkdf2`'s PHC parser accepts the `l=` parameter. All are I1's and I3's to read and pin in a test.
*   The Argon2 crate's exact behaviour for `argon2i` and `argon2d` strings and for version 0x10 (read from the `PasswordHash` flow in `password.rs`, not from the crate's source; I1's `argon2i_and_argon2d_hashes_verify_within_the_ceilings` settles it).
*   Whether any subscriber to `User.Created` (backendgo, treato-chat) cannot take 500 events per chunk; the webhook delivery worker was not load-tested.
*   The DPDP Act's text, the notice duty and the basis for a hospital's staff list; the brain's Q9 is the open question.
*   Whether the cache (Dragonfly) is available in every environment the import runs in (the dry-run digest and the caps need it and refuse without it).
*   Whether `login.rs` has a second password verify behind LDAP or another flow that would need I2 (`login_ldap` verifies against the directory, not a stored hash; not re-read).
*   `ConsolePurpose::ALL` is 27 at `ae4e469` and Wave 4 is adding to it; I6 recounts.

## Design text this addendum changes

*   `docs/PARITY_PLAN.md` Wave 2 item 1 "bulk import with password hashes (needs design)": designed here.
*   `docs/USER_METADATA.md` "Export: no password hash": unchanged, and extended in spirit: no response, log or audit row of an import carries a hash.
*   `console-access.md` and the route table of `console-team-roles-and-custom-roles.md`: four new admin-class routes (`POST /admin/user-imports/dry-run`, `POST /admin/user-imports`, `POST /admin/user-imports/:batch_id/chunks`, `GET` and `POST .../:batch_id` and `.../close`), minimum role Admin.
