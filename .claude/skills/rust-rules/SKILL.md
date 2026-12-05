---
name: rust-rules
description: The Rust coding rules for lullaby (no panics in request paths, typed errors, async only, atomic DB consumes, no hand-rolled crypto, no PII in logs). Load before writing or reviewing Rust here.
---

# Rust rules

Full text: `site/content/docs/contributing/rust-rules.mdx`. The short form you must apply:

- **No `unwrap`/`expect`/`unreachable!`/`panic!`** anywhere a request can reach. Map to the crate's error type.
- **Errors**: `thiserror` enum per crate; one `ApiError` + one `IntoResponse` in the API crate that keeps the wire shapes clients already parse. No `(StatusCode, String)`, no storage error text in a body.
- **Async only**: no `block_in_place`/`block_on`; Argon2 and keygen go through `spawn_blocking`.
- **SQL**: `$n` binds, named columns, no `SELECT *`. Read-then-write becomes one `UPDATE … WHERE … RETURNING` or a transaction with `FOR UPDATE`.
- **State for ceremonies and OTPs** is in the cache with TTL, consumed once; a failed write is a 503, never `let _ =`.
- **Crates, not parsers**: `jsonwebtoken`, `webauthn-rs`, `totp-rs`, `argon2`, `hmac`, `subtle`, `samael`, `openidconnect`. Never write protocol or crypto code.
- **Secrets** never in URLs, logs, serialized structs or fixtures.
- **Logs**: `tracing` fields; `user_id`, hashes, outcomes. Never email, phone, name, token, code, or IP next to a user id.
- **Audit event** for every state change on identity data.
- **Fail closed** on missing audience, unknown client, unregistered redirect, missing cache in prod.
- **Shape**: >7 params → params struct; long handler → helpers; clippy `-D warnings` clean.
- **Migrations** after `001_baseline.sql`: append-only, numbered, with a rollback note; never edit an applied file.

When you must break a rule, say which one and why in the commit body and your report.
