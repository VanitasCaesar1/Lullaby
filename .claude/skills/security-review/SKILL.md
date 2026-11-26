---
name: security-review
description: Checklist to run on any diff touching handlers, middleware, auth, storage or config in treato-auth before it is committed.
---

# Security review checklist

Read the whole diff, then answer each line with yes, no, or n/a. Any "no" blocks the commit.

## Authentication and authorization
- Every new or changed endpoint is behind the right middleware (`auth_middleware`, `admin_middleware`, client credentials) or is deliberately public and rate-limited.
- Identity comes from the verified token or session, never from a form or body field (`user_email`, `user_id` in the request are not trusted).
- `client_id` is looked up; confidential clients prove the secret with a constant-time compare; public clients use PKCE.
- `redirect_uri` is matched exactly against the client's registered list, both at authorize and at token exchange.
- JWT verification checks `iss`, `aud`, `exp`, `nbf`, algorithm, and `kid`.
- Impersonation tokens cannot reach admin, export, merge or deletion paths.

## Single use and races
- Codes, OTPs, reset and verification tokens, refresh tokens are consumed with one atomic statement or a locked transaction.
- Replay of a spent refresh token revokes the family.
- Attempt counters are atomic increments with TTL, not read-modify-write.

## Input and output
- All input validated (length caps, format) before use; errors do not echo input.
- Error bodies are the shared problem shape and never contain DB errors, stack traces, or whether an account exists where the flow must not reveal it.
- Redirect targets and `state` values are URL-encoded.
- Headers like `X-Forwarded-For` are trusted only from configured proxies.

## Secrets and data
- No secret, token, OTP code, password or key in a URL, log, error, serialized struct or test fixture.
- No email, phone, name or IP logged next to a user id.
- Secrets compared with `subtle::ConstantTimeEq`.
- New stored secrets (TOTP, SSO, backup codes) are hashed or encrypted, never plaintext.

## State changes
- An audit event is written with actor, action, target, request id.
- Webhooks or notifications fire after commit, not before.

## Tests
- A test exercises the negative path (forged, replayed, unregistered, wrong client).
- A concurrency test exists for any consume or rotate.

## Sign-off
Write "Security review: pass" or the failing items in the commit body or the report.
