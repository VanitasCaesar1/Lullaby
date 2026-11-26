# Treato ID — Compliance & Production Readiness Roadmap

**Date:** February 9, 2026
**Scope:** Treato ID auth service (Rust) + Treato platform (Go backend, Next.js web, Expo mobile)
**Goal:** Phase 1 compliance (GDPR, OWASP Top 10, security hardening) — zero cost, just engineering discipline

---

## Current State Summary

### Treato ID (Rust Auth Service)

Treato ID is in strong shape for an early-stage identity service. Here's what's already built:

| Area | Status | Notes |
|------|--------|-------|
| Password hashing | ✅ Argon2 | Industry standard, better than bcrypt |
| Rate limiting | ✅ IP + email based | Middleware + strict mode for sensitive endpoints |
| Security headers | ✅ Full OWASP set | CSP, HSTS, X-Frame-Options, Permissions-Policy, Referrer-Policy |
| CSRF | ✅ Token-based auth | Bearer tokens are inherently CSRF-safe |
| XSS | ✅ CSP headers | `default-src 'self'`, no inline scripts |
| HTTPS / HSTS | ✅ Configured | 1 year, includeSubDomains, preload-eligible |
| Audit logging | ✅ Full | Login attempts, password changes, 2FA events, admin actions, data exports |
| Login history | ✅ Per-user | IP, user agent, success/failure, 2FA method used |
| Account lockout | ✅ Configurable | 5 attempts, 15-min lockout |
| GDPR data export | ✅ `/account/export` | User data, sessions, login history, connected apps |
| GDPR deletion | ✅ `/account` DELETE | Sessions, tokens, user data — full wipe |
| Password policy | ✅ NIST 800-63B | Min/max length, complexity rules, history, no forced rotation |
| Conditional access | ✅ IP allowlist + MFA | CIDR ranges, trusted IPs, country restrictions |
| OAuth 2.0 + OIDC | ✅ Full spec | Authorization code + PKCE, discovery, JWKS, introspection |
| 2FA | ✅ TOTP + WebAuthn + Backup codes | Google Authenticator compatible, passkeys |
| Session management | ✅ List, revoke, revoke-all | Per-device visibility |
| Admin panel | ✅ RBAC | User/Admin/SuperAdmin roles |
| Organizations + SSO | ✅ SAML + OIDC | Domain verification, member management |
| Integration tests | ✅ 15+ test cases | Auth, profile, OIDC, rate limiting, TOTP, orgs |

### Cotecna Backend (Go)

| Area | Status | Notes |
|------|--------|-------|
| Password hashing | ✅ PBKDF2-SHA256 100K iterations | Solid, constant-time comparison |
| JWT tokens | ✅ RS256, 15min access, 7d refresh | Rotation, hashed storage |
| Input validation | ✅ go-playground/validator | Custom Indian mobile rule |
| CORS | ✅ Env-based origins | Credentials, method/header allowlist |
| Structured logging | ✅ slog JSON | Request method, path, status, duration |
| Rate limiting | ❌ Missing | No middleware at all |
| Security headers | ❌ Missing | No CSP, HSTS, X-Frame-Options |
| Audit logging | ⚠️ Table exists, not populated | `activities` table in schema but auth events not logged |
| GDPR deletion | ❌ Missing | No data deletion endpoint |
| GDPR export | ❌ Missing | No data export endpoint |

### Cotecna Web (Next.js)

| Area | Status | Notes |
|------|--------|-------|
| Auth | ✅ Clerk OAuth | Google + email, proxy middleware |
| Security headers | ❌ `next.config.ts` is empty | No CSP, HSTS, X-Frame-Options |
| Input sanitization | ❌ Missing | Job data rendered without escaping |
| Privacy policy | ❌ Missing | No page exists |

### Cotecna Mobile (Expo)

| Area | Status | Notes |
|------|--------|-------|
| Token storage | ❌ MMKV plaintext | Should use expo-secure-store |
| Session expiry | ❌ None | Workers stay logged in forever |
| Offline support | ✅ MMKV queue + NetInfo | Well-implemented |

---

## Phase 0: Critical Fixes (Do Today)

These are security issues that should be fixed before anything else.

### 0.1 — Fix Treato ID Docker Build

The Docker build fails because `libclang` is missing for the `bindgen` crate (used by `zstd-sys` via RocksDB).

**File:** `treato-id/deploy/Dockerfile`

```dockerfile
FROM rust:1.75-bookworm AS builder
# Add: libclang-dev is already listed but the build still fails
# because bindgen 0.72 needs LIBCLANG_PATH set explicitly
ENV LIBCLANG_PATH=/usr/lib/llvm-14/lib
```

Or pin `bindgen` to avoid the issue. Alternatively, switch the RocksDB compression backend:

```toml
# Cargo.toml — disable zstd to avoid the bindgen/libclang issue
[dependencies]
rocksdb = { version = "0.22", default-features = false, features = ["lz4"] }
```

### 0.2 — Rotate Leaked Clerk Key (Cotecna)

`cotecna-mobile/.env` contains `CLERK_SECRET_KEY`. Even if it's a test key, rotate it in the Clerk dashboard and ensure `.env` is in `.gitignore`.

### 0.3 — Fix Convex Login Query (Cotecna)

The `login` function in `convex/workers.ts` is exported as a `query` — passwords appear in query args and responses are cached. Change to a `mutation` or HTTP action.

### 0.4 — Add Authorization to Convex Mutations (Cotecna)

All mutations (`resetPassword`, `create`, `update`, `remove`) need to verify the calling supervisor owns the resource. Any authenticated supervisor can currently modify any other supervisor's data.

---

## Phase 1: Security Hardening — Treato ID

Treato ID already has most of the security infrastructure. These items close the remaining gaps.

### 1.1 — Input Sanitization Layer

Add a middleware or utility that sanitizes user-provided strings before storage. Prevents stored XSS if data is ever rendered in a web context.

**Where:** `crates/api/src/middleware.rs` or a new `crates/common/src/sanitize.rs`

```rust
// Strip HTML tags, normalize unicode, trim whitespace
pub fn sanitize_input(input: &str) -> String {
    // Use ammonia crate for HTML sanitization
    ammonia::clean(input)
}
```

**Dependency:** `ammonia = "4"` in `Cargo.toml`

### 1.2 — CORS Configuration

Treato ID currently doesn't have explicit CORS middleware visible in the routes. Add configurable CORS:

**Where:** `crates/api/src/main.rs` (tower-http CorsLayer is already a dependency)

```rust
use tower_http::cors::{CorsLayer, Any};

let cors = CorsLayer::new()
    .allow_origin(config.allowed_origins.clone())
    .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
    .allow_headers([AUTHORIZATION, CONTENT_TYPE])
    .allow_credentials(true);
```

### 1.3 — Request ID Middleware

Add a unique request ID to every request for tracing across logs.

**Where:** New middleware in `crates/api/src/middleware.rs`

```rust
pub async fn request_id_middleware(mut request: Request, next: Next) -> Response {
    let request_id = Uuid::new_v4().to_string();
    request.extensions_mut().insert(RequestId(request_id.clone()));
    let mut response = next.run(request).await;
    response.headers_mut().insert("x-request-id", request_id.parse().unwrap());
    response
}
```

### 1.4 — Privacy Policy & Terms of Service Endpoints

Add static JSON endpoints that return your privacy policy and ToS. These can be simple text responses initially — you don't need a lawyer yet, just a clear statement of what data you collect and why.

**Endpoints:**
- `GET /legal/privacy` — returns privacy policy
- `GET /legal/terms` — returns terms of service

### 1.5 — Data Retention Policy

Add configurable TTLs for:
- Login history entries (default: 90 days)
- Audit logs (default: 1 year)
- Expired sessions (default: 30 days after expiry)
- Revoked tokens (default: 30 days after revocation)

**Where:** `config.toml`

```toml
[retention]
login_history_days = 90
audit_log_days = 365
expired_session_days = 30
revoked_token_days = 30
```

Add a background cleanup task that runs daily.

### 1.6 — Consent Tracking

Before GDPR compliance is real, you need to track when users consented to your terms.

**Where:** Add to user model in `crates/common/src/user.rs`

```rust
pub accepted_terms_at: Option<DateTime<Utc>>,
pub accepted_privacy_at: Option<DateTime<Utc>>,
```

Require acceptance during registration.

### 1.7 — Email Verification Enforcement

Treato ID has email verification endpoints but doesn't enforce it. Add a config option:

```toml
[security]
require_email_verification = true
```

When enabled, unverified users get a 403 on protected endpoints with a message to verify their email first.

### 1.8 — Secure Cookie Configuration (for Web UI)

When the Leptos frontend is served, session cookies need proper flags:

```rust
Set-Cookie: session=...; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400
```

---

## Phase 2: Security Hardening — Cotecna Backend (Go)

### 2.1 — Rate Limiting Middleware

Add rate limiting to the Go backend. Use Fiber's built-in limiter:

**Where:** `cotecna-backend/internal/middleware/ratelimit.go`

```go
import "github.com/gofiber/fiber/v2/middleware/limiter"

func RateLimit() fiber.Handler {
    return limiter.New(limiter.Config{
        Max:        60,              // 60 requests
        Expiration: 1 * time.Minute, // per minute
        KeyGenerator: func(c *fiber.Ctx) string {
            return c.IP()
        },
        LimitReached: func(c *fiber.Ctx) error {
            return pkg.RespondError(c, 429, "RATE_LIMITED", "too many requests")
        },
    })
}

// Stricter limit for auth endpoints
func AuthRateLimit() fiber.Handler {
    return limiter.New(limiter.Config{
        Max:        5,
        Expiration: 15 * time.Minute,
        KeyGenerator: func(c *fiber.Ctx) string {
            return c.IP()
        },
        LimitReached: func(c *fiber.Ctx) error {
            return pkg.RespondError(c, 429, "RATE_LIMITED", "too many login attempts")
        },
    })
}
```

Apply `AuthRateLimit()` to `/auth/worker/login` and `RateLimit()` globally.

### 2.2 — Security Headers Middleware

**Where:** `cotecna-backend/internal/middleware/security.go`

```go
func SecurityHeaders() fiber.Handler {
    return func(c *fiber.Ctx) error {
        c.Set("X-Frame-Options", "DENY")
        c.Set("X-Content-Type-Options", "nosniff")
        c.Set("X-XSS-Protection", "1; mode=block")
        c.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        c.Set("Content-Security-Policy", "default-src 'self'")
        c.Set("Referrer-Policy", "strict-origin-when-cross-origin")
        c.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        c.Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
        return c.Next()
    }
}
```

### 2.3 — Audit Logging for Auth Events

Populate the existing `activities` table on auth events:

**Events to log:**
- Worker login (success + failure)
- Password change
- Password reset
- Worker created/updated/deactivated
- Supervisor sync
- Token refresh
- Failed auth attempts (IP + mobile number)

**Where:** Add to each handler after the action succeeds/fails.

### 2.4 — Request ID Middleware

```go
func RequestID() fiber.Handler {
    return func(c *fiber.Ctx) error {
        id := uuid.New().String()
        c.Locals("request_id", id)
        c.Set("X-Request-ID", id)
        return c.Next()
    }
}
```

### 2.5 — Input Sanitization

Add a utility to strip HTML from user inputs before storage:

```go
import "github.com/microcosm-cc/bluemonday"

var sanitizer = bluemonday.StrictPolicy()

func SanitizeString(input string) string {
    return strings.TrimSpace(sanitizer.Sanitize(input))
}
```

Apply to all string fields in request handlers (worker names, mill names, template names, job data text fields).

### 2.6 — GDPR Endpoints

Add data export and deletion for workers:

```
GET  /api/v1/account/export    — Export all worker data (jobs, attachments metadata, profile)
DELETE /api/v1/account         — Delete worker account + cascade (jobs → draft only, anonymize finished)
```

For supervisors (Clerk-managed), provide a webhook endpoint that Clerk calls on account deletion to cascade cleanup.

---

## Phase 3: Security Hardening — Cotecna Web (Next.js)

### 3.1 — Security Headers in next.config.ts

```typescript
const nextConfig = {
  async headers() {
    return [{
      source: '/(.*)',
      headers: [
        { key: 'X-Frame-Options', value: 'DENY' },
        { key: 'X-Content-Type-Options', value: 'nosniff' },
        { key: 'X-XSS-Protection', value: '1; mode=block' },
        { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
        { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
        { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
        {
          key: 'Content-Security-Policy',
          value: "default-src 'self'; script-src 'self' 'unsafe-eval' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' https://*.convex.cloud wss://*.convex.cloud https://*.clerk.accounts.dev;"
        },
      ],
    }];
  },
};
```

### 3.2 — XSS Protection for Job Data

Job data (`JSONB`) is rendered on the web dashboard. Sanitize on display:

```typescript
import DOMPurify from 'dompurify';

function renderJobField(value: string) {
  return DOMPurify.sanitize(value);
}
```

Or better — sanitize on input at the API layer (Phase 2.5).

### 3.3 — Error Boundaries

Add `error.tsx` files to each route group:

```
app/(dashboard)/error.tsx
app/(dashboard)/jobs/error.tsx
app/(dashboard)/workers/error.tsx
app/(dashboard)/mills/error.tsx
app/(dashboard)/templates/error.tsx
```

### 3.4 — Privacy Policy Page

Add a `/privacy` route with your privacy policy. Even a simple one covering:
- What data you collect (name, email, mobile, location, job data, photos)
- Why you collect it (inspection management)
- How long you keep it (define retention periods)
- How users can request deletion
- Who has access (supervisor sees their workers' data only)

---

## Phase 4: Security Hardening — Cotecna Mobile (Expo)

### 4.1 — Secure Token Storage

Replace MMKV with `expo-secure-store` for auth tokens:

```typescript
import * as SecureStore from 'expo-secure-store';

const TOKEN_KEY = 'worker_auth_token';
const REFRESH_KEY = 'worker_refresh_token';

export const secureStorage = {
  setToken: (token: string) => SecureStore.setItemAsync(TOKEN_KEY, token),
  getToken: () => SecureStore.getItemAsync(TOKEN_KEY),
  setRefresh: (token: string) => SecureStore.setItemAsync(REFRESH_KEY, token),
  getRefresh: () => SecureStore.getItemAsync(REFRESH_KEY),
  clear: async () => {
    await SecureStore.deleteItemAsync(TOKEN_KEY);
    await SecureStore.deleteItemAsync(REFRESH_KEY);
  },
};
```

Keep MMKV for non-sensitive data (preferences, offline queue, cached UI state).

### 4.2 — Token Expiry + Auto-Refresh

Add token expiry checking to the auth context:

```typescript
// Decode JWT to check expiry
function isTokenExpired(token: string): boolean {
  const payload = JSON.parse(atob(token.split('.')[1]));
  return payload.exp * 1000 < Date.now();
}

// Auto-refresh before API calls
async function getValidToken(): Promise<string | null> {
  const token = await secureStorage.getToken();
  if (!token) return null;
  if (!isTokenExpired(token)) return token;

  const refresh = await secureStorage.getRefresh();
  if (!refresh) return null;

  const newTokens = await refreshTokens(refresh);
  if (!newTokens) return null;

  await secureStorage.setToken(newTokens.access_token);
  await secureStorage.setRefresh(newTokens.refresh_token);
  return newTokens.access_token;
}
```

### 4.3 — Session Timeout

Auto-logout after inactivity:

```typescript
const INACTIVITY_TIMEOUT = 30 * 60 * 1000; // 30 minutes

// Track last activity timestamp
// On app foreground, check if timeout exceeded → force logout
```

### 4.4 — Certificate Pinning (Optional, P2)

For high-security deployments, pin the server's TLS certificate:

```typescript
// Using expo-certificate-pinning or react-native-ssl-pinning
// Pin the SHA-256 hash of your server's public key
```

---

## Phase 5: Testing & CI/CD

### 5.1 — Treato ID

- [ ] Add security-focused tests: brute force lockout, rate limit enforcement, token expiry
- [ ] Add GDPR tests: data export completeness, account deletion cascades
- [ ] Add OIDC conformance tests (use oidc-provider-conformance-tests)
- [ ] Set up GitHub Actions: `cargo test`, `cargo clippy`, `cargo audit`
- [ ] Add `cargo-deny` for dependency license auditing

### 5.2 — Cotecna Backend (Go)

- [ ] Integration tests with testcontainers-go (already planned in ROADMAP)
- [ ] Auth flow tests: login, refresh, lockout, password change
- [ ] Authorization tests: supervisor A can't access supervisor B's data
- [ ] Rate limiting tests: verify 429 after threshold
- [ ] `golangci-lint` with `gosec` enabled (security-focused linter)
- [ ] GitHub Actions: lint → test → build → push image

### 5.3 — Cotecna Web

- [ ] Add Playwright E2E tests for auth flows
- [ ] Add `npm audit` to CI
- [ ] Lighthouse CI for security headers verification

### 5.4 — Cotecna Mobile

- [ ] Add Jest unit tests for auth context, token management
- [ ] Add Detox E2E tests for login/logout flow
- [ ] Verify secure storage works on both iOS and Android

---

## Phase 6: Documentation & Legal

### 6.1 — Privacy Policy

Write a clear privacy policy covering:
- Data collected (PII: name, email, mobile, location; non-PII: job data, photos)
- Legal basis for processing (legitimate interest for inspection management)
- Data retention periods
- User rights (access, rectification, erasure, portability)
- Data sharing (supervisor access model)
- Contact information for data protection inquiries

### 6.2 — Terms of Service

Cover:
- Acceptable use
- Account responsibilities
- Data ownership (users own their data, you process it)
- Service availability (no SLA yet, best-effort)
- Termination and data handling

### 6.3 — Security Documentation

For Treato ID specifically (since it's an auth service others will use):
- Security whitepaper: algorithms used, key management, token lifecycle
- Incident response plan: what happens if there's a breach
- Responsible disclosure policy: how security researchers can report issues

### 6.4 — API Documentation

- Treato ID: mdBook docs already exist, keep them updated
- Cotecna: Add Swagger/OpenAPI via swaggo (already planned)

---

## Phase 7: Pre-SOC 2 Preparation (When Revenue Justifies It)

These items aren't needed now but will be required for SOC 2 Type I:

### 7.1 — Access Controls
- [ ] Implement RBAC on Cotecna web (admin/supervisor/viewer)
- [ ] Add IP-based access restrictions for admin endpoints
- [ ] Implement session recording for admin actions

### 7.2 — Change Management
- [ ] Require PR reviews for all code changes
- [ ] Protect main branch (no direct pushes)
- [ ] Signed commits

### 7.3 — Monitoring & Alerting
- [ ] Sentry integration for error tracking (both platforms)
- [ ] Uptime monitoring (health check endpoints already exist)
- [ ] Alert on: failed login spikes, rate limit triggers, admin actions
- [ ] Log aggregation (ship logs to a central service)

### 7.4 — Backup & Recovery
- [ ] Automated database backups (Railway provides this)
- [ ] RocksDB backup strategy for Treato ID
- [ ] Documented recovery procedures
- [ ] Test restore from backup quarterly

### 7.5 — Vulnerability Management
- [ ] `cargo audit` / `npm audit` / `govulncheck` in CI
- [ ] Dependabot or Renovate for dependency updates
- [ ] Quarterly dependency review

---

## Priority Summary

| Priority | Items | Effort | Cost |
|----------|-------|--------|------|
| P0 (Today) | Fix Docker build, rotate Clerk key, fix Convex login query, add Convex auth checks | 1 day | $0 |
| P1 (This Week) | Rate limiting (Go), security headers (Go + Next.js), secure mobile storage | 2-3 days | $0 |
| P2 (This Sprint) | Audit logging, input sanitization, GDPR endpoints, privacy policy, error boundaries | 1 week | $0 |
| P3 (This Month) | Token expiry (mobile), session timeout, testing, CI/CD, documentation | 2 weeks | $0 |
| P4 (When Revenue) | SOC 2 prep, monitoring, RBAC, backup procedures | Ongoing | $10K+ for audit |

Everything through P3 is free — just engineering time. Treato ID is already ahead of most startups at this stage. The Treato platform needs the most work on the Go backend and mobile app security.
