# Changelog

## 0.5.0

Lullaby answers every error in one shape, `{"error": "<code>", "message": "<text>", "retry_after"?: <seconds>}`.

- `AuthApiError.isTokenRefusal` accepts the new bare 401 body, exactly `{"error":"unauthorized","message":"Unauthorized"}`,
  as well as the old `{"error":"Unauthorized"}`. A 401 with any other code (a wrong password, a wrong code) is an answer,
  not a token refusal. The old-body fallback is removed in 0.6.0.

## 0.4.0

Lullaby is product-neutral: the parts of the native adapter written for one app's private contract are gone.

- **Breaking:** `AuthApiError.kind` `'health'` is now `'nested'` (the `{"error": {"code", "message"}}` shape of the
  `/v1/security/*` routes). Code that compares `kind` to `'health'` must compare to `'nested'`.
- **Breaking:** `healthV1Codec` is removed, and so are the session fields it carried (`refreshAbsoluteExpiresAt`,
  `refreshFamilyId`, `pendingRefreshAttemptId`, `authenticatedAt`, `assuranceLevel`). An app with its own record
  format implements `TokenStore` or a `TokenCodec`.
- **Breaking:** `refreshEndpoint: 'oauth'` (a rotating refresh with an `Idempotency-Key` recovery window) and the
  `randomId` option are removed: the server no longer keeps such a window. Use `refreshEndpoint: 'token'` (the OAuth
  refresh at `POST /token`); whether the token rotates is the client's setting on the server.
- The hosted flow's code exchange sends no `Idempotency-Key` and no longer retries a lost answer (a code is single use).
  `HostedResult.attemptId` is removed.
- The README's native section is rewritten for any Expo app.

## 0.3.0

### `@lullaby/auth-client/native` (W3.2c)

The Expo adapter. It imports no React Native module: the app passes `expo-secure-store`, `react-native-passkeys`, `expo-crypto` and `expo-web-browser` in (all optional peer dependencies), so it fits the version each app has and tests with plain objects. The core entry is unchanged apart from the `X-Lullaby-Client` version (`0.3.0`) and an internal export (`typeErrors`).

- README Health recipe: the in-memory access token is tied to its refresh token (no cross-account mix when Health's coordinator replaces the record), and `unavailable`/`blocked` keychain reads throw instead of reading as signed out (the successor token is not dropped).
- `createSecureTokenStore`, `createMemoryTokenStore`, `TokenStore`: the session in the keychain with one in-memory copy (one keychain read for a cold start's parallel reads; a stale read cannot overwrite a newer write; a failed write or clear forgets the copy). `persistAccessToken: false`, a `codec` option, and `legacySnakeCaseCodec` for example-mobile-legacy's existing `lullaby_tokens` value.
- `createNativeAuth`: `client` (generated calls), `authFetch` (the app's own backend), `getAccessToken`, `refresh`, `acceptTokens`, `signOut`. Single-flight rotating refresh; refresh ahead of expiry and on a cold start; a 401 refreshes once and replays once only when it is a token refusal (empty body, exactly `{"error":"Unauthorized"}`, `token_stale`: `AuthApiError.isTokenRefusal`), any other 401 body is an answer; a refresh that proves nothing (outage, 429, proxy page, timeout, network) rejects with `SessionRefreshUnavailableError` and keeps the session, a 400/401/403 with a JSON body ends it; a refresh that outlives a sign-out writes nothing; sign-out clears first then revokes the refresh token with `token_type_hint: refresh_token` (`/token/revoke`, or `/oauth/revoke` with `client_id`), time-boxed.
- `createNativePasskeys`: `signIn` (identified or discoverable), `verifyMfa`, `register` (retries once with a `factor_enrol` proof when Lullaby asks), `mintStepUpProof(purpose, { method: 'passkey' | 'totp' | 'otp' })`. `PasskeyError` keeps `cancelled` and `no_credentials` apart. `signInStep` / `SignInStep`: the `mfa_token` and `password_change_token` stay in a closure, never stored or serialised.
- `withStepUp`, `stepUpPurposeOf`, `createStepUpProofs`, `STEP_UP_HEADER`: one retry after `403 step_up_required` naming a purpose.
- `createHostedFlow`, `isRedirectTo`, `webCrypto`, `expoCrypto`, `createMemoryKeyValue`, `createSecureKeyValue`: OAuth authorization-code + PKCE for Lullaby's hosted pages; the transaction is spent by the first return (a forged `state` cannot be followed by the real link), `iss`, expiry and `error` are checked, nothing is exchanged on a refusal.

### Review fixes (before 0.3.0 is published)

- **example-health's refresh**: `refreshEndpoint: 'oauth'` sends `POST /oauth/token` (form `grant_type=refresh_token`, `client_id`) with an `Idempotency-Key` that is written to the store before the request, reused for one retry after a network error and for the next refresh if that fails too, and replaced after a success; the answer's `refresh_absolute_expires_at` and `refresh_family_id` are stored (`NativeTokens.refreshAbsoluteExpiresAt`, `refreshFamilyId`, `pendingRefreshAttemptId`). Without the key Lullaby answers 400, and a retry under another key revokes the token family. (example-mobile-legacy's setting is `refreshEndpoint: 'token'`, see the re-check fixes below.) The README no longer says the server rotates once either way.
- **Hosted flow**: the code exchange sends the transaction's `Idempotency-Key` (`HostedResult.attemptId`) and retries once after a network error with it; it goes through the adapter's transport (`auth.rawFetch`: `X-Lullaby-Client`, device headers, timeout); one result is one exchange; a doubled deep link at once gets the first result instead of a second exchange; `peek()` no longer returns the PKCE verifier.
- **Storage**: `options` (`keychainService`, `keychainAccessible`) goes to `getItemAsync`, `setItemAsync` and `deleteItemAsync` in `createSecureTokenStore` and `createSecureKeyValue`. `legacySnakeCaseCodec` never writes an `undefined` `expires_at` or an empty `access_token`, so a rollback to a build without the package still parses (m-new's schema).
- **`authFetch`**: on the app's own backend (any origin but `baseUrl`) every 401 is a token refusal by default (the operator's backend answers a refused token with a coded `invalid_credentials` 401); `isRefusal(response)` configures it. Lullaby's origin keeps `isTokenRefusal`. The rejection cases are documented.
- **Refresh outcomes**: only Lullaby's own refusals (`invalid_grant`, `session_ended`, `session_revoked`, `session_expired`, `account_suspended`, `/refresh`'s plain messages) end the session; a bare `{"error":"Forbidden"}` and the like keep it. An outage near the end of a still-valid access token uses that token and backs off for `refreshCooldownMs` (30 s) or `Retry-After`.
- `createNativeAuth` throws without `clientId` for `revokeEndpoint: 'oauth'` or `refreshEndpoint: 'oauth'`. `stepUpPurposeOf` also reads `{ error: { code: 'step_up_required', purpose } }` and status 428.

### Re-check fixes (before 0.3.0 is published)

- **example-mobile-legacy's refresh**: `refreshEndpoint: 'token'` is what the app sends today: `POST /token` as a form (`grant_type=refresh_token`, `client_id`, `refresh_token`), no `Idempotency-Key`. Lullaby decides from the request's `client_id` whether to rotate (`example-mobile` does not and the answer has no `refresh_token`), so an answer without one keeps the refresh token held and one with one stores it. It is m-new's documented setting (needs `clientId`); the README no longer says m-new keeps `/refresh`. Tests run against a fake written from `handlers/token.rs`.
- **`healthV1Codec`**: example-health's `auth.session.v1` record (`SecureSessionRecordV1`) as a `TokenCodec`, key order and strictness included; a record Health wrote decodes and re-encodes to the same string. `NativeTokens.authenticatedAt` and `assuranceLevel` carry the two fields the adapter does not know (`acceptTokens` takes them in `extra`). The README's Health recipe is a `TokenStore` over `SecureCredentialStore` (it keeps the installation-epoch check) using the codec; "default codec, `persistAccessToken: false`" is gone.
- **A refresh never writes over a newer sign-in**: the store is re-read and the refresh token compared right before each write in the refresh path (the attempt-key write and the result write), and the next attempt key is made before that read, not between it and the write.
- **Cooldown inside the recovery window**: after a rotating (`'oauth'`) attempt whose key was sent, the cooldown is capped at 60 s (Lullaby keeps the answer for its key for 120 s), whatever `Retry-After` or `refreshCooldownMs` say.
- **`randomId` is checked when it is made**: 22 to 200 printable ASCII characters (the server's rule), else a clear `Error`, before anything is stored or sent. A bad key made after a successful rotation cannot lose the answer: the session is stored without a pending key and the next refresh makes its own.
- **The cooldown covers an ended token too**: an ended access token or a cold start rejects with `SessionRefreshUnavailableError` (`retryAfterSeconds` = what is left) until the cooldown is over, instead of sending a request on every call; `authFetch` and the 401 refresh follow it. `auth.refresh()` still always tries.

### Build

- Four entries (`.`, `./web`, `./ui`, `./native`), each in ESM, CJS and types. The native entry shares the core build, so `AuthApiError` is one class across `.`, `web` and `native`; `scripts/check-dist.mjs` checks that and that no built file imports a React Native or Expo module. No `react-native` export condition is needed: the entry is plain ESM/CJS with no platform code.

## 0.2.1

- Fix: Lullaby's refused-token 401 is `{"error":"Unauthorized"}` (its bare-error layer fills every bodiless 4xx), never an empty body, so 0.2.0's BFF routes never refreshed on it and answered a wrong-code style error instead of signing in again. New `AuthApiError.isTokenRefusal` (empty, exactly `{"error":"Unauthorized"}`, or `token_stale`) drives the refresh and the `unauthenticated` answer.

## 0.2.0

Two new entries beside the core client. The core entry is unchanged, apart from the `X-Lullaby-Client` version it sends (now `0.2.0`).

### `@lullaby/auth-client/web` (W3.2b)

The BFF adapter: an httpOnly sealed cookie holds the tokens, and they never reach the browser. Framework-neutral (Web `Request` and `Response`), so one set serves TanStack Start server routes and Next.js route handlers. Lifted from example-portal's sign-in code (identity programme W3.4) with its tests.

- `createSealer`: AES-256-GCM cookie sealing under a PBKDF2 key from the app's secret (at least 32 characters), key derived once. The format is example-portal's, so adopting it does not sign desks out (`salt: 'example-portal-session'`).
- `createWebSession`: the cookie session. Idle (1 h) and absolute (24 h) caps, Lullaby's own refresh limit, activity written at most every 5 minutes, refresh with rotation (one refresh per refresh token, replaced-token chains A→B→C followed for 5 minutes so a request holding an old cookie never writes a dead token back), `resolve(request)` that reads, checks, refreshes and returns `commit(response)`, and `revoke` with `token_type_hint: refresh_token`.
- `guardRefusal`, `crossOriginRefusal`, `isSameOrigin`, `routedPath`: the same-origin guard (named `Origin` must be this host, `Sec-Fetch-Site` fallback, never `Referer`) and the JSON-only rule under a prefix, computed on the path the way a router decodes it.
- `safeRedirectPath`: only a path of this site; dot-segment, backslash and control-character tricks end at the landing page.
- `createOauthBinding`: binds the hosted sign-in's `state` to the browser (`__Host-` cookie in production, duplicate cookies refused).
- `ask`, `refusal`, `guarded`, `refusedWith`, `codeOf`: one way to ask Lullaby and one error shape for the browser (`{ error, code? }`).
- `createSecurityRoutes`: server handlers for the BFF contract the `ui` screens speak (sessions, password, authenticator app, backup codes, passkeys, activity, step-up). Answers are whitelisted field by field. See the README for the contract.
- `createPasskeyLoginRoutes`: passkey sign-in start and finish; finish writes the session cookie, with an `accept` hook for the app's own seat check (a refusal revokes the session at Lullaby).
- `createPasskeyClient`: the browser's passkey wrapper over `navigator.credentials` (sign in, add a passkey, passkey step-up).

### `@lullaby/auth-client/ui` (W3.2d, W7.3)

Hooks and unstyled React screens. They talk to the app's own BFF routes, never to Lullaby. React is an optional peer dependency (18 or 19). No styling is imposed: `className`, `classNames` slots, `data-*` attributes and `labels`.

- `useSession`, `useSecurity`, `AuthUiProvider`.
- `SessionList`, `SecurityCenter` (devices, password, authenticator app with backup codes, passkeys, recent activity, and the step-up check an enrolment can ask for).
- `createSecurityApi`, `SecurityApiError`.

### Review fixes (still 0.2.0, unpublished)

- **Passkey sign-in no longer leaks the second step's tokens.** `mfa_token` and `password_change_token` are sealed into a 5-minute `__Host-` (production) `HttpOnly` `SameSite=Lax` cookie; the page gets flags only. New `POST mfa` and `POST password-change` on `createPasskeyLoginRoutes` finish the step through the same `accept` → `user` → session path as `finish`; `createPasskeyClient` gets `completeMfa` and `completePasswordChange`. `accept`/`user` throwing revokes the session at Lullaby (500 `sign_in_failed`); `refresh_absolute_expires_at` reaches the cookie.
- **Step-up on the gated routes.** `proof: true` on backup-code regeneration, authenticator-app disable, passkey delete, sign-out-others and password change. A 403 `step_up_required` carries its `purpose` to the page (`SecurityApiError.purpose`, `PasskeyError.purpose`); `useSecurity` mints that purpose (fallback `factor_enrol`), sends a held proof only to the action that asked for it, and drops it once spent; `SecurityCenter` retries those actions after the check. `createSecurityApi`'s five actions take `stepUpProof`.
- **Cookies.** The session cookie is `__Host-` prefixed where Secure (`hostPrefix: false` opts out), the old name is cleared on every write and read only inside a window (below). `create`, `clear`, `cookieFor` return `string[]`; `Resolved` has `setCookies: string[]` (was `setCookie`). A refresh that Lullaby refuses after the API refused the token clears the cookie (401 `session_ended`); an unreachable Lullaby is 503 `unavailable`, not a 401. `forceRefresh()` returns `'refreshed' | 'expired' | 'unavailable'`. A 401 `session_required` on step-up is 401 `unauthenticated`.
- **Seal format.** A leading version byte and the purpose as AES-GCM additional data; `sealer.for(purpose)`. example-portal's unversioned cookies still open through the session sealer.
- **UI.** `useSession` drops a stale answer after `signOut` or a newer ask; `useSecurity` clears loaded data when the session ended.
- `hostPrefixSince` later than now is refused (construction) or ignored (function form); README says people sign in once on adoption.
- `legacyStartedAt` documented with the bundler's `define`; README notes mixing the ESM and CJS entries.

### Second review fixes (still 0.2.0, unpublished)

- **The old cookie name is time-boxed.** Reading the unprefixed name for ever let a sibling `*.example.com` page plant its own valid session there (`Domain=.example.com`) and have it accepted after sign-out. New `hostPrefixSince` (required where the name is prefixed; the `__Host-` build time): the old name is accepted only for a session whose sealed `started_at` is before it, and only until 24 hours after it; anything else is refused as signed out with a clearing `Set-Cookie`. `legacyNameFallback: false` drops it entirely. `cookieParentDomain` adds a `Domain=` clear beside the host-only one (on writes, `clear()` and refusals). `createWebSession` throws without `hostPrefixSince` in production.
- `useSecurity` drops a held proof only when the refused call sent it; another action's `step_up_required` leaves it.
- `sealer.for('session')` and `for('')` throw (also through `session.sealerFor`); `session.unseal` throws `SealError` for a value that is not a session.
- `createPasskeyLoginRoutes`: a 429 from a rate limiter (no word about the token) keeps the challenge cookie; only Lullaby's "too many MFA attempts" 429 clears it. `mfaCookieName` already starting with `__Host-` is not prefixed twice.

### Build

- Three entries (`.`, `./web`, `./ui`), each in ESM, CJS and types. The core and web entries share one build so `AuthApiError` is one class across them (checked by `scripts/check-dist.mjs`). The ui entry starts with `"use client"`.
