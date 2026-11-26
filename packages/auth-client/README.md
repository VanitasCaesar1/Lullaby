# @lullaby/auth-client

The client library for Lullaby: a typed client generated from the service's OpenAPI document, a web adapter for apps with a server (the BFF pattern), a native adapter for Expo apps, and unstyled React screens for the security centre.

| Entry | What it is | Runs in |
| --- | --- | --- |
| `@lullaby/auth-client` | Generated calls, Zod schemas, typed errors, single-flight refresh, `token_stale` retry | anywhere with `fetch` (React Native too) |
| `@lullaby/auth-client/web` | Cookie session, guards, security route handlers, passkey wrapper | your server (Web `Request`/`Response`); the passkey wrapper in the browser |
| `@lullaby/auth-client/native` | Keychain token store, `createNativeAuth` (single-flight refresh, token-refusal retry, revoke), passkey adapter, step-up proofs, hosted sign-in (PKCE) deep-link flow | Expo / React Native (no native module is imported: the app passes them in) |
| `@lullaby/auth-client/ui` | `useSession`, `useSecurity`, `SessionList`, `SecurityCenter` | the browser (React 18 or 19) |

Install from the GitHub Packages registry and pin the exact version.

## Core client

```ts
import { createAuthClient, identify } from '@lullaby/auth-client';

const auth = createAuthClient({
  baseUrl: 'https://auth.example.com',
  getTokens: () => stored,
  setTokens: (tokens) => void (stored = tokens),
});
await identify({ client: auth.client, body: { identifier: 'asha@example.com' } });
```

A failed call rejects with `AuthApiError` (`status`, `code`, `kind`, `retryAfterSeconds`) whatever shape Lullaby's refusal had. A `401 token_stale` is answered with one refresh and one retry. Mobile apps hold tokens themselves with this entry.

## Web apps: the BFF pattern

A web app does not give tokens to the browser. Its server holds them in one sealed, `HttpOnly`, `SameSite=Lax` cookie and calls Lullaby for the page. The `web` entry is that server half; the `ui` entry is the page half.

### The session

```ts
// lib/auth.server.ts
import { createWebSession, createSecurityRoutes, createPasskeyLoginRoutes } from '@lullaby/auth-client/web';

export const session = createWebSession({
  secret: process.env.SESSION_SECRET!, // at least 32 characters
  cookieName: 'lullaby_app_session',
  auth: { baseUrl: process.env.AUTH_ISSUER!, clientId: 'example-website', clientSecret: process.env.AUTH_CLIENT_SECRET },
  // idleSeconds: 3600, absoluteSeconds: 86_400, salt: 'example-portal-session' (to keep existing cookies readable)
  // legacyStartedAt: __BUILD_TIME__, see "Cookies" below
  hostPrefixSince: __BUILD_TIME__, // REQUIRED in production (the __Host- name's build time), see "Cookies" below
  // cookieParentDomain: '.example.com', // clears a sibling-planted old-name cookie too
});

export const security = createSecurityRoutes({ session }); // mounted at /api/auth/security
export const passkeys = createPasskeyLoginRoutes({ session }); // mounted at /api/auth/passkey
```

In your own routes, `resolve` reads the cookie, applies the caps, refreshes when the access token is near its end, and tells you what to do:

```ts
const resolved = await session.resolve(request);
if (resolved.status === 'anonymous' || resolved.status === 'ended') return redirectToSignIn(resolved.setCookies ?? []); // Set-Cookie headers: clears the dead cookie
if (resolved.status === 'unavailable') return new Response('Try again', { status: 503 }); // keep the cookie
const res = await callBackend(resolved.accessToken);
return resolved.commit(res); // writes activity and new tokens onto the response
```

Call `commit` when the response is built, not before: a parallel request may have refreshed meanwhile, and `commit` never writes a replaced refresh token back. Refresh bookkeeping is in this process's memory, so run one server replica (or move it to a shared store) before scaling out.

### TanStack Start

```ts
// src/routes/api/auth/security.$.ts
import { createFileRoute } from '@tanstack/react-router';
import { security } from '@/lib/auth.server';

export const Route = createFileRoute('/api/auth/security/$')({
  server: { handlers: security.handlers }, // GET, POST, DELETE, each taking { request }
});
```

The same shape for `/api/auth/passkey/$` with `passkeys.handlers`. Guard every other state-changing route too, once, in global request middleware:

```ts
import { createMiddleware } from '@tanstack/react-start';
import { guardRefusal } from '@lullaby/auth-client/web';

export const apiRequestGuard = createMiddleware({ type: 'request' }).server(async ({ request, next }) =>
  guardRefusal(request, { jsonOnlyPrefixes: ['/api/auth'] }) ?? (await next()),
);
```

### Next.js (App Router)

```ts
// app/api/auth/security/[...path]/route.ts
import { security } from '@/lib/auth.server';
export const { GET, POST, DELETE } = security.handlers; // each takes (request, context)
```

```ts
// app/api/auth/passkey/[...path]/route.ts
import { passkeys } from '@/lib/auth.server';
export const { POST } = passkeys.handlers;
```

Use `export const runtime = 'nodejs'` if you refresh on the server with a Node-only `fetch` agent; the adapter itself uses only Web APIs (`crypto.subtle`, `Request`, `Response`).

### Cookies

- **Name.** Where cookies are `Secure` (`secure`, default `NODE_ENV === 'production'`) the session cookie is `__Host-<cookieName>` (`Path=/`, no `Domain`: a sibling subdomain cannot set or replace it). `hostPrefix: false` opts out. `create`, `clear` and `cookieFor` therefore return arrays of `Set-Cookie` values (one in dev), and `resolve`'s `setCookies` is an array: append each.
- **The old (unprefixed) name is a time-boxed migration, not a permanent fallback.** A sibling `*.example.com` page can set a cookie with `Domain=.example.com` under the old name, holding a valid session of its own; if the old name were always read, that session would be accepted after the person signs out, and `clear()` could not remove it. So the old name is read only for a session sealed before the switch: `hostPrefixSince` (a time, or a function; the time of the build that introduced the `__Host-` name, fixed by the bundler like `legacyStartedAt`, never computed at startup) is **required** in production, and a value under the old name is accepted only if its sealed `started_at` is before that moment and the clock is within 24 hours after it. A value with no `started_at`, one minted later, or any value after the 24 hours is refused: `resolve` answers `anonymous` with a clearing `Set-Cookie` for the old name, `read` gives `null`. An accepted one is rewritten under `__Host-` on that response (and the old name cleared), so it is used once. `legacyNameFallback: false` drops the fallback at once (nothing is read under the old name, no `hostPrefixSince` needed): set it after the 24 hours. Every write, `clear()` and every refusal clear the old name host-only; give `cookieParentDomain: '.example.com'` and they also clear it with `Domain=<that>`, which removes a planted cookie (a browser honours that on any host inside the domain). A cutoff later than now (wrong units, a typo) is refused when the session is created, and a function that returns one reads nothing under the old name. Not covered: a sibling that holds a still-valid pre-switch session can replay it inside the 24 hours. **Adopting it over an older cookie:** a cookie written before the caps carries no `started_at`, so under the `__Host-` name in production it is refused and every user signs in once more; `legacyStartedAt` only applies under the current name (`hostPrefix: false`, or dev).
- **Seal format.** `base64url(0x01 || iv || ciphertext || tag)`, AES-256-GCM, with the use of the value (`session`, `passkey-mfa`…) as additional authenticated data: a value sealed for one use is refused by every other (`session.sealerFor(purpose)`, `createSealer(...).for(purpose)`; `session` and the empty name are refused, so a purpose sealer cannot stand in for the session one). `session.unseal` checks that the value is a session, as `read` does. The session sealer still opens the unversioned format example-portal wrote (keep `salt: 'example-portal-session'`); sealers for other purposes never do.
- **`legacyStartedAt`.** A cookie written before the caps has no `started_at`; it is taken to have begun at `legacyStartedAt` (a time, or a function), never later, so replaying it does not restart its 24 hours. The default is when this process started, which gives such cookies a fresh 24 hours on every restart. Pass the time of the build that introduced the caps, fixed by the bundler: Vite `define: { __BUILD_TIME__: Date.now() }` (declare `const __BUILD_TIME__: number`) and `legacyStartedAt: __BUILD_TIME__`; Next.js `env`/`webpack.DefinePlugin` likewise. Once every cookie older than the caps has expired (24 hours after that deploy), the option no longer matters.
- **A refresh that fails mid-request.** When Lullaby refuses a token and then refuses the refresh token, the answer is `401 session_ended` and the cookie is cleared; when Lullaby cannot be reached it is `503 unavailable` and the cookie is kept. `resolved.forceRefresh()` says which: `'refreshed' | 'expired' | 'unavailable'`.

### Other helpers

- `safeRedirectPath(value, { fallback })`: for the `redirect_to` of a sign-in link. Only a path of this site comes back.
- `createOauthBinding({ name })`: the hosted sign-in's `state`-to-browser binding (`start()` on the way out, `read` and `same` on the callback).
- `guardRefusal` / `crossOriginRefusal` / `isSameOrigin`: the same-origin guard. A named `Origin` must be this host (the host a proxy forwards in `X-Forwarded-Host` counts); `null` and junk are refused; with no `Origin`, `Sec-Fetch-Site` of `cross-site` or `same-site` is refused; `Referer` is never consulted. Under `jsonOnlyPrefixes` a body must be JSON.
- `ask(call)` and `refusal(error, options)`: run a generated call as `{ ok, data } | { ok: false, error }`, and answer the browser with `{ error, code? }`.
- `session.revoke(sessionOrToken)`: ends the session at Lullaby with `token_type_hint: 'refresh_token'`. Use it when your own sign-in check (a seat check) turns a person away after Lullaby issued tokens.

## The BFF route contract

`createSecurityRoutes` implements this; the `ui` screens speak it. Implement it yourself if your server is not Web-`Request` based. Base path default: `/api/auth/security`. Every route answers `Cache-Control: no-store`; bodies are JSON; a state change needs a same-origin request and `Content-Type: application/json`.

| Method and path | Body | Answer | Lullaby call |
| --- | --- | --- | --- |
| `GET session` | | `200 { authenticated, user?, reason? }` (never a token) | none |
| `POST sign-out` | | `{ ok: true }`, cookie cleared | `POST /token/revoke` |
| `GET sessions` | | `{ sessions: [{ id, is_current, device_name, browser, os, city, country, location, ip_address, created_at, last_used_at }] }` | `GET /sessions` |
| `DELETE sessions/:id` | | `{ ok: true }` | `DELETE /sessions/{id}` |
| `POST sessions/revoke-others` | | `{ revoked_count }` | `POST /sessions/revoke-all` |
| `POST password` | `{ current_password, new_password }` | `{ ok: true, warnings: string[] }` | `PUT /password` |
| `GET totp` | | `{ enabled, has_backup_codes, backup_codes_remaining }` | `GET /2fa/totp/status` |
| `POST totp/setup` | `{ code? }` | `{ qr_code, qr_uri, secret }` | `POST /2fa/totp/setup` |
| `POST totp/enable` | `{ code }` | `{ enabled, backup_codes }` (shown once) | `POST /2fa/totp/enable` |
| `POST totp/disable` | `{ code }` | `{ disabled }` | `DELETE /2fa/totp` |
| `GET backup-codes` | | `{ count }` | `GET /2fa/backup/count` |
| `POST backup-codes/regenerate` | | `{ codes, count }` | `POST /2fa/backup/regenerate` |
| `GET passkeys` | | `{ passkeys: [{ id, name, created_at, last_used_at, platform }] }` | `GET /2fa/passkeys` |
| `DELETE passkeys/:id` | | `{ ok: true }` | `DELETE /2fa/passkeys/{id}` |
| `POST passkeys/register/start` | `{}` | `{ challenge, session_id }` | `POST /2fa/passkey/register/start` |
| `POST passkeys/register/finish` | `{ session_id, name, credential }` | the new passkey | `POST /2fa/passkey/register/finish` |
| `GET activity?limit&before` | | `{ events: [...], next_cursor, total }` (`limit` at most 100) | `GET /account/activity` |
| `POST step-up/otp` | | `{ channel, destination_hint, request_id }` | `POST /account/step-up/otp` |
| `POST step-up/passkey/start` | | `{ challenge, challenge_id }` | `POST /account/step-up/passkey/start` |
| `POST step-up` | `{ purpose, method, code \| otp+request_id \| challenge_id+credential }` | `{ proof, expires_in, purpose }` | `POST /account/step-up` |

Rules every route follows:

- **Errors** are `{ error: string, code?: string }` with a status. `error` is a sentence for the person. Codes the screens act on: `unauthenticated` and `session_ended` (401: send them to sign-in; the cookie is cleared on `session_ended`), `wrong_password`, `wrong_code` (400: the person is still signed in, so a wrong secret is never a 401), `step_up_required` (403), `code_required` (409: the authenticator app is on and setup needs a current code), `CROSS_ORIGIN` (403), `UNSUPPORTED_MEDIA_TYPE` (415), `unavailable` (503) and a 502 when Lullaby does not answer. A 429 keeps `Retry-After`.
- **The step-up proof** is the one thing the browser holds besides the cookie: short-lived, for one purpose, spent by Lullaby. The page sends it as `X-Lullaby-Step-Up` on the call that needs it: `totp/setup` and `passkeys/register/start` (when the account already has a passkey or authenticator app), and `backup-codes/regenerate`, `totp/disable`, `passkeys/:id` (DELETE), `sessions/revoke-others` and `password` (when Lullaby enforces a proof there); the server forwards it only if it looks like a proof (`spt_…`). A `403 step_up_required` reaches the page as `{ error, code: 'step_up_required', purpose? }`: `purpose` is what Lullaby wants the proof minted for (only a plain snake_case word is passed on), and `useSecurity` mints that one (`factor_enrol` when none is named). A `401 session_required` on `step-up` is `401 unauthenticated`: the session is gone. Lullaby mints a `factor_enrol` proof only from a passkey or the authenticator app, never from a code sent by SMS or email. Allowed purposes are `factor_enrol`, `mfa_change`, `passkey_change`, `password_change` and `revoke_other_sessions` (override with `stepUpPurposes`).
- **A 401 that refuses the access token** refreshes once and retries once: an empty body, exactly `{"error":"Unauthorized"}` (what Lullaby's bare-error layer puts on its middleware's 401), or `token_stale` (`AuthApiError.isTokenRefusal`). A 401 with any other body (a wrong password or code) is not retried and reaches the page as a 400.
- **Answers are whitelisted.** A field Lullaby adds tomorrow does not reach the page until `routes.ts` says so.

Passkey sign-in (`createPasskeyLoginRoutes`, base `/api/auth/passkey`): `POST start { identifier? }` answers `{ challenge, session_id }`; `POST finish { session_id, credential }` writes the session cookie and answers `{ ok: true, user }`.

When the account owes another step, **no token reaches the page**. The `mfa_token` or `password_change_token` is sealed into a short-lived (5 minutes) `HttpOnly`, `SameSite=Lax` cookie (`__Host-lullaby_passkey_mfa` where `Secure`; `mfaCookieName` renames it), no session cookie is written, and the answer is `{ ok: false, requires_mfa: true, mfa_methods, mfa_prompt?, reason? }` and/or `{ ok: false, password_change_required: true }` (plus `enrollment_required: true` when the account must first enrol a factor, which this flow cannot do). Then:

- `POST mfa { code, method?: 'totp' | 'backup', trust_device? }` reads the cookie, calls Lullaby's `/login/mfa` and goes through the same `accept` → `user` → session path as `finish`, so an app never has to write its own (and skip its seat check). A wrong code is `400 wrong_code` and the challenge stays (Lullaby allows a few tries, then burns it); a gone, expired or burned challenge is `401 mfa_expired` (the cookie is cleared; start again with the passkey).
- `POST password-change { new_password }` finishes a password change the account owes (an administrator-set starting password, or a breached one). Lullaby ends every session and issues no tokens, so the answer is `{ ok: true, requires_sign_in: true }`: send the person to sign in again. A refused password (policy, breach) is `400` with Lullaby's sentence and the token stays for another try.

In the browser, `createPasskeyClient().signIn()` resolves with these answers; `completeMfa({ code, method?, trustDevice? })` and `completePasswordChange({ newPassword })` call the two routes.

Options: `accept(tokens)` for your seat check (a refusal, or a throw from `accept`/`user`, revokes the session at Lullaby and writes no cookie; a throw is a `500 sign_in_failed`), `user(tokens)` for the stub the cookie holds (keep it small: browsers drop a Set-Cookie above about 4 KB), `requestHeaders(request)` for the visitor headers (forwarder key and address, user agent). Lullaby's refresh limit (`refresh_absolute_expires_at`, when it sends one) goes into the cookie.

## Expo apps: the native adapter

A mobile app holds its tokens itself. The `native` entry is the part every such app would write by hand: the keychain store, the refresh, the passkey sheet, the step-up proof and the browser round trip. It imports no React Native module: you pass `expo-secure-store`, `react-native-passkeys`, `expo-crypto` and `expo-web-browser` in, so it works with whichever version the app has (they are optional peer dependencies) and tests with plain objects.

```ts
// lib/auth.ts
import * as SecureStore from 'expo-secure-store';
import * as Passkeys from 'react-native-passkeys';
import {
  createNativeAuth, createSecureTokenStore, createNativePasskeys, withStepUp,
} from '@lullaby/auth-client/native';

export const auth = createNativeAuth({
  baseUrl: process.env.EXPO_PUBLIC_AUTH_URL!,
  clientId: 'example-app',
  refreshEndpoint: 'token', // POST /token, form, client_id=example-app (see "Refresh and revoke")
  store: createSecureTokenStore({
    secureStore: SecureStore,
    options: { keychainService: 'lullaby.auth', keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY }, // on every get, set and delete
    // persistAccessToken: false, // keep only the refresh token in the keychain
  }),
  headers: async () => ({ 'X-Device-ID': await getDeviceId(), ...deviceHeaders() }),
  fetch: appTransport, // the app's own transport, if it has one
  onSessionExpired: () => signedOut(),
});
export const passkeys = createNativePasskeys({ auth, passkeys: Passkeys, clientId: 'example-app', appSource: 'example-app' });
```

### Tokens and refresh

- `auth.client` takes any generated call (`identify({ client: auth.client, ... })`). It sends the bearer, `X-Lullaby-Client` and your `headers`, and types every failure as `AuthApiError`.
- `auth.authFetch` is the same bearer and refresh for the app's **own** backend (`api.example.com`): `await auth.authFetch(url, init)`. It resolves with the response (a 401 that stays after the replay included) and rejects when it cannot get one: with `AuthApiError` when the refresh it needed was refused (the session is over: tokens cleared, `onSessionExpired` has run), with `SessionRefreshUnavailableError` when that refresh could not be told (session kept, request not replayed), and with whatever `fetch` throws (`TypeError` offline, an abort) otherwise.
- **Refresh on refusal only.** Lullaby's own origin: a 401 is a token refusal, so the request is refreshed once and replayed once, only when its body is empty, exactly `{"error":"Unauthorized"}`, or `token_stale` (`AuthApiError.isTokenRefusal`); any other 401 body (`invalid_code`, `Invalid credentials`) is an answer and is thrown as it is. **The app's own backend** (any other origin, through `authFetch`) answers its own way, so there **every 401 is a token refusal** by default; pass `isRefusal(response)` (called with a clone of each 401) to narrow it. The replay is the last word, so a second refusal cannot loop. A request that carried no bearer is never replayed.
- **One refresh at a time.** Ten calls that meet an expired token share one refresh, and a request refused after another already refreshed is replayed with the stored token, not a second refresh. The access token is refreshed ahead of use when it ends within two minutes (`refreshSkewMs`, needs `expiresAt`) and on a cold start when only a refresh token was kept.
- **A refresh that proves nothing keeps the session.** Only Lullaby's own refusals end it (tokens cleared, `onSessionExpired` once): `invalid_grant`, `session_ended`, `session_revoked`, `session_expired`, `account_suspended`, and `/refresh`'s plain `Invalid refresh token`, `Session has been revoked`, `Session expired`, `User not found`, `Account is unavailable`, as a 400, 401 or 403. Everything else rejects with `SessionRefreshUnavailableError` (`retryable`, `retryAfterSeconds`) and the session stays: an outage, a 429, a proxy or WAF page, a bare `{"error":"Forbidden"}` or `{"error":"Unauthorized"}` from a middleware layer, an `invalid_request`, an empty 401, a timeout (`refreshTimeoutMs`), a network failure. A refresh that finishes after a sign-out or a new sign-in does not write over it.
- **An outage near the end of the access token does not stop calls.** When the token is inside the refresh skew but has not ended and the refresh cannot be told, `getAccessToken()` and `authFetch` use the token in hand and do not try again for `refreshCooldownMs` (30 s, or the answer's `Retry-After`, at most 5 minutes). A token that has ended, or none (a cold start), rejects with `SessionRefreshUnavailableError` as well, **and so does every later call until the cooldown is over, without a request** (`retryAfterSeconds` says how long is left; `authFetch` and a 401 refresh behave the same). `auth.refresh()` always tries, and a successful refresh or sign-in ends the cooldown.
- `auth.getAccessToken()` gives a token good for a call now (`null` when signed out), for code that builds its own requests.
- `auth.acceptTokens(answer, { userId? })` stores the tokens of a sign-in answer (password, OTP, hosted flow) with their expiry.
- `auth.signOut()` waits for a refresh in flight, clears the tokens **first**, then revokes the refresh token with `token_type_hint: refresh_token` (time-boxed; a failed revoke never keeps anyone signed in).

### Refresh and revoke

| Option | Request | Use it for |
|---|---|---|
| `refreshEndpoint: 'refresh'` (default) | `POST /refresh`, JSON `{ refresh_token }` | a first-party app on Lullaby's own refresh route |
| `refreshEndpoint: 'token'` | `POST /token`, form `grant_type=refresh_token`, `client_id`, `refresh_token` | the standard OAuth refresh; needs `clientId` |
| `revokeEndpoint: 'token'` (default) | `POST /token/revoke` (RFC 7009) | any app |
| `revokeEndpoint: 'oauth'` | `POST /oauth/revoke` with `client_id` | a public client; needs `clientId` |

Whether a refresh token rotates is the client's setting on the server (`rotate_refresh_tokens`, on by default). An answer that carries a new `refresh_token` has it stored; an answer without one keeps the token held. While the session is being refreshed the store is written only if it still holds the refresh token that was sent, so a sign-in that lands meanwhile is never overwritten.

### Storage

`createSecureTokenStore({ secureStore, key?, options?, codec?, persistAccessToken? })` keeps one JSON value in the keychain and one in-memory copy (a cold start's parallel reads make one keychain read; a read that began before a write cannot restore the older value). `createMemoryTokenStore()` is for tests. A `TokenStore` is three methods (`read`, `write`, `clear`), so an app with its own record format implements it over its storage. `options` (`{ keychainService, keychainAccessible }`) goes to every `getItemAsync`, `setItemAsync` and `deleteItemAsync`: an item saved under a `keychainService` is found only with it.

Codecs turn a session into the stored string and back. `defaultTokenCodec` writes `{ v: 1, accessToken?, refreshToken, expiresAt?, sessionId?, userId? }`. `legacySnakeCaseCodec` reads and writes a snake_case record (`access_token`, `refresh_token`, `expires_at`, `user_id`, `token_type`), for an app that stored its session that way before adopting the package, so nobody is signed out. Every record it writes has a non-empty `access_token` and a numeric `expires_at` (a session with no access token, or no known expiry, is written as already expired), so rolling back to a build without the package keeps people signed in. Write a `TokenCodec` of your own for any other format.

### Passkeys

```ts
const step = await passkeys.signIn({ identifier });          // or no identifier: discoverable
if (step.status === 'mfa_required') {
  await step.mfa.verify({ method: 'totp', code });            // or passkeys.verifyMfa(step.mfa)
}
```

- `signIn` resolves with a `SignInStep`: `signed_in` (tokens stored), `mfa_required`, `mfa_enrollment_required` or `password_change_required`. The `mfa_token` is held in a closure: not a property, not in `JSON.stringify`, never stored; `discard()` or a finished sign-in ends it. A wrong code rejects with `AuthApiError` and leaves the step open.
- Failures on the phone are a `PasskeyError` with a `code`: **`cancelled`** (the person backed out: say nothing), **`no_credentials`** (no passkey for the account here: offer another method), `unsupported`, `already_registered`, `failed` (`cause` has the native error). Lullaby's refusals stay `AuthApiError`.
- `passkeys.register({ name, stepUp })` adds a passkey; when Lullaby answers `403 step_up_required` for `factor_enrol`, `stepUp(purpose)` is asked for a proof and the start is retried once with it.
- `passkeys.mintStepUpProof(purpose, { method: 'passkey' | 'totp' | 'otp', code? })` returns `{ token, purpose, expiresAt }`; send the token in `X-Lullaby-Step-Up` (`stepUpHeaders(token)`).

### Step-up on a gated call

```ts
await withStepUp(
  (proof) => authFetchJson('/2fa/passkeys/123', { method: 'DELETE', headers: stepUpHeaders(proof) }),
  { getProof: (purpose) => askForCodeThenMint(purpose) }, // passkeys.mintStepUpProof(purpose, ...)
);
```

On `step_up_required` naming a purpose (403, or 428 from an app's own backend), `withStepUp` mints for that purpose and runs the call **once more**; the second run is the answer, whatever it is. No purpose named, another 403 code, or a cancelled prompt: the original error (or the cancel) comes back and nothing is retried. It reads `AuthApiError` and, by shape (`status`, `code`, `body.purpose`), the app's own error class, and the nested `{ error: { code: 'step_up_required', purpose } }` body. `createStepUpProofs()` holds one proof for one purpose, once, until it expires.

### Hosted sign-in and deep links

For the flows Lullaby hosts (sign-in, recovery, enrolment) there is no browser library inside the package, only the parts that must be right:

```ts
import * as WebBrowser from 'expo-web-browser';
import * as Crypto from 'expo-crypto';
import { createHostedFlow, createSecureKeyValue, expoCrypto, isRedirectTo } from '@lullaby/auth-client/native';

const hosted = createHostedFlow({
  auth, baseUrl: AUTH_URL, clientId: 'example-app', redirectUri: 'exampleapp://auth/callback',
  store: createSecureKeyValue({ secureStore: SecureStore }), // or createMemoryKeyValue()
  crypto: expoCrypto(Crypto), requireIssuer: true,
});
const result = await hosted.signIn({ openAuthSession: WebBrowser.openAuthSessionAsync, returnTo: { name: 'profileSecurity' } });
```

`begin()` keeps a fresh verifier and state (5 minutes) and builds the `/oauth/authorize` URL with S256. `complete(url)` checks the deep link and spends the transaction **whatever the outcome**: a `state` that does not match, a named issuer that is not this Lullaby (or none, with `requireIssuer`), an expired transaction, `error=` (`access_denied` is `cancelled`) all throw `HostedFlowError` and exchange nothing; the real link cannot be replayed into a transaction a forged one spent. Two of the same return at once (Android can deliver an intent twice) get the same result, not a second exchange. `exchange()` trades the code and verifier at `/oauth/token` through the adapter's transport (`X-Lullaby-Client`, your `headers`, the timeout) and stores the tokens; for a result already exchanged it gives the same tokens. `peek()` answers `{ state, returnTo }` only: the verifier is never read out of the store except inside `complete`'s result. Keeping the transaction in the keychain lets a return survive the app being killed behind the browser (Android): `complete(url)` from a `Linking` listener (`isRedirectTo(url, redirectUri)`) finds it. `returnTo` is plain data (a route name and ids), never a URL that came from outside.

### Adopting it in an existing app

- Replace the app's own session read, save, clear and refresh with `createSecureTokenStore` (with `legacySnakeCaseCodec`, or a codec for the app's own format, so existing installs stay signed in) and `createNativeAuth`. Keep device ids and other app state in the app; call your own hooks from `onSessionExpired` and after `acceptTokens`.
- The manual expiry check and "any 401 refreshes" logic in the app's API client become `auth.authFetch`; the 401 refresh then happens only on a token refusal.
- Passkey sign-in, MFA and enrolment become `passkeys.signIn`, `passkeys.verifyMfa` and `passkeys.register`; a cancellation is `error.code === 'cancelled'`.
- Sign-out is `auth.signOut()`. Step-up for a gated call (removing a passkey, say) is `withStepUp` around it with `mintStepUpProof`.
- An app's own OAuth transaction and PKCE code become `createHostedFlow` (`begin`, `complete`, `exchange`).

## Screens

```tsx
import { AuthUiProvider, SecurityCenter, useSession } from '@lullaby/auth-client/ui';

<AuthUiProvider basePath="/api/auth/security">
  <SecurityCenter
    className="stack"
    classNames={{ section: 'card', heading: 'h2', button: 'btn', input: 'input', error: 'text-red' }}
    onSignedOut={() => navigate('/login')}
  />
</AuthUiProvider>;
```

Nothing sets a style or a class. Theme with `className`, `classNames` slots (`section`, `heading`, `button`, `input`, `field`, `label`, `error`, `status`, `list`, `item`, `current`, `badge`, `meta`, `qr`, `secret`, `codes`, `code`, `note`, `stepUp`…) and `data-*` hooks (`data-current`, `data-severity`). Every word is in `labels`; pass `labels={{ signOutOthers: '…' }}` to reword or translate. `sections={['sessions', 'password']}` shows fewer sections.

- `useSession()` → `{ status: 'loading' | 'authenticated' | 'anonymous' | 'error', user, error, refresh, signOut }`. An outage is `error`, not `anonymous`: do not bounce a signed-in person to sign-in because the server blinked.
- `useSecurity({ sections?, onSignedOut? })` → `sessions`, `totp`, `passkeys`, `activity` (each `{ status, data, error, reload }`) and `revokeSession`, `revokeOthers`, `changePassword`, `totpSetup`, `totpEnable`, `totpDisable`, `regenerateBackupCodes`, `removePasskey`, `addPasskey`, `stepUp: { needed, confirm, cancel }`. `changePassword`, `revokeOthers`, `totpDisable`, `regenerateBackupCodes` and `removePasskey` open the check when Lullaby asks for one (`stepUp.needed` is the purpose it named) and take the proof the check minted on the retry; `SecurityCenter` does the retry for you.
- `<SessionList sessions onRevoke onRevokeOthers />`: the devices list on its own, for a page that wants only that.
- `createSecurityApi({ basePath, fetch })`: the typed client the hooks use, if you want the calls without React.

Backup codes and the authenticator secret are shown once and held only in component state.

## Mixing the ESM and CJS entries

The package has both. Importing `.` as ESM and `./web` through `require` (or the reverse) loads two copies of the core, so there are two `AuthApiError` classes and `instanceof` across them is false (the `kind`, `status` and `code` fields still agree). Within one entry, and between `.` and `./web` imported the same way, the class is shared. Import every entry the same way in one app (ESM for TanStack Start and Next.js), or match errors by `error.name === 'AuthApiError'`.

## Development

```bash
npm ci
npm run generate   # src/generated from openapi.json
npm run typecheck
npm test           # vitest; ui tests run under jsdom
npm run build      # tsup (ESM + CJS + types for all four entries) then scripts/check-dist.mjs
npm pack --dry-run # lists dist/index, dist/web/index, dist/ui/index, dist/native/index
```
