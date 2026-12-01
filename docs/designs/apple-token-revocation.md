# Revoking Sign in with Apple when a login is erased

Status: proposed, 1 Dec 2026. Needed before any app turns Sign in with Apple on (Borrro keeps it off).

## Why

App Store guideline 5.1.1(v): an app that offers account deletion and Sign in with Apple must revoke the person's Apple
tokens when the account is deleted, through Apple's REST API (`POST https://appleid.apple.com/auth/revoke`). Otherwise
the app stays listed under the person's Apple ID ("Sign in with Apple" apps), and a later Apple sign-in silently links
back. Apple has rejected apps for this since June 2022.

Today Lullaby can't revoke:

- Native sign-in (`POST /social/token`) takes only Apple's ID token. An ID token can't be revoked; Apple revokes a
  **refresh token** or an **access token**, which only exchanging the **authorization code** yields.
- The web flow (`/social/apple/callback`) does exchange the code, but keeps nothing from Apple's answer.
- Erasure (`storage/src/erasure.rs` `erase_on_request`, and the retention worker) deletes the social identity row and
  never tells Apple.

## Design

1. **Native clients send the authorization code.** `SocialTokenRequest` gains `authorization_code` (optional; Apple
   only). `expo-apple-authentication` already returns `authorizationCode` beside `identityToken`; Borrro's app passes
   it through `exchangeIdToken`.
2. **Lullaby exchanges it once, at sign-in.** `POST https://appleid.apple.com/auth/token` with
   `grant_type=authorization_code`, `code`, `client_id` (the bundle id the ID token was issued to, already checked
   against `native_client_ids`) and `client_secret` (`apple_client_secret`, ES256 with `APPLE_TEAM_ID`, `APPLE_KEY_ID`,
   `APPLE_PRIVATE_KEY`). The web callback keeps the refresh token it already receives.
   - A failed exchange does not fail the sign-in (the ID token is already verified); it is logged and the row records
     `apple_refresh_token = null`, so revocation falls back to the next sign-in that brings a code.
3. **The Apple refresh token is stored sealed** with `SECRETS_MASTER_KEYS` (like TOTP secrets), on the social identity
   row, with the `client_id` it was issued to. A newer one replaces the older (Apple issues one per code).
4. **Erasure revokes before it deletes.** In `erase_on_request` and the retention worker, for each Apple identity with
   a token: `POST https://appleid.apple.com/auth/revoke` with `client_id`, `client_secret`, `token`,
   `token_type_hint=refresh_token`. Apple answers 200 for a token it already forgot.
   - Revocation is best effort and must not block the erasure (a person's right to be erased doesn't wait on Apple):
     a failure is recorded on the erasure job (`apple_revoke_failed`) and retried by the job runner a few times.
   - The same call runs when a person unlinks Apple from their account.
5. **Config.** Revocation needs the same `APPLE_TEAM_ID`, `APPLE_KEY_ID` and `APPLE_PRIVATE_KEY` the web flow uses.
   Boot refuses `[social.apple] enabled = true` without them on production, so a deployment can't offer Apple sign-in
   it can't revoke.

## Tests

- Unit: the revoke request body and client secret claims; a failed exchange still signs in.
- Integration (DB): erase a user with an Apple identity and a stored token against a stubbed Apple endpoint; the revoke
  is sent once, the row is gone, a failed revoke is recorded and retried, and the erasure still completes.
- Borrro: `exchangeIdToken` sends `authorization_code` for Apple; a closed account's Apple login is revoked
  (dev, with Apple's sandbox).

## Not in scope

Google: closing Google sign-in has no revocation requirement in Play policy; Google's token revoke
(`oauth2.googleapis.com/revoke`) can follow the same pattern later.
