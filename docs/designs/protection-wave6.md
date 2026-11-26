# Wave 6 protection: captcha, lockout, stuffing detection, security alerts, adaptive MFA

*   **Author:** Claude Code (EGM draft, design sub-agent), for the Treato founders
*   **Status:** Revision 2 (30 Oct 2026), after the fresh-context readiness review
    (`.egm/wave6-readiness-review.md`). The founder approved building Wave 6 (29 Oct 2026) and
    delegated the review fixes; the decisions taken for them are recorded under "Decided by the
    founder". The list of what revision 2 contests is "Review resolution" at the end.
*   **Date:** 2026-10-30
*   **Sources read:** local `main` of `treato-auth` (30 Oct 2026; another agent is editing it, so
    anchors are symbols, not line numbers); `backendgo` `main` at `4ceeb9a0` (30 Oct 2026, read
    only with `git show main:<path>` and `git grep … main`; the checked-out branch is
    `feat/doctor-directory` and was not touched); treato-health `main` (notification parser); and
    the vendor pages under "Additional Resources". Revision 1 cited `bf3523a3` and the review
    `6b9c1d0f`; both are older than `4ceeb9a0`. Nothing here was run against a server, and
    nothing about DEV or prod configuration was checked: where a claim depends on a setting in
    Dokploy it says so.

--------------------------------------------------------------------------------

## Terms

*   **Start endpoint**: a public route that begins a sign-in or recovery and costs something
    (a message, a hash, a database read): `/login`, `/login/phone`, `/otp/send`,
    `/phone/otp/request`, `/email/otp/send`, `/magic-link/send`, `/register`, the Health OTP
    challenge, and the five this design adds to the captcha: `/password/reset/request`,
    `/reset-password/initiate`, `/recovery/send`, `/recovery/initiate` and `/identify`.
*   **Verify endpoint**: a route that checks a code or credential after a start (`/otp/verify`,
    `/login/mfa`, `/reset-password/complete`, …). Verify bodies carry no `captcha_token`, so a
    verify endpoint can never answer `captcha_required` (Item 3).
*   **Native exempt client**: a registered first-party public client with only custom-scheme
    redirects (`is_native_public_client`). With `captcha.exempt_native_clients` on (the default) it
    skips the captcha, because it cannot render a web widget. Documented in the source as a product
    choice, not a security boundary: a `client_id` is public.
*   **Widget-capable caller**: the provider is on, the key is set, and the caller is not a native
    exempt client. Everyone else (provider `none`, native exempt, or no `client_id`) cannot be
    asked for a token.
*   **Signal**: a counter in Dragonfly about failed attempts, keyed by an IP, an account or a
    device. **Level**: none, soft, hard. **Decision**: allow, delay, challenge, or refuse a
    *failing* request (Item 3).
*   **Alert**: an audit event under a key that fires the `Security.Alert` hook, plus an email to the
    account's own addresses (`security_alert.rs`).
*   **Hand-off**: the signed webhook from Treato ID to backendgo, which triggers a Knock workflow.
*   **IP key / device key / account key**: `HMAC-SHA-256(PROTECTION_KEY, value)` truncated to 16 hex
    characters, for the client address (IPv6 reduced to its /64 with `ipnet`), the device
    fingerprint, and a normalised identifier. The key is a server secret, so a stolen cache or log
    cannot be brute-forced back to an IPv4 address or an Indian phone number. Raw values never go
    into a cache key or a log.
*   **Unattributed address**: a request whose address is the TCP peer with no forwarding chain (a
    BFF on the internal network), or one carrying a valid forwarder key but no end-user address.
    It names a server, not a person, so it gets no IP key (Item 3).

## Overview

Treato ID already has most of the parts of a protection layer, in separate places that do not talk
to each other: a Turnstile verifier and a captcha gate on most start endpoints, a progressive
account lockout, a Have-I-Been-Pwned check, adaptive MFA rules for password sign-ins, a security
alert module for SSO events, and a per-IP rate limiter. This design connects them and fills the
five gaps the parity plan lists for Wave 6 (item 5 there, TOTP replay, is done):

1.  Captcha on password reset, `/identify` and account recovery.
2.  Lockout tests that run (the only ones are `#[ignore]`d), and the lockout fixes those tests expose.
3.  Credential-stuffing and device-rate detection, breached-password checks at sign-in, and what
    happens when a signal trips.
4.  Security alerts by Knock push plus email, including for phone-only users, and an operator alert.
5.  Adaptive MFA on OTP and passkey sign-ins.

## The Problem

What is wrong today, from source on local `main` (30 Oct 2026):

*   **Reset, recovery and identify are not behind the captcha.** The gate (`require_captcha`) is
    called by `/login`, `/login/phone`, `/otp/send`, `/phone/otp/request`, `/email/otp/send`,
    `/magic-link/send`, `/register` and the Health OTP challenge. It is not called by
    `POST /password/reset/request` (sends an email), `POST /reset-password/initiate` (sends an SMS),
    `POST /recovery/send` (sends an SMS or an email), `POST /recovery/initiate` or `POST /identify`.
    The first three cost money and can be used to spam a person or to run up the SMS bill. They
    share the `lookup` and `otp` rate-limit tiers (20 and 5 per minute per IP) and, for SMS, a
    per-number budget; nothing separates a person from a bot, and nothing caps SMS sends across all
    callers.
*   **`/identify` is already an enumeration oracle.** A known identifier answers `existing_user`
    with `password_set` and `passkey_available`; an unknown one answers `new_user`
    (`identify.rs`). `/login` answers "This account does not have a password set" for a known
    account with no password. This design does not close that (it would change the response shape);
    it raises the cost of using it from one address (S6).
*   **The only lockout test cannot say whether lockout works.**
    `brute_force_login_locks_after_failures` (`crates/api/tests/security_tests.rs:145`) is one of
    48 tests in `crates/api/tests/` marked `#[ignore = "requires running server"]`: it uses
    `reqwest` against `localhost:3005`. It also asserts the wrong thing. `/login` answers a locked
    account with **403** `"Account is temporarily locked…"`, but the test accepts only **429 or
    423**. The 429 it finds comes from the per-IP `auth` rate-limit tier (10 per minute) on the
    11th request, so it would pass with lockout switched off.
*   **Lockout has holes the ignored test hides.**
    *   `LockoutStore::record_failure` (`crates/storage/src/lockout.rs`) counts in one statement
        and sets the lockout level in a second, computed from the first statement's snapshot.
    *   `total_failed_attempts` never decays; only a success clears it (`reset` deletes the row).
    *   `/login` ignores a lockout read error (`if let Ok(Some(..))`): it fails open.
        `/login/phone` fails closed (500). `/login/phone` also ignores the `progressive_lockout`
        flag; `/login` honours it and, with it off, uses the legacy `users` book.
    *   Only password failures count. A wrong authenticator or backup code at `/login/mfa` is
        capped at 5 per challenge (`mfa_attempts:<token>`, read-then-write) and counts toward
        nothing else, and a correct password resets the lockout **before** the second factor. A
        person who holds the password gets unlimited fresh challenges, 5 codes each, limited only by
        the 10 per minute per IP tier.
    *   Two lockout books are kept. Only `/login` (email) writes `users.failed_login_attempts` and
        `users.locked_until` (and rewrites the whole user row on every failure), and Health OTP
        reads `user.is_locked()` (answering 423 `account_locked`). So wrong *passwords* lock an
        email-and-password person out of Health's *OTP* sign-in.
    *   Resets are inconsistent: only the SMS reset (`password_reset.rs`) clears `account_lockouts`;
        the email reset (`password.rs`) and recovery (`recovery_ladder.rs`) clear only the legacy
        columns, and a passkey sign-in clears only the legacy columns too.
    *   `Identifier.Lockout` fires from the legacy counter, and `/login/phone` never fires it.
    *   The admin console's `unlock_user` clears only the legacy columns, and its `locked` field is
        computed from `users.locked_until`.
    *   An unknown identifier returns "Invalid credentials" before any Argon2 work in `/login` and
        `/login/phone`, so a known account takes measurably longer to refuse.
*   **No detection above one IP.** Every limit is a count per client address. Nothing sees one IP
    trying many accounts, one account attacked from many IPs, or one device cycling accounts. Mobile
    carriers, clinics and BFFs put many people behind one address, so a raw per-IP count must stay
    high and cannot catch stuffing.
*   **The breached-password check runs only when a password is set** (`check_breach`,
    `handlers/mod.rs`, mode `BreachCheckMode`: enforce, warn, off). A password that was fine when
    chosen and has since appeared in a breach is never noticed.
*   **Alerts exist for SSO events only, and the push half is not built.** `security_alert.rs`
    raises eight `Organization.Sso.*` events, each firing the `Security.Alert` hook, and emails the
    account. The doc comments say backendgo turns the hook into a push. On `backendgo` `main` there
    is no receiver for a Treato ID webhook (the `user.created` and OpenFGA-sync events there are
    backendgo's own event bus; the only `webhook-signature` code is Cashfree's) and no code that
    emits a security push. The `health-security-alert` Knock workflow **is committed on `main`**
    (`.knock/workflows/health-security-alert/`: in-app feed `health-in-app` and Expo push
    `health-expo`, fixed text "There was a security update on your account…", no email step; the
    two-app plan records it as activated in Knock development and prod as unverified), but
    `knock/health.go` still lists it as RESERVED with no producer, and the Knock plan says "no
    backend emit sources yet". Lockout, new-country sign-ins and breach findings raise nothing
    except: a new-address email (only when `security.detect_suspicious_logins` is on, and its
    default is **off**; whether Dokploy turns it on is unverified) and the adaptive-MFA email. A
    phone-only person has no email at all.
*   **Adaptive MFA stops at passwords.** `adaptive_reason` is called in `POST /login` and
    `POST /login/phone`. The OTP, magic-link, social, upstream, Health OTP and passkey sign-ins
    never evaluate it.

## Goals

*   Reset, recovery and identify carry the same Turnstile gate as the other start endpoints, with
    the cost-bearing ones always gated and the free ones gated when a signal trips.
*   Lockout is correct (one atomic statement, decays, fails closed), counts every second-factor
    guess an attacker can start, is one book, is honoured by one gate on every path, and has tests
    that run in the normal `cargo test --workspace`.
*   Signals (per IP, per account, per device) slow and, for failing requests only, refuse
    stuffing, in one module, with the thresholds in one file. A request with a correct credential
    is never refused by a signal.
*   A correct password that appears in a breach is noticed at sign-in and forces the second factor
    for people who have one.
*   Every protection event reaches the account holder by email where there is one and by push where
    the apps are installed, through Knock, without Treato ID holding Knock credentials. Operators
    hear about platform-wide spikes and SMS-budget breaches.
*   The adaptive MFA rules apply to every first factor, and a challenge is forced only on callers
    that can answer it.
*   No endpoint changes request or response shape for an existing caller. The additions are new
    optional request fields (`captcha_token`, `client_id`, `supports`) and new refusal values.

## Non-Goals

*   **No new SMS features.** No SMS second factor, no SMS invitation, no SMS alert. Phone-code
    sign-in and the existing SMS reset stay as they are (founder, 29 Oct 2026). The global SMS
    budget (D18) only *limits* sends.
*   **No feature flags or kill switches** for new behaviour. Thresholds are constants in code. The
    switches that exist today (`captcha.provider`, `mfa.adaptive.*`, `BreachCheckMode`,
    `captcha.exempt_native_clients`, `progressive_lockout`) keep working and gain no siblings.
*   No hand-written protocol or crypto: Turnstile, HIBP, WebAuthn, TOTP, HMAC and Standard Webhooks
    signing, Redis scripts and Knock all go through the crates and services named in "Library
    choices".
*   No device-trust ("remember this device") rewrite and no email-code second step for people with
    no factor (Q3, decided).
*   No new account-recovery factors, no change to what recovery proves.
*   **No app change is needed to ship this.** Apps keep sending what they send. One small app
    change is a prerequisite for switching Turnstile on in an environment (item 1, "Rollout
    prerequisite"); the hosted page (`web/`) is the only client changed in this repository.
*   No account-visible security-events page (Future Improvements).
*   No change to `backendgo`'s checkout here. Section "Hand-off to backendgo" is a spec for its owner.

## Decided by the founder

The founder delegated the review fixes on 30 Oct 2026 and the main session recorded these. They are
decided, not open.

1.  **A request whose credential is correct is never hard-refused by a signal.** OTP verify is
    outside S1 hard. The hard level depends on the ratio of failures to successes per key. A BFF
    without a forwarder key counts as unknown, not as one client. With no captcha provider, a
    signal means a delay, then a 429 only for requests that fail.
2.  **Q2, breach at sign-in:** no forced password change at sign-in. `password_breached` is an
    adaptive MFA reason that forces the second factor for users who have one. Users without one
    sign in and get the alert. A change step is shown only after MFA completes, and only to
    callers that send `supports: ["password_change"]`.
3.  **Q1, native exemption:** accepted, with a global SMS-send budget and an operator alert (D18).
    The "no new SMS features" rule holds: the budget limits sends and adds no feature.
4.  **Q4, operator alerts:** recipients are the founders by Knock push plus
    `security.platform_alert_email`. S5 counts failed credential checks and OTP sends.
5.  The alert hook payload carries no PII (`include_pii` off). Keys are hashed with `hmac` and a
    server key.
6.  **`progressive_lockout`:** one lockout gate honours the flag on every path, including
    `/login/phone`. Off means the new book still records failures but refuses nothing; the
    negative controls rely on that.
7.  **Q3** (no device-trust step for people with no factor) and **Q5** (keep the explicit lockout
    message) as recommended. Q5's reasoning is corrected below.

## Vendor comparison

What Clerk and WorkOS offer for each item, from their documentation on 30 Oct 2026.

| Item | Clerk | WorkOS | Treato ID after this design |
|---|---|---|---|
| Bot protection | Cloudflare Turnstile on **sign-up only**; "never challenges a sign-in"; native apps are not challenged; Smart mode shows the widget only when suspected ([bot protection](https://clerk.com/docs/guides/secure/bot-protection)) | Radar "Bot detection" flags sign-ins by bots or programs; action block or challenge; Turnstile in hosted AuthKit ([Radar](https://workos.com/docs/authkit/radar)) | Turnstile (already) on sign-in and sign-up; now also reset, recovery and identify. Widget on risk for the free endpoints. Native exemption kept, with a global SMS budget behind it. |
| Brute-force lockout | 10 failed attempts (default, minimum 5; was 100 until 6 Jul 2026), locked 1 hour or until an admin unlocks; counts passwords, password resets, backup codes, email and phone codes, TOTP; emails the user ([user lockout](https://clerk.com/docs/guides/secure/user-lockout)) | No threshold or duration in the docs read. Radar "Brute force" uses the device fingerprint to isolate bad actors; block or challenge | 5 failures, then 1, 5, 15, 60 minutes (existing). Now counts passwords and the second factor of a password sign-in; emails the holder. OTP wrong codes feed signals, not a lock (D4). |
| Breached passwords | HIBP at set, change **and sign-in**: a correct breached password sends the person through reset before the sign-in completes ([password protection](https://clerk.com/docs/guides/secure/password-protection-and-rules)) | Reports a leaked password at sign-up (changelog "improved account security by checking for leaked passwords"); a sign-in check was not confirmed | HIBP (existing client) at sign-in too. A correct breached password forces the second factor for people who have one; the change step comes only after it (Q2, decided). Alert for everyone. |
| Suspicious sign-in alerts | Lockout email. Device Trust docs describe a code, not a notification email | Radar "Notify" emails the user and an administrator for **Stale accounts** (no sign-in for 60 days) and **Unrecognized device**; no webhook or other programmatic channel documented | Email plus push through Knock, for lockout, many-IP attack, success after failures, breached password, new country or device. A `Security.Alert` hook any consumer can take. |
| Device and IP signals | Device Trust uses the client cookie as the device | Fingerprint, IP country, device geolocation (**Impossible travel**), timing, sign-in history; one device on many accounts and many devices on one account | Per IP (distinct accounts), per account (distinct IPs), per device (distinct accounts); GeoIP country and velocity are the existing adaptive rules. |
| Adaptive MFA | **Device Trust**: new device plus valid password plus no MFA enabled makes the person enter an email or SMS code ([device trust](https://clerk.com/docs/guides/secure/device-trust)) | Radar "Challenge" sends an email one-time code on a detection | Existing rules (new country, untrusted device, inactivity, geo-velocity) now on every first factor, plus "recent failures" and "password breached". Challenge only where it can be answered. No code-by-email step for people with no factor (Q3). |

## Library choices

| Need | Crate or service | Status |
|---|---|---|
| Turnstile verification | `reqwest` 0.12 and `url` through the existing `TurnstileVerifier` (`crates/auth/src/captcha.rs`); secret in `TURNSTILE_SECRET` | existing, reused unchanged |
| Breached passwords | `sha1` 0.10 and `reqwest` through the existing `BreachChecker` (`crates/auth/src/breach.rs`, HIBP range API with `Add-Padding`) | existing, reused; new caller |
| Counters, sets, `SET NX` | `redis` 0.27 through `CacheStore` (`crates/storage/src/cache.rs`); `INCR`+`EXPIRE` already there as `incr_with_ttl`; the capped distinct set is a `redis::Script` (below) | existing crate; one new method |
| Key hashing | `hmac` 0.12 and `sha2` 0.10, with a server key | `hmac` is in `crates/auth`; **`crates/api` gains `hmac = "0.12"`** (it already has `sha2` and `ipnet`). `crates/common` has neither `sha2` nor `ipnet`, so key derivation lives in `crates/api/src/protection.rs`; `crates/common/src/protection.rs` holds only constants and the pure `decide`. |
| IPv6 /64 grouping, CIDR | `ipnet` 2 | existing in `crates/api` |
| User-agent parsing for alert text | `woothee` 0.13 through `treato_storage::parse_user_agent` | existing |
| TOTP, WebAuthn | `totp-rs`, `webauthn-rs` | existing, unchanged |
| Webhook signing (Standard Webhooks) | `hmac` 0.12, `sha2`, `base64` in `crates/auth/src/webhook.rs` (sender); receiver in Go: `github.com/standard-webhooks/standard-webhooks/libraries` v0.0.1 (an indirect dependency in backendgo's `go.mod` today; B1 makes it direct) | sender exists; receiver is backendgo's |
| Knock trigger | `github.com/knocklabs/knock-go` v1.38.0 (backendgo `go.mod` on `main`; `services/notification-service/knock/health.go` calls `Workflows.Trigger` directly) | existing in backendgo |
| Email | `EmailService::send_security_notice` | existing |

Not used, and why: no Knock client in Rust (see Alternative A), no fingerprinting library
(fingerprints come from the client; see threat T8), no `governor` or similar (the repo's
`AdminRateLimiter` is the limiter and the new counters sit beside it).

**The capped distinct set is a script, not a `MULTI`.** "Add a member unless the set is at the cap,
then return the cardinality" needs a read between two writes, which a `MULTI` cannot do. It is a
`redis::Script` (`EVAL`) over one key: `SADD` if the member exists or `SCARD < cap`, `EXPIRE` when
the key is new, return `SCARD`. Dragonfly requires a script to declare its keys, so the key goes in
`KEYS[1]`, never built inside the script. Whether the `redis` 0.27 `script` feature is on in
`Cargo.toml` is checked at build (6.6).

## Decisions made without asking

Each has a reason. None is a product decision beyond "Decided by the founder".

| # | Decision | Reason |
|---|---|---|
| D1 | The `account_lockouts` row is the single lockout book. `/login` stops writing `users.failed_login_attempts` and `users.locked_until`; Health OTP stops reading `is_locked()`. The admin console's unlock and `locked` field read and clear the new book. | Two books disagree, and the legacy one locks Health's OTP sign-in because of wrong passwords. Only `/login` writes it, so the victim is an email-and-password person who signs in to Health by code. |
| D2 | Lockout is atomic: one `INSERT … ON CONFLICT DO UPDATE` computes count, decay, level and `last_lockout_at` from the old row. No new column. | Postgres evaluates the `SET` right-hand sides against the old row, and `ON CONFLICT` row-locks it, so concurrent failures serialise. |
| D3 | A failure when `last_failed_at` is more than 24 hours old restarts the whole row: count 1, `consecutive_lockouts` 0, `last_lockout_at` NULL. | Clerk and Microsoft smart lockout both age failures out; today five wrong passwords spread over a year lock a person. Restarting the level too means a person who is quiet for a day starts at the 1-minute step again. |
| D4 | Second-factor failures at `/login/mfa` and `/login/mfa/passkey/finish` count toward the lockout **only when the challenge's first factor is a password** (a stranger can start those). Failures on a challenge started by a code, link, social or Health sign-in count to signals, not to the lock. Wrong OTP codes never lock. | A lock on the phone or the mailbox would let anyone lock out a person's only way in. A challenge that began with a phone code needs the phone first. |
| D5 | The lockout resets when a sign-in **completes**, not when the password is right. The reset points are listed under Item 2. | Otherwise the password step erases the evidence the second factor needs. |
| D6 | Status codes and bodies of lockout refusals do not change (`/login` 403, `/login/phone` 429, a password-first `/login/mfa` 403). `Retry-After` is added. `/login` gains a 503 (the shape it already returns when the sign-in experience is unreadable) when the lockout read fails; `/login/phone` keeps its 500. | Apps parse them. The header is additive; a fail-closed refusal is a new refusal value on a route that now has a way to fail. |
| D7 | Heuristic signals fail **open** when Dragonfly errors; lockout fails **closed** when Postgres errors; the `mfa_attempts` counter fails **closed** (503) when there is no cache. | The signals are a second line; lockout is the first. Production refuses to boot without a cache, so an outage is an incident, not a normal mode. |
| D8 | Signals count by distinct accounts and distinct IP keys, not by raw requests. Unknown identifiers count like known ones (an account key from the identifier). | CGNAT and hospital NAT put many real people behind one IP; counting accounts is what separates stuffing from a crowd. Counting unknown identifiers keeps the signal from revealing which accounts exist. |
| D9 | **A signal never refuses a request with a correct credential.** At hard the request is delayed and verified; only a failing one is answered 429 (`Retry-After`). A native exempt client, or any caller that cannot show a widget, never gets `captcha_required` from a signal. Hard needs a failure-to-success ratio (Item 3). | Founder decision 1. The check runs before the refusal so the refusal can depend on the outcome. |
| D10 | Alerts go out through a signed webhook to backendgo, which triggers Knock. Treato ID gets no Knock key. | Push tokens and channel data live in backendgo and Knock keyed by user id; Treato ID has none. One service holds the Knock secret. |
| D11 | The Knock workflows for security alerts carry no email step. Treato ID sends the email. | Otherwise a person gets two emails. |
| D12 | Two new adaptive reasons, `recent_failures` and `password_breached`, are always evaluated, ignore the `mfa.adaptive` switches **and** the `NoPrompt` policy; the four existing reasons keep their switches. | The founder rule bars a switch on new behaviour. `NoPrompt` is about enrolment prompts; these reasons only force a step for people who already have a second factor. |
| D13 | Thresholds live in `crates/common/src/protection.rs` as constants. Every decision above "allow" writes an audit event, so the false-positive rate is measurable. | No flag, so tuning is a code change; it needs data. They are first guesses (see risks). |
| D14 | One `lockout_gate()` serves `/login`, `/login/phone`, `/login/ldap` and a password-first `/login/mfa`, and honours `progressive_lockout` on all of them. With the flag off the new book still records failures (and the `Identifier.Lockout` event still fires) but the gate refuses nothing. | Founder decision 6. With the legacy writes gone there is no second book for the flag to fall back to. |
| D15 | Counter keys, set members and the breach memo use HMAC-SHA-256 with `PROTECTION_KEY` (a Dokploy secret, required in production at boot like the cache URL; a random per-process key with a warning in dev and tests). | An unkeyed truncated SHA-256 of an IPv4 address or a phone number is brute-forceable. Rotating the key only resets the counters (and un-links old `login_attempts.device_key` values from new ones). |
| D16 | The `Security.Alert` hook for backendgo is registered **without** `include_pii`. The payload carries `targets[0].id` (the user's UUID, which survives the scrub) and `metadata.alert`; no address, name, IP, country or count. | Founder decision 5. `looks_like_pii` drops only emails and phone numbers, so a UUID survives. |
| D17 | An unattributed address (Item 3) gets no IP key: S1, S2 and S6 skip it. | A BFF without its forwarder key would otherwise be one client for all its users. |
| D18 | A global SMS-send budget counts every SMS a public route sends. Above a rise threshold it raises an operator alert; at a hard ceiling it refuses further **reset and recovery** sends and only delays **sign-in** sends. | Founder decision 3. Refusing sign-in codes at the ceiling would let a bot lock every phone-only person out; reset and recovery have an email or another route. |

## Open Questions

Only what the founder must still decide. Each has a default so the build is not blocked.

*   **Q6: the SMS hard ceiling.** The design uses 2,000 SMS per hour across all public routes as a
    first guess (D18). The repo has no SMS volume data. *Default:* build with 2,000; the founder
    reads the real hourly peak from the SMS provider and tells us a number that is about three
    times it.
*   **Q7: `detect_suspicious_logins` default.** It is off, so the existing new-address email does
    not go out unless Dokploy sets it. Turning the default on changes who gets email.
    *Default:* leave as is; the alerts in this design do not depend on it.

## Critical User Journeys (CUJs)

### CUJ 1: A bot sprays one password across 5,000 accounts from rotating IPs

*   **Given**: Turnstile is off (the likely production state) or the bot uses a native `client_id`.
*   **When**: it posts `/login` for many addresses, each with the same password, a few per IP.
*   **Then**: each account's own failures stay below the lock threshold, so lockout does not trip.
    An IP key that has failed 5 distinct accounts, with failures in the majority, makes every
    request from it wait 1.5 s. At 15 distinct failing accounts and nine failures per success, its
    failing requests answer `429` (`Retry-After`); a request with a correct password still goes
    through. The global failure counter rises, and the operators get one `signin_spike` alert.
    No account holder is told, because none was attacked more than a few times.

### CUJ 2: One person's account is attacked from many places and the password is guessed

*   **Given**: Dr. Priya has a password and an authenticator app.
*   **When**: 4 distinct IPs fail against her account within an hour, then one of them gets the
    password right.
*   **Then**: at the 4th IP she gets an email and a push ("several failed sign-in attempts"). The
    correct password does not finish the sign-in: `recent_failures` forces the authenticator step,
    even from a trusted device, and the 5th wrong code across challenges locks the account for a
    minute. After she signs in herself, the lockout clears.

### CUJ 3: A phone-only patient signs in with a code from a new country

*   **Given**: the patient has Health installed, no email, no authenticator app; `mfa.adaptive.new_country`
    is on.
*   **When**: a phone code sign-in comes from a country not seen in 90 days.
*   **Then**: the sign-in is not blocked (a person with no second factor is never locked out by a
    heuristic). The audit event carries `adaptive_reason: new_country`; Treato ID fires
    `Security.Alert`; backendgo triggers `health-security-alert`; the patient gets a push and an
    entry in the Health in-app feed, which is their record of it. No email is sent, because there
    is no address.

### CUJ 4: A reset form hit by a bot

*   **Given**: Turnstile is on.
*   **When**: a script posts `/password/reset/request` for a list of addresses with no token.
*   **Then**: each request is `403 captcha_required` before any lookup or email. The hosted page
    shows the widget on its reset step and sends the token. A script that sends a native `client_id`
    skips the captcha (Q1, accepted) and meets the per-number SMS budget, the per-IP tiers and, past
    2,000 sends an hour across the service, the global SMS ceiling.

### CUJ 5: A clinic of 40 staff behind one address at shift change

*   **Given**: 40 doctors and nurses sign in within an hour from one hospital Wi-Fi address; six
    mistype their password once.
*   **When**: the IP key sees 6 distinct failing accounts and 34 successes.
*   **Then**: failures are not the majority, so nothing trips. Even if it did, every correct sign-in
    would still go through; at worst the six who mistyped wait 1.5 s on their retry.

### CUJ 6: A correct password that is in a breach

*   **Given**: Dr. Rao has an authenticator app and a password that appeared in a breach after he set
    it. `BreachCheckMode` is `enforce`.
*   **When**: he signs in on the hosted page.
*   **Then**: the password step answers the authenticator challenge with `reason: password_breached`,
    even from a trusted device. After the code, the page (which sent `supports: ["password_change"]`)
    shows the change step. He gets the email and push. A native app that does not send `supports`
    finishes the sign-in after the code and relies on the alert. A person with no authenticator
    signs in and gets the alert.

## Technical Plan (Architecture)

```text
 client ──► public_rate_limit_middleware (per IP, existing tiers) ──► client_ip (address + source)
              │
              ▼
          handler ──► protection::precheck(surface, ip_key?, acct_key?, dev_key?)
              │            │ reads counters in Dragonfly (fails open)
              │            ▼
              │        Decision: Allow | Delay | Challenge (risk-gated starts only) | RefuseIfFailing
              │            ▼
              │        credential check (password, OTP, passkey)  ◄── delay happens before this
              │            │ fail ──► protection::record_failure (counters) + LockoutStore::record_failure (Postgres)
              │            │          (a RefuseIfFailing decision turns the failure into 429)
              │            │ ok   ──► protection::record_success (ratio counters)
              │            │          adaptive_mfa::evaluate (SignInContext incl. recent_failures, password_breached)
              │            ▼
              │        MFA challenge | tokens
              ▼
          audit event ──► DbHookDispatcher ──► webhook_deliveries ──► signed POST ──► backendgo
          (Security.Alert)                      (retries 1m…24h)          │
              │                                                          ▼
              └─► EmailService::send_security_notice            Knock workflow (push, in-app)
```

State has two homes, by what it costs to lose:

*   **Postgres (kept):** the lockout row and audit events. Lockout must survive a restart.
*   **Dragonfly (rates):** signal counters, distinct sets, alert de-duplication, breach-check memo,
    SMS budget. Losing them resets a window; nothing is wrong afterwards.

### Item 1. Captcha on reset, identify and recovery

**What exists.** `require_captcha(state, headers, client_id, token)`
(`handlers/sign_in_experience.rs`) reads the one-row sign-in experience, passes when the provider
is `none`, passes for a native exempt client, otherwise needs `captcha_token`, checks length (2048),
and asks `TurnstileVerifier::verify` (3 s timeout, fails closed, no secret or token in logs).
Refusals are `403 {"error":"captcha_required"}` and `403 {"error":"captcha_failed"}`. The hosted
page already maps both codes (`web/src/lib/api-helpers.ts`) and shows the widget on the steps in
`UniversalLogin.tsx`. No other app sends `captcha_token`; apps survive today because the
exemption covers Health and the BFFs call with a provider that, as far as the source shows, is
`none` unless an admin sets it. **Whether Turnstile is switched on in DEV or prod is unverified.**

**What changes.** Two functions beside it, same verifier, same codes:

*   `require_captcha_always(state, headers, client_id, token)`: today's behaviour. Used by the
    cost-bearing routes: `/password/reset/request`, `/reset-password/initiate`, `/recovery/send`.
*   `require_captcha_if_risky(state, headers, client_id, token, decision)`: when `decision` is
    `Allow` or `Delay`, return `Ok` without a token. When it is `Challenge` and the caller is
    widget-capable, behave as `always`. When it is `Challenge` and the caller cannot show a widget,
    it is a `Delay` (D9). Used by `/identify` and `/recovery/initiate`, which cost almost nothing
    and send nothing.

Which signal gates `/identify` is **S6** (Item 3): distinct identifiers asked about from one IP
key in an hour. `/identify` never fails, so no failure signal could trip it; S6 counts what it does.
It does not make the oracle go away (see The Problem); it makes one address pay a widget or a
delay for scanning.

Request bodies gain two optional fields, `captcha_token` and `client_id`, on `InitiateResetRequest`
(`password_reset.rs`), `RequestResetRequest` (`password.rs`), `IdentifyRequest` (`identify.rs`) and
the recovery `InitiateRequest` and `SendRequest` (`recovery_ladder.rs`). Old callers omit them and
see no change while Turnstile is off. A caller that is not a native exempt client gets
`captcha_required` on the three cost-bearing routes when Turnstile is on, an explicit new refusal
code and the one `/login` already gives it.

**Rollout prerequisite.** Old native builds send no `client_id` on these five bodies (the doctor
app's `/identify`, `/password/reset/request` and `/reset-password/initiate` calls in
`treato-m-new/src/app/login.tsx` and `reset-password.tsx` send only the identifier), so they are
not exempt. Before an admin sets the provider to `turnstile` in any environment, the native apps
must send their existing `client_id` on these five calls (one added field each, an opt-in field,
no response change), or reset in those apps is refused. Nothing changes at deploy: the gate is a
no-op while the provider is `none`.

If the provider is `none` there is no widget to ask for, so a challenge becomes a delay.
`TURNSTILE_SECRET` unset with provider `turnstile` still fails closed, as today.

Hosted page: add the reset and recovery pages to the widget-bearing set, send the token, and on a
`captcha_required` from `/identify` mount the widget and retry once.

**Challenge per route.** Only start endpoints carry a token field and a widget step. Verify
endpoints (`/otp/verify`, `/phone/otp/verify`, `/email/otp/verify`, `/magic-link/verify`, the
Health OTP verify, `/login/mfa`, `/login/mfa/passkey/finish`, `/login/ldap`,
`/login/passkey/start`, `/reset-password/complete`, `/recovery/verify`, `/register/email/verify`,
`/sso/link/verify`) have no `captcha_token` and no `client_id`, so they never answer
`captcha_required`; on them a level means a delay, or for a failing request at hard on the
password routes, a 429. The same holds on `/login` when Turnstile is on: it already demands a
token on every request, so the signal adds only the delay and the 429-for-failing there.

### Item 2. Lockout tests, and the fixes they expose

**Why the old test is ignored.** It drives a running server over HTTP (`SecurityTestClient`,
`BASE_URL = localhost:3005`) and needs Postgres and Dragonfly up. CI and `cargo test --workspace`
have neither server nor that port. Its assertion (429 or 423) does not match the 403 the handler
returns for lockout.

**Replacement.** In-process tests in a new `crates/api/src/handlers/lockout_tests.rs`, built on the
harness the other handler tests use (`app_for`, `request_json`, `test_database_url`, a stored user
as in `phone_password_tests.rs`). They return at once without `TREATO_TEST_DATABASE_URL`, and fail
under `TREATO_REQUIRE_DB=1`, as the repo workflow requires. Each test has a negative control that
flips `progressive_lockout` off (`test_state_with`) and expects the lock **not** to happen (the new
book still records the failures; the gate refuses nothing, D14), so a test cannot pass for the
wrong reason the way the old one did. The DB-backed storage tests go in
`crates/storage/tests/lockout.rs`. Once the in-process tests pass, delete
`brute_force_login_locks_after_failures` and `brute_force_otp_rate_limited_per_phone` from
`security_tests.rs`; the second tests per-IP rate limiting, which `PublicRateLimiter` tests already
cover without a server (add one if they do not; check at build).

Tests to write:

1.  Five wrong passwords, then the right one: `/login` is 403 with `Retry-After`; `/login/phone`
    is 429 with `Retry-After`.
2.  The lockout steps 1, 5, 15, 60 minutes (set `last_lockout_at` in the past with a helper).
3.  Failures older than 24 hours restart the row (storage). Seed `{count 7, consecutive 1,
    last_failed_at and last_lockout_at 25 h ago}`; one failure leaves `{count 1, consecutive 0,
    last_lockout_at NULL}` and reports no new lockout. A seed 23 h old keeps counting.
4.  Concurrent failures: 20 simultaneous wrong passwords against one account (max 5) leave
    `total_failed_attempts = 20` and `consecutive_lockouts = 4` (storage, two connections).
5.  Authenticator-code failures across fresh password-first challenges lock the account; the same
    failures on a challenge started by a phone code do **not** (D4).
6.  A correct password with a pending second factor does not reset the lockout; a completed
    sign-in does (each reset point below).
7.  The gate fails closed: a pure test of `gate_from(Err(_))` returns 503, `gate_from(Ok(locked))`
    returns the route's status with `Retry-After`, and `gate_from(Ok(locked))` with
    `progressive_lockout` off returns allow. The seam is this pure function (see 6.2); a handler
    test cannot make only the lockout read fail, because with the pool closed `/login` fails at
    the user lookup first.
8.  Wrong passwords do not lock OTP sign-in (Health OTP and phone OTP verify), and five wrong
    passwords do not make `/login/mfa` refuse an OTP-first challenge.
9. Every reset point clears the book: email reset, SMS reset, recovery, completed password
    sign-in, `/login/mfa` completion, passkey completion, admin unlock.
10. An unknown identifier returns the same status and body as a wrong password on `/login` and
    `/login/phone`, creates no lockout row, and takes the same time class (6.5 adds a constant-work
    Argon2 verify on that path).

**Fixes (D1 to D6, D14).** `LockoutStore::record_failure` becomes one statement. With
`fresh := account_lockouts.last_failed_at < now() - interval '24 hours'` and `$2` the max attempts:

```text
INSERT INTO account_lockouts (user_id, total_failed_attempts, last_failed_at) VALUES ($1, 1, now())
ON CONFLICT (user_id) DO UPDATE SET
  total_failed_attempts = CASE WHEN fresh THEN 1 ELSE account_lockouts.total_failed_attempts + 1 END,
  consecutive_lockouts  = CASE WHEN fresh THEN 0 ELSE account_lockouts.consecutive_lockouts END
                          + CASE WHEN (the new count) % $2 = 0 THEN 1 ELSE 0 END,
  last_lockout_at       = CASE WHEN (the new count) % $2 = 0 THEN now()
                               WHEN fresh THEN NULL ELSE account_lockouts.last_lockout_at END,
  last_failed_at        = now()
RETURNING *
```

("the new count" is the first `CASE` repeated; the right-hand sides all read the old row.) The Rust
side reports a new lockout when the **returned** `total_failed_attempts` is a positive multiple of
`$2`, which is exact because the returned row is the new one. `ON CONFLICT DO UPDATE` row-locks the
conflicting row, so concurrent failures serialise. `reset` after a *completed* sign-in stays a
`DELETE`.

**One gate.** `lockout_gate(state, user_id) -> Result<(), GateRefusal>` wraps a pure
`gate_from(read: Result<Option<AccountLockout>>, progressive_lockout: bool, route) ->
Result<(), GateRefusal>`. Used by `/login` (403 body unchanged, 503 on a read error), `/login/phone`
(429 body unchanged, 500 on a read error, as today), `/login/ldap`, and `/login/mfa` and
`/login/mfa/passkey/finish` **only for a password-first challenge** (403 as `/login`). Each refusal
adds `Retry-After`. On the OTP, magic-link, social and Health paths there is no lockout gate: they
neither read nor write the book, and Health's own error shape is unchanged. `/login`,
`/login/phone`, `/login/ldap` and a password-first `/login/mfa` call `record_failure` on a failed
credential. The legacy `users` counters are no longer written; `Identifier.Lockout` fires when
`record_failure` reports a new lockout began, on both password routes and on the second-factor
routes; Health OTP drops its `is_locked()` refusal (the only writer of the legacy lock was
`/login`, so that 423 had no other source; verify at build that no admin path sets
`users.locked_until`).

**Reset points (D5).** `lockout().reset` runs when a sign-in completes or the secret changes:
a password sign-in that owes no second factor (`/login`, `/login/phone`); `/login/mfa` completion
(any first factor); a completed OTP, magic-link, social, upstream or Health sign-in that owes no
second factor; passkey sign-in completion (today it clears only the legacy columns); the email
reset (`password.rs`), SMS reset (`password_reset.rs`) and recovery completion
(`recovery_ladder.rs`), which today clear only the legacy columns except the SMS reset; the
`POST /login/password-change` completion; and admin unlock (`admin.rs`), which clears the new book
and the legacy columns, with the console's `locked`, `locked_until` and `failed_login_attempts`
fields read from the new book (same names and types). The `must_reset_password` branch of `/login`
(a starting password, tokens withheld) is **not** a completed sign-in and no longer resets: it
hands out only a single-use change token, so the right password there proves nothing the second
factor needs.

**Unknown identifiers.** `/login` and `/login/phone` run one Argon2 verify against a fixed hash
when the identifier is unknown, then answer the same "Invalid credentials". The cost is one hash
per request, inside the existing per-IP tiers.

### Item 3. Stuffing and device-rate detection, breached passwords, and what a trip does

**Signals** (all Dragonfly, fixed windows like the existing `rl:` keys; keys per Terms):

| Signal | Keys | Counts | Window | Soft | Hard |
|---|---|---|---|---|---|
| S1 IP spread | `prot:ip_acct:<ip_key>:<w>` (set), `prot:ip_fail:…`, `prot:ip_ok:…` (counters) | distinct accounts (or unknown identifiers) failing a **password** or second-factor check from this IP key; failures; credentials that were correct | 1 h | 5 distinct and failures > successes | 15 distinct **and** failures ≥ 9 × successes |
| S2 Account spread | `prot:acct_ips:<acct>:<w>` (set) | distinct IP keys failing against this account, any route | 1 h | 4 | none |
| S3 Device spread | `prot:dev_acct:<dev>:<w>` (set), `prot:dev_fail:…`, `prot:dev_ok:…` | as S1, per device key | 1 h | 4 distinct and failures > successes | 10 distinct **and** failures ≥ 9 × successes |
| S4 OTP guessing | `prot:otp_fail:<acct>:<w>` | wrong OTP codes for this account (any channel) | 1 h | 10 | none |
| S5 Global | `prot:glob_fail:<5-minute bucket>`, `prot:glob_send:<5-minute bucket>` | failed credential checks, all routes; OTP and reset/recovery sends, all routes | 5 min | rise above max(100, 5 × the median of the previous hour's buckets) | none |
| S6 Identify spread | `prot:id_ident:<ip_key>:<w>` (set) | distinct identifiers asked about at `/identify` and `/recovery/initiate` from this IP key | 1 h | 30 | none |

`<acct>` is the account id, or for an unknown identifier its account key, so the counters cannot
tell the two apart. The sets are capped at 50 members (the script under Library choices) so a
flood cannot grow a key without limit; the TTL is 2 × the window. The thresholds are first guesses
with no traffic data behind them (D13). The ratio on hard exists because a crowd behind one NAT is
mostly *successes*: 40 staff with a few typos is not stuffing, while a spray is 99 % failures.

**Which routes read and which only record.** This replaces the old "pre-check everywhere":

| Surface | Routes | Reads | Records on failure |
|---|---|---|---|
| Password | `/login`, `/login/phone`, `/login/ldap` | S1, S3 | S1, S2, S3, S5; the lockout book |
| Second factor | `/login/mfa`, `/login/mfa/passkey/finish` | S3 (delay only) | S1 (when password-first), S2, S5; the lockout book (password-first only) |
| Code verify | `/otp/verify`, `/phone/otp/verify`, `/email/otp/verify`, `/magic-link/verify`, Health OTP verify, `/register/email/verify`, `/sso/link/verify`, `/reset-password/complete`, `/recovery/verify` | nothing | S2, S4, S5 (never S1: OTP verify is outside S1) |
| Message sends | `/otp/send`, `/phone/otp/request`, `/email/otp/send`, `/magic-link/send`, Health OTP challenge, reset and recovery sends | S4, the SMS budget | S5 (sends), the SMS budget |
| Risk-gated starts | `/identify`, `/recovery/initiate` | S6 | S6 |
| Others | `/login/passkey/start`, `/register` | nothing | nothing |

A success on a password route records `ip_ok` and `dev_ok`. Recording happens on every failure
branch of those handlers, including unknown identifiers, which are recorded the same way.

**What a level does.** The decision is read before the credential check; the refusal happens
after it, and only for a request that failed (D9):

| Level | Effect |
|---|---|
| none | allow |
| S1 or S3 soft | delay 1.5 s, then check as normal |
| S1 or S3 hard | delay 1.5 s, check the credential. Correct: proceed as normal (and record the success). Failing: `429` with `Retry-After` (the seconds left in the window) instead of the usual failure body; the failure is still recorded. |
| S4 soft | the next OTP **send** for that account needs a captcha (widget-capable caller) or waits 1.5 s (anyone else). It never refuses a send or a verify. |
| S6 soft | `403 captcha_required` for a widget-capable caller (a valid token is accepted); a 1.5 s delay for anyone else. `/identify` never returns a 429. |
| S2 soft | no effect on the request. It raises the account alert (Item 4) and adds adaptive reason `recent_failures` to the next completed sign-in. |
| S5 | never touches a request; raises the operator alert |

*   At most 256 delayed requests at once; past that the delay is skipped and the request proceeds
    (a correct request is never refused to protect a queue; a failing one at hard still gets its 429).
*   Every decision other than allow writes `Security.Signal.Tripped` with the signal, level and
    surface (no IP, no identifier, only the account id when there is one).
*   **Unattributed addresses.** `client_ip.rs` writes a second internal header,
    `x-treato-client-ip-source`, beside `x-treato-client-ip`: `edge` (derived from the forwarding
    chain, Cloudflare, or a loopback peer's stated address), `forwarded_user` (valid forwarder key
    plus end-user address), `peer` (the TCP peer with no chain) or `forwarder_no_user` (valid key,
    no end-user address). `peer` and `forwarder_no_user` are unattributed: no IP key is built, so
    S1, S2 and S6 skip them; the account and device signals and the lockout book still apply. A
    BFF that calls through the public edge without its forwarder key still looks like one `edge`
    address; the success ratio is what protects its users from S1 hard (residual risk, T6). The
    BFFs' verify routes should send the forwarder headers (a BFF change, recommended, not
    required for this design).
*   **Global SMS budget (S7, D18).** Every SMS a public route sends increments
    `prot:glob_sms:<hour bucket>`. Above max(500, 5 × the median of the previous day's hourly
    buckets) it raises the operator alert `sms_budget` (once per 30 minutes). At the hard ceiling
    (Q6, first guess 2,000 per hour) `/reset-password/initiate` and `/recovery/send` answer
    `429` with `Retry-After`, and sign-in sends (`/otp/send`, `/phone/otp/request`, Health challenge)
    only wait 1.5 s. The email routes are untouched. Dragonfly down: fail open (D7).

**Breached passwords at sign-in.** After a password is proven right in `/login` and `/login/phone`:

1.  Look up `breach_ok:<user_id>:<first 8 hex of HMAC(PROTECTION_KEY, password_hash)>` in Dragonfly.
    A hit within 7 days skips the call. The memo is keyed by the stored hash, so a password change
    invalidates it with no code in the change paths.
2.  Otherwise call `BreachChecker` with an 800 ms budget (the checker's own cap is 3 s, too long on
    the sign-in path). It already caches prefixes for 24 hours and logs nothing sensitive.
3.  A timeout or error fails open (as the set-password check does) and does not write the memo.
4.  A `Breached` finding writes `Security.Password.Breached`, raises the alert, and adds adaptive
    reason `password_breached` (Item 5). With `BreachCheckMode` `Off` nothing runs. `Warn` and
    `Enforce` both raise the reason and the alert; `Enforce` additionally arms the change step
    below.
5.  **A person with a second factor** gets the existing `mfa_required` challenge with
    `reason: password_breached`, even from a trusted device. The challenge record also keeps
    `breached: true` and whether the request sent `supports: ["password_change"]`. **A person
    without one** signs in as normal and gets the alert.
6.  **The change step comes only after MFA completes.** When `/login/mfa` accepts the second factor
    and the challenge says `breached` and `supports_password_change`, it answers the existing
    `password_change_required` step instead of tokens. The token is issued by
    `password_change::challenge` with a scope `breach` stored beside the user id
    (`<user_id>:breach`, not the `must_reset_password` flag on the user, which would make every
    later sign-in offer the step before MFA). `POST /login/password-change` accepts a token when
    `must_reset_password` is set **or** its scope is `breach`; the token cannot exist unless the
    second factor was proven, so a holder of the password alone can never reach it or end the
    person's sessions. Callers that do not send `supports` get tokens after the code and rely on
    the alert.

**Per-device without a fingerprint.** The device signal exists only when the client sends
`device_fingerprint` (login body) or `X-Device-Fingerprint` (read today by the session-binding
middleware). OTP and passkey bodies have no such field, so S3 uses the header there. A client that
sends nothing has no device signal, and the design does not invent one from the user agent.

### Item 4. Security alerts: Knock push plus email

**What exists.** `security_alert::raise` writes an `AuditEvent` under a key mapped to
`HookEvent::SecurityAlert` (`common/src/webhook.rs`) and spawns an email to the account's own
addresses that are not on the organization's verified domains. The payload is the audit event's:
`{event: "Security.Alert", created_at, organization_id, targets: [user], metadata: {alert,
user_id, method?, …}}`, never an address, a name or an IdP value. Delivery is the hooks v2 queue
(`webhook_deliveries`, claimed with `FOR UPDATE SKIP LOCKED`, retried after 1 m, 5 m, 30 m, 2 h,
6 h, 24 h, then failed) signed as Standard Webhooks (`webhook-id`, `webhook-timestamp`,
`webhook-signature`; `webhook-id` is stable across retries).

**Treato ID changes.**

*   `Alert` today requires an `Organization`. Make it
    `Scope::Org(&Organization) | Scope::Account | Scope::Operators`. An account-level alert has no
    organization id and the "not to an org-domain address" rule applies only to the org scope.
    `Scope::Operators` has no account: it emails `security.platform_alert_email` (empty: log a
    warning and skip the email) and fires the hook with no user.
*   New kinds, each with an audit key, a fixed email text (or none) and a `metadata.alert` value:

| `metadata.alert` | Audit key | Raised when | Audience | Email |
|---|---|---|---|---|
| `account_locked` | `Security.Account.Locked` | `record_failure` starts a lockout | account | yes |
| `many_ips_failed` | `Security.Account.AttackSuspected` | S2 reaches soft (once per hour per account) | account | yes |
| `signed_in_after_failures` | `Security.Account.SignInAfterFailures` | a sign-in completes with S2 at soft | account | yes |
| `password_breached` | `Security.Password.Breached` | breach finding at sign-in | account | yes |
| `adaptive_signal` | `Security.SignIn.Flagged` | an adaptive reason fires and no challenge is possible | account | only on paths that do not already send the new-sign-in email (below) |
| `signin_spike` | `Security.Spike` | S5 trips (once per 30 minutes); `metadata.signal` is `failures` or `sends` | operators | yes, to `platform_alert_email` |
| `sms_budget` | `Security.Spike` | the SMS budget alert level or ceiling is reached (once per 30 minutes); `metadata.signal: sms` | operators | yes |

*   `Security.Signal.Tripped` is audit only and fires no hook (it is for measuring, not for people);
    it joins `UNMAPPED_AUDIT_KEYS`. The other new keys join `HookEvent::SecurityAlert.audit_keys`
    and `EVENT_ONLY`; the existing tests that every key is mapped or listed fail until they do.
*   De-duplication: `set_if_absent("alert:<kind>:<user>", ttl)` so a long attack sends one email and
    one push per hour per kind, not one per request. The audit event is written every time. With no
    cache (`set_if_absent` returns an error) the alert is **sent**: a duplicate is better than
    silence.
*   The `Security.Alert` payload carries `targets[0].id` (the user's UUID), `metadata.user_id` and
    `metadata.alert` (and `metadata.signal` for operator kinds). It never carries an IP, a country,
    an address, a name, a password hint or a count. This holds under `include_pii` off (D16), which
    is how the backendgo hook is registered; a test asserts a UUID target survives `scrub_pii`.
*   **The existing new-address email stays where it is.** It is the account holder's own
    notification and includes IP, device and location (`login.rs`, `should_send_login_alert`); moving
    it behind `raise()` would break the rule that alert texts carry no address, so it keeps its
    code and fires no hook. `should_send_login_alert` already emails when an adaptive rule flagged a
    password sign-in; those paths call `raise(adaptive_signal, email: false)`, so a person never
    gets two emails. The OTP-family paths have no such email, so `adaptive_signal` sends its own
    fixed-text email there. It still depends on `detect_suspicious_logins` for the new-address
    half (Q7).

**Hand-off to backendgo** (a spec for its owner; nothing in this commit set edits that repository).
What `main` has today: the `health-security-alert` workflow committed (in-app feed `health-in-app`,
push `health-expo`, no email step, trigger schema requires `contract_version`, `event_type`,
`entity_type`, `action`, `occurred_at`), `knock.Client.Trigger`
(`services/notification-service/knock/trigger.go`, idempotency header), `health.go`'s direct
`Workflows.Trigger` and `healthContractData`, knock-go v1.38.0, the `knock_trigger` outbox
(`cmd/server/main.go`), and the Standard Webhooks library as an indirect dependency. It has **no**
receiver for Treato ID hooks and **no** `security-alert` or `platform-security-spike` workflow.

1.  **Receiver.** A public route, for example `POST /api/internal/auth-hooks` (path is
    backendgo's choice), verifying Standard Webhooks with the Go library named under "Library
    choices" and the secret Treato ID generated (`whsec_…`). Reject timestamps more than 5 minutes
    old. Dedupe on `webhook-id`.
2.  **Registration.** An admin creates the webhook subscription in the Treato ID console for
    `Security.Alert` **with `include_pii` off** (data, not a migration), copies the secret into
    backendgo's environment, and ops points the URL at the deployed route. Not verified: that
    backendgo has a stable public URL for this on DEV or prod.
3.  **Mapping, account kinds.** Read the user id from `targets[0].id`. Trigger **both**
    `health-security-alert` and a new `security-alert` workflow (the doctor app's channels `in-app`
    and `expo`, from the same `.knock/workflows/` template) for the user, with idempotency key
    `auth-alert:<webhook-id>`. Do not look up which app the user has: the two-app plan already
    decided that per-app Knock channels are the delivery filter, so a Health push reaches only
    devices with a Health token and the doctor push only devices with a doctor-app token. (Knock
    keeps a key for 24 hours; Treato ID retries run for about 32 hours, so a late retry can send a
    second push, acceptable for an alert.)
4.  **Trigger data.** The Health client's parser (`treato-health` `src/features/notifications/model.ts`)
    **rejects** any payload whose `contract_version` is not 1 or whose `action` is not one of
    `appointment.open`, `appointments.open`, `record.open`, `records.open`, `account.security.open`,
    `family.open`, `assistant.open`, and `health.go` says the shipped client rejects unknown
    versions or actions. So the alert kind must **not** be sent as `action`. Send
    `{contract_version: 1, event_type: "health.security.alert", entity_type: "account",
    entity_id: <webhook-id>, action: "account.security.open", occurred_at: <created_at>}` (build it
    with `healthContractData`, which health.go already uses). `account.security.open` needs no
    entity id and the client already routes it, so no Health app change is needed. No `deep_link`,
    no counts, no kind: the push text is the fixed text in the workflow ("There was a security
    update on your account…"); detail lives in the email. Use `Workflows.Trigger` directly as
    `health.go` does (`Client.Trigger`'s data is documented as carrying a `deep_link`, which the
    Health contract forbids). The `security-alert` workflow's data carries the same fields; whether
    the doctor app renders a workflow key it does not know (its catalogue is `knockInbox.tsx` in
    `treato-m-new`) is **not verified**, and B1 checks it first. If it drops unknown keys, doctors
    get the email only until a one-line catalogue entry ships.
5.  **No email step** in either Knock workflow (D11).
6.  **`health.go` comments.** Its RESERVED text for `health-security-alert` ("must NOT be created in
    Knock until a producer exists") is already stale, since the workflow is committed; B1 moves it
    to the triggered list and adds the producer.
7.  **Operator alerts** (`signin_spike`, `sms_budget`): backendgo triggers a new
    `platform-security-spike` workflow (push only) to the founders' user ids, read from its
    environment (`SECURITY_OPERATOR_USER_IDS`); Treato ID emails `security.platform_alert_email`.
8.  **Failure path.** Treato ID's queue retries a non-2xx answer for about 32 hours; backendgo must
    answer 2xx only after the Knock call is accepted or the dispatch is stored in its own outbox
    (the pattern the `knock_trigger` outbox in `cmd/server/main.go` already uses).
9.  **People with no push token** (web-only users) get the email only; a Knock call with no
    channel data is a no-op, not an error.

**Phone-only people.** They have no address, so the email half does nothing and the push, plus the
entry in the Health in-app feed (`health-in-app`), is the whole alert, if Health is installed and a
token is registered. A phone-only person with neither gets nothing now. There is **no** account-page
list of alerts in Wave 6: `security_events_page` (`crates/storage/src/audit.rs`) reads the legacy
`audit_logs` table for the admin console (`admin_stats.rs`), and `GET /security/login-history`
reads login history, so neither shows these events (Future Improvements).

### Item 5. Adaptive MFA on OTP and passkey sign-ins

**What exists.** `AdaptiveMfa` (`common/src/sign_in_experience.rs`): `new_country`,
`untrusted_device`, `inactivity_days`, `geo_velocity`, all off. `adaptive_reason` returns the first
rule that fires. In `/login` it overrides the trusted-device shortcut and forces the existing
`mfa_required` challenge, with `reason` in the response and `adaptive_reason` in the audit event;
with no second factor it never blocks and only forces the alert email. It returns `None` under
`NoPrompt` or when no switch is on.

**What the other sign-ins do today.** `passwordless_second_factor` (`mfa_policy.rs`) is the one
place SMS and email codes, magic links, social and upstream ID tokens and the Health OTP challenge
ask for a second step (it passes `None` as the reason). A user with an authenticator app is
**always** challenged; a passkey-only user is not (no client can answer a passkey step after a
code); a no-factor user is challenged only under `mandatory`. Passkey sign-in
(`passkey_login_finish`) issues tokens with `amr` `passkey` and no challenge. Passkeys require user
verification by default (`WebauthnConfig.require_user_verification = true`), but `amr.rs` still
counts a passkey alone as one factor class. (6 Nov 2026: a passkey sign-in the server saw user-verified now records `passkey` + `uv`, two classes; see `docs/ADMIN_CONSOLE_SECURITY.md` §1.)

**Design.** Evaluate the same four rules, plus `recent_failures` and (on password paths)
`password_breached`, on every first factor. What happens next depends on whether a challenge exists
and the caller can answer it:

| First factor | Person has TOTP | Passkey only | No factor |
|---|---|---|---|
| Phone or email code, magic link, social, upstream, Health OTP | already challenged today; the response is **unchanged** (no `reason` field is added); the audit event carries `adaptive_reason` | alert and audit only (no client can answer a passkey step after a code) | alert and audit only |
| Passkey | challenge only if the caller sent `supports: ["mfa"]`; otherwise tokens plus alert | alert and audit only | alert and audit only |
| Password (existing) | unchanged, plus the two new reasons | unchanged | unchanged |

Honest reading: for the OTP family the existing always-ask rule already gives people with an
authenticator app the second step, so the new thing there is the signal in the audit event and the
alert for everyone else. The only new *challenge* is on passkey sign-in, and only for callers that
opt in. On the password paths `reason` gains two values, `recent_failures` and `password_breached`;
`reason` is documented as an open string and appears only with `requires_mfa`.

Mechanics:

*   `adaptive_mfa::adaptive_reason` takes a `SignInContext { ip, device_fingerprint, first_factor,
    password_breached }` instead of loose arguments. `passwordless_second_factor` and
    `owes_second_factor` take the context and evaluate once. The two always-on reasons are
    evaluated before the "no switch is on" and `NoPrompt` early returns (D12). The browser
    redirect sign-ins (Google, Apple, upstream callbacks) cannot show a step, so a flagged one
    with TOTP goes back with `error=interaction_required`, as an owed second factor does today.
*   `AdaptiveReason::RecentFailures` ("recent_failures"): S2 at soft for this account in the last
    hour, evaluated on every first factor. `AdaptiveReason::PasswordBreached` ("password_breached"):
    set by the breach finding, password paths only. Both names are added to the doc comment on
    `LoginResponse.reason`.
*   Passkey: `/login/passkey/start` accepts optional `supports: ["mfa"]`, kept with the ceremony
    state (as `LoginState` already keeps the target). `/login/passkey/finish` returns the existing
    `LoginResponse` challenge shape (a new `untagged` variant next to `PasskeyLoginResponse`) only
    when the flag is set, the user has TOTP and a rule fired; the hosted page sets the flag. The
    TOTP step finishes at `/login/mfa`, which already merges the first factor into `amr`. That
    challenge is not password-first, so it is not behind the lockout gate (D4).
*   Trusted device: unchanged on the password path; the OTP and passkey paths have no trusted-device
    shortcut, so nothing overrides.

## Alternatives Considered

### Alternative A: Treato ID calls Knock directly

*   **Pros**: no dependency on backendgo being deployed; one hop.
*   **Cons**: Treato ID would hold a Knock secret key; push tokens and preferences live in backendgo
    and Knock keyed by user id, so Treato ID would trigger workflows blind to channel state; no
    first-party Rust SDK for Knock was found (the other SDKs are Go, Node and similar), so the call
    would be hand-written HTTP, against the "proper libraries" rule.
*   **Reason for Rejection**: D10. Kept as the fallback if backendgo's owner cannot take the
    receiver: the Knock REST trigger is a single `POST` with an `Idempotency-Key`, and the decision
    would come back to the founder.

### Alternative B: Compute stuffing signals from `login_attempts` in Postgres

*   **Pros**: durable, queryable, no new cache code.
*   **Cons**: every failed sign-in would run an aggregate on a table the retention job trims, on
    the hot path of an attack; `COUNT(DISTINCT …)` over an hour of rows is the wrong cost under load.
*   **Reason for Rejection**: Dragonfly counters cost one script call per failure. `login_attempts`
    gets the device key column (migration `<n>`) so an investigator can still query it after the
    fact.

### Alternative C: Always require the captcha on `/identify`

*   **Pros**: simple, and it would gate the one oracle the design cannot close.
*   **Cons**: adds a widget before the first screen for every visitor, and native apps (the
    doctor app calls `/identify`) cannot answer it.
*   **Reason for Rejection**: gated on S6 (distinct identifiers per IP key) only. The first draft
    claimed `/identify` answers the same for known and unknown identifiers; it does not (see The
    Problem), so the case for always-on is stronger than draft 1 said. If enumeration shows up in the
    audit events, revisit.

### Alternative D: Per-identifier lockout for OTP wrong codes

*   **Pros**: matches Clerk, which counts email and phone codes toward its lockout.
*   **Cons**: lets a stranger lock a phone-only person out of their only method.
*   **Reason for Rejection**: D4. Wrong OTP codes feed S4 and the per-code burn; they do not lock.

### Alternative E: Smart lockout (separate counts for familiar and unfamiliar sources)

*   **Pros**: the owner signing in from a known IP or trusted device is not locked by an attacker.
*   **Cons**: needs a second counter keyed by source class and a read of `user_known_ips`, which is
    only written when `detect_suspicious_logins` is on (default off).
*   **Reason for Rejection**: not for v1. The lock tops out at one hour, an email tells the owner,
    and a password reset or recovery clears it. Listed in Future Improvements.

### Alternative F: Force a password change at sign-in on a breach finding

*   **Pros**: the person fixes the password at once (Clerk does it).
*   **Cons**: the existing change step is single-use after the password alone, so a holder of the
    breached password but not the authenticator could change it and end every session; and only
    the hosted page can show the step.
*   **Reason for Rejection**: Q2, decided. The breach is an adaptive reason that forces the second
    factor, and the change step follows MFA.

## Data model and migrations

Only one schema change is needed. `<n>` is assigned at build: the latest migration today is
**071** (`071_sso_drafts.sql`, phase B), and the repo workflow says to add above the highest
version on `origin/main` and keep `crates/storage/tests/upgrade_from_deployed.rs` passing.

| Store | Change | Migration | Why this and not a column elsewhere |
|---|---|---|---|
| Postgres `login_attempts` | `ADD COLUMN device_key TEXT` (nullable; the 16-hex device key, HMAC'd) and `CREATE INDEX idx_login_attempts_device_key ON login_attempts (device_key, timestamp DESC) WHERE device_key IS NOT NULL` | `<n>_login_attempts_device_key.sql`, with a rollback note: the old code ignores the column; `DROP INDEX …; ALTER TABLE login_attempts DROP COLUMN device_key;` then remove `<n>` from `_sqlx_migrations`. Retention is the existing `login_history_days` trim. | Lets an operator ask "which accounts did this device try" after an incident. A device identifier is personal data under DPDP; the keyed hash is not reversible to the fingerprint without the server key, and the row ages out with the rest of the history. Behaviour does not depend on it. |
| Postgres `account_lockouts` | none | none | D2: the atomic upsert uses `total_failed_attempts`, `consecutive_lockouts`, `last_lockout_at`, `last_failed_at`. |
| Postgres `users` | none; `failed_login_attempts` and `locked_until` stay in the schema, no longer written by `/login` | none | Columns removed only after a deploy has run without them. |
| Postgres `sign_in_experience` | none | none | No new settings (founder rule). Thresholds are code constants. |
| Postgres `webhooks` | one row created through the console for the backendgo receiver, `include_pii` off | none (data) | `webhook_deliveries` already queues, signs and retries. |
| Dragonfly | new keys: `prot:ip_acct:*`, `prot:ip_fail:*`, `prot:ip_ok:*`, `prot:acct_ips:*`, `prot:dev_acct:*`, `prot:dev_fail:*`, `prot:dev_ok:*`, `prot:otp_fail:*`, `prot:id_ident:*`, `prot:glob_fail:*`, `prot:glob_send:*`, `prot:glob_sms:*` (TTL 2 × window, 2 days for the SMS median), `alert:<kind>:<user>` (TTL 1 h, 30 min for `Security.Spike`), `breach_ok:<user>:<hash8>` (TTL 7 d) | none | Rates and memos, safe to lose. |
| Audit keys | `Security.Account.Locked`, `Security.Account.AttackSuspected`, `Security.Account.SignInAfterFailures`, `Security.Password.Breached`, `Security.SignIn.Flagged`, `Security.Spike` (fire `Security.Alert`); `Security.Signal.Tripped` (audit only, in `UNMAPPED_AUDIT_KEYS`) | none (strings in `audit_events`) | |
| Config | new secret `PROTECTION_KEY` (Dokploy env, at least 32 bytes, required in production at boot, D15). Optional: `detect_suspicious_logins` default on (Q7). | none | A deploy prerequisite: **the key must be set in Dokploy before the build that reads it is deployed.** |
| backendgo | `.knock/workflows/security-alert`, `platform-security-spike`; a webhook receiver; `health.go` producer; env for the secret and operator user ids | none here | Owner: backendgo. |

## Detailed Implementation Plan

One commit per row, in this order. Every row's first step is the failing test. Symbol names are the
anchor, not line numbers (another agent is editing these files). Each handler or storage commit
ends with the `security-review` checklist from `.claude/skills/security-review`. Gates per commit:
`cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace`, plus the DB-backed run with `TREATO_REQUIRE_DB=1` when storage or a
DB-gated test is touched, plus `TREATO_REQUIRE_REDIS=1` for the rows that use Redis. The tests need
`TREATO_TEST_DATABASE_URL` on a `treato_test_*` database and, for the signal rows, a local
`redis-server` or `TREATO_TEST_REDIS_URL` (the `test_redis()` helper in `test_support.rs`). Those
tests skip silently without Redis today, so 6.6 adds `TREATO_REQUIRE_REDIS=1`: with it set,
`test_redis()` panics instead of returning `None`, as `TREATO_REQUIRE_DB` does for the database.

| commit | what | test that fails first | files |
|---|---|---|---|
| **6.1** Lockout is one atomic statement and decays | `record_failure` as one upsert (D2, D3); returns whether a new lockout began (the returned count is a positive multiple of max) | `crates/storage/tests/lockout.rs`: `failures_older_than_24h_restart_the_whole_row` (seed 25 h old `{7, 1}` → `{1, 0, NULL}`; fails: never decays); `failures_23h_old_keep_counting`; `concurrent_failures_count_all_and_level_matches` (20 → count 20, level 4; guard; today the level is written from a stale snapshot) | `crates/storage/src/lockout.rs`; new `crates/storage/tests/lockout.rs` (pattern: `tests/totp_last_step.rs`) |
| **6.2** One gate, `Retry-After`, honours the flag (D6, D14) | `lockout_gate()` over a pure `gate_from`; used by `/login` (503 on a read error), `/login/phone` (500 on a read error, flag now honoured), `/login/ldap`; header added | `lockout_tests::gate_from_read_error_is_503` (pure); `gate_from_locked_has_retry_after`; `gate_off_allows_a_locked_row`; `locked_login_has_retry_after`; `phone_login_honours_progressive_lockout_off` (fails: ignored) | `handlers/login.rs`, `phone.rs`, `ldap.rs` and the `/login/ldap` handler (find it at build); new `handlers/lockout_tests.rs`; `handlers/mod.rs` (`mod lockout_tests`) |
| **6.3** One lockout book (D1, D5) | `/login` stops writing the legacy counters; `Identifier.Lockout` fires when `record_failure` starts a lockout, on both password routes; Health OTP drops `is_locked()`; every reset point clears the new book; `must_reset_password` branch stops resetting; admin unlock and the console's `locked` read the new book | `lockout_tests::wrong_passwords_do_not_lock_otp_sign_in` (fails: Health OTP refuses 423); `identifier_lockout_fires_on_phone_password_too` (fails: never fires); `email_reset_clears_the_lockout_book`; `recovery_clears_the_lockout_book`; `passkey_sign_in_clears_the_lockout_book`; `admin_unlock_clears_the_lockout_book_and_console_locked_reads_it` | `login.rs`, `phone.rs`, `health_otp.rs`, `password.rs`, `password_reset.rs`, `recovery_ladder.rs`, `passkey_login.rs`, `password_change.rs`, `admin.rs`, `crates/storage/src/lockout.rs` (a `locked_among(ids)` batch read for the console), `crates/common/src/audit.rs` (`IDENTIFIER_LOCKOUT` doc comment) |
| **6.4** Second-factor failures count; reset at completion (D4, D5, D7) | `/login/mfa` and `/login/mfa/passkey/finish` call `record_failure` and the gate for **password-first** challenges only; the `mfa_attempts` counter becomes `incr_with_ttl` and fails closed (503) on `Ok(None)`; the password step no longer resets | `wrong_codes_across_fresh_challenges_lock_a_password_first_account` (fails: never locks); `wrong_codes_on_a_phone_code_challenge_do_not_lock` (guard); `correct_password_with_pending_factor_keeps_the_failures` (fails: reset at the password step); `mfa_attempt_counter_is_atomic`; `mfa_attempts_without_a_cache_is_503` | `login.rs` (`login_mfa`, `create_mfa_challenge`: the challenge records its `first_factor`), `phone.rs`, `passkey_login.rs`, `crates/storage/src/cache.rs` (reuse `incr_with_ttl`) |
| **6.5** Tests that run replace the ignored ones; unknown identifiers cost one hash | tests 1, 2, 5, 9 of Item 2 with a negative control each; delete the two ignored brute-force tests; constant-work Argon2 verify on an unknown identifier | each test with `progressive_lockout = false` expects no lock and the failures still recorded (proves the test can fail); `unknown_identifier_gets_the_wrong_password_answer_and_no_lockout_row`; `unknown_identifier_costs_one_hash` (a counter on the verify seam) | `handlers/lockout_tests.rs`; `crates/api/tests/security_tests.rs`; `login.rs`, `phone.rs` |
| **6.6** Cache primitive for distinct sets; Redis requirement | `CacheStore::distinct_add(key, member, ttl, cap) -> Option<u64>` as a `redis::Script` (key in `KEYS[1]`); `TREATO_REQUIRE_REDIS` | real Redis: duplicate member does not raise the count; cap holds without adding; TTL set once; script declares its key. Tests live in the **api** crate beside `test_redis()` (`crates/storage` has no Redis tests) | `crates/storage/src/cache.rs`; `crates/api/src/test_support.rs`; `crates/storage/Cargo.toml` (check the `redis` `script` feature) |
| **6.7** Protection decision function | pure `protection::decide(surface, levels, caller) -> Decision` and the constants (D13), no crypto dependency | unit tests in `crates/common/src/protection.rs`: the level table under Item 3, ratio on hard, a correct credential is never refused, S2, S4 and S5 never refuse, native exempt never challenged, S6 never 429 | new `crates/common/src/protection.rs`; `crates/common/src/lib.rs` |
| **6.8** Keys, config and address source | `PROTECTION_KEY` in config (required in production); `ip_key`, `device_key`, `account_key` with `hmac`; `client_ip` writes `x-treato-client-ip-source` | `keys_are_keyed_and_stable`; `ipv6_groups_by_slash_64`; `key_change_changes_every_key`; `peer_and_forwarder_without_user_are_unattributed`; `cf_and_forwarded_user_are_attributed`; production boot without the key fails | new `crates/api/src/protection.rs`; `crates/api/Cargo.toml` (`hmac`); `crates/api/src/client_ip.rs`; `crates/common/src/config.rs` |
| **6.9** Recorder and pre-check wired in | `protection::precheck`, `record_failure`, `record_success` on the routes in the Item 3 table; delay semaphore; `Security.Signal.Tripped`; `login_attempts.device_key`; migration `<n>` | `protection_tests::spray_gets_delay_at_five_and_429_for_failing_requests_at_fifteen_with_the_ratio`; `correct_password_is_never_refused_at_hard`; `clinic_crowd_with_mostly_successes_never_trips`; `otp_verify_never_reads_s1`; `s4_never_refuses_a_send_or_verify`; `unknown_identifiers_count_like_known_ones`; `unattributed_address_builds_no_ip_key`; `cache_down_fails_open` | `crates/api/src/protection.rs`; new `handlers/protection_tests.rs`; `login.rs`, `phone.rs`, `ldap.rs`, `otp.rs`, `email_otp.rs`, `magic_link.rs`, `health_otp.rs`, `passkey_login.rs`, `register_email.rs`, `password_reset.rs`, `recovery_ladder.rs`, `sso_link.rs` (the verify routes in the table); `crates/storage/src/audit.rs` (`record_login`); `crates/storage/tests/upgrade_from_deployed.rs` |
| **6.10** Captcha on reset, recovery and identify | `require_captcha_always` and `require_captcha_if_risky` (S6); optional `captcha_token` and `client_id` on the five bodies; hosted page sends the token and mounts the widget on `captcha_required` from identify | `reset_request_without_token_is_403_when_turnstile_is_on` (fails: sends the email); `identify_needs_no_token_until_s6_soft`; `identify_s6_soft_without_a_widget_is_a_delay`; `native_client_skips_the_gate`; `old_caller_with_no_fields_is_unchanged_while_turnstile_is_off`; `recovery_send_needs_token_recovery_initiate_does_not_until_s6`; Vitest: each reset page sends `captcha_token` | `handlers/sign_in_experience.rs`; `password.rs`; `password_reset.rs`; `identify.rs`; `recovery_ladder.rs`; `web/src/pages/UniversalLogin.tsx`; `web/src/pages/auth/PasswordReset.tsx`, `PhonePasswordReset.tsx`, `RecoverAccount.tsx` (two steps); `web/src/lib/api-helpers.ts`; stub Turnstile as in `crates/auth/src/captcha.rs` tests; hold `ROW_LOCK` |
| **6.11** Alert module for account and operator scope; new keys | `Scope::Org \| Account \| Operators`; the kinds in Item 4; fixed texts; keys join `HookEvent::SecurityAlert` and `EVENT_ONLY`; `Security.Signal.Tripped` in `UNMAPPED_AUDIT_KEYS`; de-dup with `set_if_absent` (send on error) | `webhook` tests: every audit key is mapped or listed (fails until added); `security_alert_payload_has_only_allowed_metadata_keys` (no address, name, IP, country, count); `uuid_target_survives_scrub_with_include_pii_off`; `second_alert_within_the_hour_sends_no_second_email`; `alert_with_no_cache_still_sends`; `operator_scope_emails_platform_address_and_skips_when_empty` | `crates/api/src/handlers/security_alert.rs`; `crates/common/src/audit.rs`; `crates/common/src/webhook.rs`; `crates/auth/src/email.rs` |
| **6.12** Adaptive context on every first factor | `SignInContext`; `passwordless_second_factor` and `owes_second_factor` evaluate once; `RecentFailures` and `PasswordBreached` always on (D12, ignoring `NoPrompt`); audit carries `adaptive_reason`; no `reason` added to non-password responses | `adaptive_tests::phone_code_from_new_country_carries_adaptive_reason_in_audit_for_totp_user`; `otp_response_shape_is_byte_identical_to_today`; `phone_only_user_is_not_blocked_but_audit_has_adaptive_reason`; `recent_failures_forces_totp_even_on_a_trusted_device`; `recent_failures_applies_under_no_prompt`; `no_switch_on_still_evaluates_the_two_security_reasons` | `handlers/adaptive_mfa.rs`; `mfa_policy.rs`; `otp.rs`; `phone.rs`; `email_otp.rs`; `magic_link.rs`; `social.rs`; `upstream.rs`; `health_otp.rs`; `login.rs` (`create_mfa_challenge`) |
| **6.13** Breached password at sign-in (Q2) | the memo, the 800 ms check, `PasswordBreached`; challenge record keeps `breached` and `supports_password_change`; `/login/mfa` answers the change step after MFA; `password_change` token scope `breach`; `supports: ["password_change"]` on the two password bodies; hosted page sends it | `breach_with_totp_user_forces_mfa_with_reason_password_breached` (fails: no check); `change_step_only_after_the_second_factor`; `password_alone_cannot_obtain_a_breach_change_token` (the review's attack); `native_caller_gets_tokens_after_the_code_and_an_alert`; `user_without_a_factor_signs_in_and_gets_the_alert`; `hibp_timeout_fails_open_and_writes_no_memo`; `memo_is_dropped_when_the_password_changes` (reuse `start_stub`, `stub_checker` in `handlers/mod.rs`) | `login.rs`; `phone.rs`; `handlers/mod.rs` (`check_breach`); `password_change.rs` (token scope; `challenge`); `web/src/pages/UniversalLogin.tsx` |
| **6.14** Raise the alerts | calls from lockout start, S2 soft, completed sign-in after failures, breach, adaptive-no-challenge | per kind: `locking_an_account_raises_account_locked_and_emails_the_holder` (pattern: `sso.rs` alert tests); `phone_only_account_raises_the_event_and_sends_no_email`; `adaptive_signal_sends_no_second_email_on_password_paths`; `no_alert_text_contains_an_ip_or_address` | `login.rs`; `phone.rs`; the OTP-family handlers; `handlers/protection_tests.rs` |
| **6.15** Operator spike and SMS budget | S5 recorded per 5-minute bucket for failures and sends; `Security.Spike` once per 30 minutes; the SMS budget (alert level, ceiling) at the SMS send sites; email to `platform_alert_email` | `spike_over_five_times_the_median_raises_one_event`; `spike_alert_is_not_repeated_within_30_minutes`; `otp_send_spike_counts`; `sms_over_the_alert_level_raises_one_operator_alert`; `sms_ceiling_refuses_reset_and_recovery_sends_but_only_delays_sign_in_sends`; `email_routes_are_untouched_at_the_ceiling` | `crates/api/src/protection.rs`; `password_reset.rs`; `recovery_ladder.rs`; `otp.rs`; `phone.rs`; `health_otp.rs`; `crates/common/src/config.rs` (`platform_alert_email`) |
| **6.16** Adaptive on passkey sign-in, opt in | `supports: ["mfa"]` on `/login/passkey/start`; challenge variant on finish for TOTP users when a rule fired; alert otherwise | `passkey_new_country_with_totp_gets_challenge_when_client_supports_mfa` (fails: tokens); `legacy_passkey_caller_gets_tokens_and_an_alert`; the response of a legacy caller is byte-identical to today's | `handlers/passkey_login.rs`; `web/src/pages/UniversalLogin.tsx`; `web/src/lib/api-helpers.ts` |
| **6.17** Docs and brain | `docs/PARITY_PLAN.md` Wave 6 marked done per item; `docs/ADMIN_CONSOLE_SECURITY.md` unlock and alert notes; brain note for the hand-off, thresholds, `PROTECTION_KEY` and the unverified list | `check_brain.py --strict` | docs only |
| **B1** (backendgo, its owner) | receiver, mapping, `security-alert` and `platform-security-spike` workflows, `health.go` producer and comment, operator recipients; first check how the doctor app renders an unknown workflow key | Go tests with a signed fixture: bad signature 401, stale timestamp 401, duplicate `webhook-id` triggers once; the data built for `health-security-alert` has `contract_version` 1 and `action: account.security.open` | `cmd/server/routes_*.go`, `services/notification-service/knock/`, `.knock/workflows/`. Not part of this repository's commits. |

## Verification Plan

*   **Compilation/Build**: `cargo build --workspace --all-targets`; `cd web && npm run typecheck`.
*   **Unit tests**: `cargo test --workspace`; `cd web && npm test`. `decide()`, `gate_from()` and the
    alert metadata allow-list are pure and need no services.
*   **DB-backed**: `source ~/.treato-auth-test-db.env && TREATO_TEST_DATABASE_URL="$TREATO_TEST_DATABASE_URL_1" TREATO_REQUIRE_DB=1 cargo test -j2 --workspace -- --test-threads=2`. No test touches the dev database or prod.
*   **Redis-backed**: the signal tests run against a local `redis-server` or `TREATO_TEST_REDIS_URL`
    (a local Redis only; the helper refuses anything else), with `TREATO_REQUIRE_REDIS=1` so a
    missing Redis fails the run instead of skipping. Dragonfly itself is not run locally: the
    commands used (`INCR`, `EXPIRE`, `SADD`, `SCARD`, `SET NX`, and one `EVAL` with a declared key)
    are plain Redis; confirm the script once against the DEV Dragonfly after the founder deploys.
*   **Static analysis**: `cargo clippy --workspace --all-targets -- -D warnings`; `cargo audit`.
*   **Upgrade**: `crates/storage/tests/upgrade_from_deployed.rs` with migration `<n>`.
*   **Live check** (allowed in the T3 preview pane against a local Treato ID on a `treato_test_*`
    database): lock an account, see the message and the widget on the reset step, trip S1 with a
    stub Turnstile. Recorded per screen, as the parity plan requires. Knock delivery cannot be
    checked here; it waits for B1 and a DEV deploy. The Turnstile and HIBP stubs are test doubles of
    external HTTP services, the pattern the repo already uses (`handlers/mod.rs`); they are not
    production stubs.
*   **Not verifiable from this repository**: that Turnstile is on in DEV or prod, that
    `detect_suspicious_logins` is on in Dokploy, that backendgo has a public route, that Knock
    production has the `health-*` channels (its own plan says prod is unverified), and how the
    doctor app renders a `security-alert` workflow.

## Threats and mitigations

| # | Threat | Mitigation |
|---|---|---|
| T1 | **Lockout as denial of service**: an attacker locks a victim by failing their password. | The lock is at most one hour and progressive; the holder gets an email and a push (Item 4); a reset or recovery clears it; OTP, magic-link, social, Health and passkey sign-in are not locked by password failures (D1, D4); per-IP rate limit and S1 slow the attacker. Smart lockout is deferred (Alternative E). |
| T2 | **Account enumeration** through lockout text, `/identify`, signals or alerts. | `/identify` and `/login` already reveal which accounts exist (`existing_user` and `password_set` versus `new_user`; "does not have a password set"); this design does not change that and says so (Q5). S6 makes one address pay for scanning it. Signals count unknown identifiers like known ones (D8); challenge and refusal bodies are the same for both; unknown identifiers cost one hash (6.5); alerts go only to the holder. |
| T3 | **Captcha bypass by forging a native `client_id`.** | Accepted (Q1). Signals do not rely on the widget; a native exempt caller gets delay, and a 429 only on failing password requests at hard (D9); cost-bearing routes keep the per-number SMS budget and per-IP tiers, and now sit under the global SMS budget with an operator alert and a ceiling on reset and recovery sends (D18). |
| T4 | **Captcha token replay or farm.** | Turnstile tokens are single use and expire at Cloudflare; `remoteip` is sent (existing). A token farm is a Cloudflare-side problem; S1 still counts accounts per IP. |
| T5 | **Distributed stuffing under every threshold** (one try per account per IP). | S1 counts accounts, not requests; S5 sees the global rise and alerts operators; a success after S2 activity forces the second factor. Slow-and-low attacks are not caught; that gap is stated, not hidden. |
| T6 | **False positives from shared addresses** (CGNAT, hospital NAT, BFFs). | Distinct-account counting; hard needs failures ≥ 9 × successes, so a crowd of mostly correct sign-ins never trips it; a correct credential is never refused (D9); OTP verify is outside S1; unattributed addresses build no IP key (D17); an audit event for every trip so the rate can be measured; constants raised in one commit. Residual: a BFF calling through the public edge without a forwarder key is one address, protected only by the ratio. Unvalidated until real traffic exists. |
| T7 | **Cache outage turns protection off.** | Lockout is in Postgres and fails closed; signals fail open by design (D7), as does the SMS budget; `mfa_attempts` fails closed; production refuses to boot without a cache URL; the existing per-IP limiter has its in-process fallback. |
| T8 | **Device key is client-chosen**; an attacker rotates it. | The device signal is supplementary. IP and account signals do not depend on it. Not claimed as a fingerprinting defence (WorkOS Radar fingerprints in its own script). |
| T9 | **Alert fatigue or alert abuse**: an attacker triggers alerts to spam a victim. | One email and one push per kind per hour (de-dup); alerts need real failed attempts against the account; text is fixed. An attacker can still cause one alert an hour per kind; accepted. |
| T10 | **Information in alerts**: IP, address or counts leak through a push or a hook receiver. | Fixed text; the hook is registered with `include_pii` off (D16) and its metadata has an allow-list enforced by a test (6.11): no IP, country, address, name or count; the existing rule "never an address, a name or an IdP value" stays. |
| T11 | **Webhook forgery or replay at backendgo.** | Standard Webhooks signature, 5-minute timestamp window, dedupe on `webhook-id` (hand-off item 1). Treato ID's sender already signs this way. |
| T12 | **HIBP outage or slow call blocks sign-in.** | 800 ms budget, fail open, nothing stored on failure; the prefix cache absorbs repeats; k-anonymity means only 5 hash characters leave the service (existing client). |
| T13 | **Breach finding used to harvest which accounts have breached passwords.** | The finding only reaches someone who already had the correct password. |
| T14 | **Passkey challenge or new alert breaks an old client.** | Opt in with `supports: ["mfa"]`; a legacy caller's response is byte-identical to today's (6.16). The Health push uses `account.security.open`, which the client already routes (hand-off item 4). |
| T15 | **Delay as a resource attack** (slow-down holds connections). | At most 256 delayed requests at once, then the delay is skipped; the delay is 1.5 s. A failing request at hard now costs one Argon2 verify (the check runs before the refusal), bounded by the per-IP tiers. |
| T16 | **PII in logs or keys.** | Counter keys hold keyed hashes (D15); logs carry `user_id`, level and signal name; no email, phone, name, token, code, or IP next to a user id (`rust-rules`). |
| T17 | **Removing the legacy lock changes behaviour** an app may have relied on (Health 423 `account_locked` after password failures). | Only `/login` wrote that lock, so Health's 423 had no other source and disappears; it was the bug. Called out in the 6.3 commit body; check Health for a screen that depends on it before the commit, and grep for any other writer of `users.locked_until`. |
| T18 | **A breached-password step reachable with the password alone** (the review's attack: change the password, end every session, no authenticator). | The change step follows MFA completion only; its token cannot be issued earlier (Item 3, step 6; test `password_alone_cannot_obtain_a_breach_change_token`). |
| T19 | **SMS bill drained by a bot with a native `client_id` and rotating IPs.** | Per-number budget and per-IP tiers (existing); the global SMS budget with an operator alert at the rise level and a ceiling that refuses reset and recovery sends (D18). Sign-in sends are never refused by it, only delayed, so a drain cannot lock patients out. |

## Non-Functional Requirements

*   **Latency.** A normal sign-in adds at most one script call per failure path, one memo read on
    password success, and, once a week per password, one HIBP range call capped at 800 ms. A
    tripped caller waits 1.5 s and, at hard, pays one Argon2 verify like any caller.
*   **Rollout and rollback.** No flag, so rollback is a revert. The migration is additive and the old
    code ignores the column. `PROTECTION_KEY` must exist in Dokploy before the build that reads it.
    Turnstile must stay off until the native apps send `client_id` on the five calls. Nothing is
    pushed: the founder holds everything until parity (29 Oct).
*   **Privacy.** Device keys and IP keys are keyed hashes and expire within two hours in the cache;
    the device key in `login_attempts` follows `login_history_days`.
*   **Observability.** `Security.Signal.Tripped` rows, by signal and level, are the measure for the
    thresholds. No dashboard is built here.

## Additional Resources

*   `docs/PARITY_PLAN.md`, Wave 6 and "Founder decisions, 29 Oct 2026".
*   `docs/designs/enterprise-sso-scim.md` §A.11 (the alert module this extends) and
    `docs/designs/console-access.md` (format precedent).
*   `.egm/wave6-readiness-review.md` (the review this revision resolves).
*   Source anchors: `crates/auth/src/captcha.rs`, `crates/auth/src/breach.rs`,
    `crates/api/src/handlers/{sign_in_experience,adaptive_mfa,mfa_policy,security_alert,login,phone,password_change}.rs`,
    `crates/storage/src/{lockout,cache}.rs`, `crates/api/src/ratelimit.rs`, `crates/api/src/client_ip.rs`.
*   backendgo `main` (`4ceeb9a0`): `services/notification-service/knock/{trigger,health}.go`,
    `cmd/server/main.go` (`knock_trigger` outbox), `.knock/workflows/health-security-alert/`,
    `.cursor/plans/knock_two_app_channels.plan.md`, `docs/KNOCK_INTEGRATION_PLAN.md`.
*   treato-health `src/features/notifications/model.ts` (the action allow-list).
*   Vendors: [Clerk bot protection](https://clerk.com/docs/guides/secure/bot-protection),
    [Clerk user lockout](https://clerk.com/docs/guides/secure/user-lockout),
    [Clerk password protection](https://clerk.com/docs/guides/secure/password-protection-and-rules),
    [Clerk device trust](https://clerk.com/docs/guides/secure/device-trust),
    [WorkOS Radar](https://workos.com/docs/authkit/radar),
    [WorkOS leaked-password changelog](https://www.workos.com/changelog/improved-account-security-by-checking-for-leaked-passwords),
    [Knock trigger API](https://docs.knock.app/send-notifications/triggering-workflows/api).
    WorkOS publishes no lockout threshold or programmatic alert channel in the pages read; that
    absence is from those pages, not a statement about the product.

## Future Improvements

*   **Device trust with an email code** for people with no second factor (Q3), after W7.
*   **Smart lockout**: separate counts for familiar and unfamiliar sources (Alternative E).
*   **App attestation** for native clients (Apple App Attest, Play Integrity) in place of the
    `client_id` exemption (Q1), after W7.
*   **Close the `/identify` oracle** by answering the same shape for known and unknown identifiers
    (a response change, so its own design).
*   **An account-visible security-events list** (the account's alerts and sign-in flags, for
    phone-only people especially), over the table these events land in.
*   **Admin allow and deny lists** (IP ranges, countries, user agents) and a suspicious-events view
    with 24 h, 7 d and 30 d counts, as WorkOS Radar has.
*   **Stale-account notify** (no sign-in for 60 days) as a Radar-style detection beyond the
    inactivity adaptive rule.
*   **Disposable-email blocking and a repeat-sign-up limit** at registration.
*   An account-holder unlock action in the account pages (Clerk has admin unlock only).
*   **BFF verify routes send the forwarder headers**, so their users get their own IP keys.

## Review resolution

Revision 2 resolves `.egm/wave6-readiness-review.md`. Each finding was checked against the code
before the design changed; those marked "accepted" were confirmed in source unless noted. Findings
not re-read line by line (SHOULD-FIX 5's `adaptive_reason` early return was re-read; SHOULD-FIX 9
and the exact line numbers in SHOULD-FIX 12 were taken from the review and are re-checked at build).

**Resolved as the review asked (accepted):** BLOCKER 1 (S6 now gates `/identify`; Alternative C and
T2 corrected), 2 (Challenge defined per route; verify routes never answer it), 3 (decisions 1),
4 (S4 never refuses), 5 (Q2: `password_breached` reason, change step after MFA, token scope),
6 (one gate honours the flag, D14), 8 (decay semantics and expected levels, test 3), 9 (pure
`gate_from` seam), 10 (files and a constant-work verify added to 6.3 and 6.5), 11 (`admin.rs` in
6.3); SHOULD-FIX 1 (rollout prerequisite, below), 2 (web files in 6.10), 4 (reset points), 5
(two always-on reasons ignore `NoPrompt` and the switches, D12), 6 (`mfa_attempts` fails closed),
7 (`redis::Script`), 8 (`include_pii` off in registration, D16 and T10), 10 (`Scope::Operators`;
S5 counts sends), 12 (all five routes in the Item 3 table), 13 (HMAC with `PROTECTION_KEY`, manifest
changes), 14 (`TREATO_REQUIRE_REDIS`); Q1 to Q5; NITs: 48 ignored tests, migration 071, 
`InitiateResetRequest` location, D1's harm statement, T17, `Security.Signal.Tripped` in
`UNMAPPED_AUDIT_KEYS`, `set_if_absent` error sends the alert, the stale "before the lockout resets"
line, storage has no Redis tests so the cache tests live in the api crate.

**Contested or resolved differently:**

*   **BLOCKER 7 (`/login/mfa` status and body).** Not a refusal spec but a narrower gate: the lockout
    gate applies at `/login/mfa` only to password-first challenges (D4), so five wrong passwords
    cannot lock an OTP, magic-link or Health challenge, and Health's error shape is untouched.
*   **SHOULD-FIX 3 (shape changes).** `reason` is not added to OTP, magic-link or Health responses
    (audit only); the Health 429 does not arise (OTP verify is outside S1 and S4 never refuses);
    `/login/phone` keeps its 500 instead of moving to 503; Health's 423 disappears because only
    `/login`'s legacy lock ever produced it (a bug fix, called out in the commit body).
*   **SHOULD-FIX 9 (new-address email behind `raise()`).** Not moved. The existing email keeps its
    code and its IP and location text, and fires no hook; `adaptive_signal` suppresses its own email
    on the paths that already send one.
*   **SHOULD-FIX 11 (phone-only visibility).** The review says `security_events_page` does not exist.
    It does (`crates/storage/src/audit.rs`), but it reads the legacy `audit_logs` table for the
    admin console only, so the conclusion stands: it is not a user surface. No row is added;
    the Health in-app feed entry is the record and an account-visible list is a Future Improvement.
*   **SHOULD-FIX 15 (backendgo), corrected against `main` (`4ceeb9a0`).** The review read the feature
    branch. Contested: "there is no `.knock/workflows/health-security-alert/`": it is committed on
    `main` (in-app and push, no email). Confirmed: `health.go` still says RESERVED (a stale comment
    now); the Health client rejects unknown versions or actions, and `treato-health`'s parser has an
    allow-list that includes `account.security.open` (so the alert kind is not sent as `action`, and
    no Health change is needed); knock-go is v1.38.0, not v1.33. Also corrected: draft 1 said the
    workflow needed a doctor-app twin and a lookup of the user's apps; the two-app plan's per-app
    channels make both triggers safe, so no lookup.
*   **SHOULD-FIX 1 (old native builds).** Accepted, but it is a rollout prerequisite rather than
    app-free: the doctor app sends only the identifier on `/identify`, `/password/reset/request` and
    `/reset-password/initiate`. The gate is a no-op while the provider is `none`, so nothing breaks at
    deploy; the apps must send `client_id` (an opt-in field) before Turnstile is switched on.
*   **BLOCKER 10, test 10's timing.** The review says the equal-timing expectation fails today.
    Confirmed; resolved by adding the constant-work verify (6.5) rather than dropping the
    expectation.
*   **NIT: Turnstile and HIBP stubs versus PARITY_PLAN "no stubs".** Contested: they are test doubles
    of external HTTP services (the pattern in `handlers/mod.rs`), not production stubs; noted under
    Verification.
*   **NIT: backendgo main ref.** The review's `6b9c1d0f` and draft 1's `bf3523a3` are both stale;
    `main` and `origin/main` are `4ceeb9a0` (30 Oct 2026).
*   **Added by revision 2, not in the review:** the global SMS budget and ceiling (D18, from Q1), the
    unattributed-address source (D17, from decision 1), the SMS rise level, and the `PROTECTION_KEY`
    deploy prerequisite.

--------------------------------------------------------------------------------

*Drafted with EGM*
