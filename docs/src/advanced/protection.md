# Abuse protection

What stands between the public sign-in endpoints and an attacker: rate limits (see [Rate limiting](rate-limiting.md)),
captcha, lockouts, credential-stuffing detection, breached-password checks, adaptive MFA and security alerts. The
thresholds are in one place, `crates/common/src/protection.rs`, and every trip is written to the audit log so the false
positive rate can be measured.

## Principles

- A correct credential is never refused because of a counter; a tripped request waits before its credential is
  checked, it is not rejected.
- A code verification never reads a protection level.
- A caller that cannot show a captcha widget is never asked for one.
- No raw address, device or identifier goes into a cache key or a log line: counters hold
  `HMAC-SHA-256(PROTECTION_KEY, domain || value)`, so a stolen cache cannot be turned back into IP addresses or phone
  numbers. Set `PROTECTION_KEY` (32+ random bytes); without it each process uses a random key and the counters reset
  on restart.

## Captcha

Cloudflare Turnstile, configured in the sign-in experience (`PUT /admin/sign-in-experience`, `captcha.provider =
"turnstile"` and the site key) with the secret in `TURNSTILE_SECRET`. When it is on, the start endpoints that cost
something (password and phone sign-in, code and magic-link sends, sign-up, password reset, recovery) need
`captcha_token`: `403 captcha_required` without one, `403 captcha_failed` for a bad one. The free endpoints
(`/identify`, `/recovery/initiate`) ask for it only when a client has asked about many identifiers. Native first-party
clients that send their `client_id` skip it while `captcha.exempt_native_clients` is on (the default).

## Lockouts

Wrong passwords count per account (`[security] max_login_attempts`, `lockout_duration_secs`, progressive by default),
and wrong codes count per identifier. A locked account can still sign in with a passkey or recover; Support can unlock
it (`POST /admin/users/:id/unlock`). The counters are atomic in the cache.

## Credential stuffing

Signals counted in fixed windows: many accounts failing from one address (S1) or one device (S3), many addresses
failing against one account (S2), many wrong codes for one account (S4), and many identifiers asked about from one
address (S6). A soft level slows the request down and may ask for a captcha; a hard level (S1, S3: failures far
outnumbering successes, so a busy office behind one NAT is not mistaken for an attack) adds more delay. Platform-wide
spikes (S5) and the SMS budget (S7) alert operators at `PLATFORM_ALERT_EMAIL`.

## Breached passwords

New passwords are checked against Have I Been Pwned with k-anonymity (`[password_policy] reject_breached`,
`breach_check_mode = "enforce" | "warn" | "off"`). A correct password found in a breach at sign-in forces the second
factor, and a client that sends `supports: ["password_change"]` is taken to a change-password step afterwards.

## Adaptive MFA

After a successful first factor, the first rule that fires forces the second factor (for people who have one), even on
a trusted device:

| Reason | Fires when | Switch |
|---|---|---|
| `password_breached` | the password just proven is in a known breach | always |
| `recent_failures` | the account failed from 4 or more distinct addresses this hour | always |
| `new_country` | a country with no successful sign-in in 90 days (needs `GEOIP_DB_PATH`) | `mfa.adaptive.new_country` |
| `untrusted_device` | the client's device fingerprint is not a trusted device | `mfa.adaptive` |
| `inactivity` | the last sign-in is older than `inactivity_days` | `mfa.adaptive` |
| `geo_velocity` | the last sign-in, under an hour ago, was from another country | `mfa.adaptive` |

The switches are in the sign-in experience (console **Settings**), all off by default. An unknown country is never a
signal.

## Security alerts

Lockouts, attacks on an account, a breached password, flagged sign-ins and the enterprise SSO notices are audited under
`Security.*` and `Organization.Sso.*` keys, fire the `Security.Alert` webhook (from which an app can send a push) and
send an email. Account alerts are de-duplicated to one per kind per hour, carry no address, name or IdP value, and are
not mailed to an address on the organization's own verified domain (its IdP administrators could read it).

## Trusted proxies

Client addresses come from forwarding headers only when the request arrives from a trusted proxy:
`TRUSTED_PROXY_CIDRS` (default: loopback and private ranges), `CLOUDFLARE_IP_RANGES`, or a forwarder that signs its
headers (`TRUSTED_FORWARDER_KEYS`). Set it to your reverse proxy's network so per-address limits see real clients.
