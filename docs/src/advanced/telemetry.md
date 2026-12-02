# Sign-in counters

Lullaby counts requests on its sign-in and account routes and the sign-ins that complete, so you can see where people
stop. The counts are two Prometheus counters on `/metrics`. They stay in your deployment: Lullaby sends them nowhere.

```toml
[telemetry]
sign_in_counters = true   # TELEMETRY_SIGN_IN_COUNTERS; false turns the counting off
```

The setting is on by default. With it off, no counting layer is installed and the two counters do not appear on
`/metrics`. The counts are kept in memory and start again from zero when the server restarts, like any Prometheus
counter.

## What is counted

| Counter | Counts | Labels |
|---|---|---|
| `lullaby_auth_requests_total` | every request on the sign-in and account routes | `route`, `outcome`, `client` |
| `lullaby_sign_ins_total` | sign-ins that completed on a route that issues tokens or a web session | `route`, `client` |

**`route`** is the route pattern as the server declares it (`/login`, `/otp/verify`, `/upstream/:provider/token`),
never the address that was asked for. A request that matches no route is not counted. The sign-in and account routes
are the ones under `/login`, `/register`, `/otp`, `/phone`, `/email/otp`, `/magic-link`, `/social`, `/upstream`,
`/token`, `/authorize`, `/identify`, `/recovery`, `/password/reset`, `/reset-password`, `/web/session`, `/sso`, `/2fa`
and `/passkey`. A route is not a step of the hosted pages: `/email/otp/verify` serves both sign-in and passwordless
sign-up, and `/2fa/*` serves enrolment, the passkey prompt and the account pages. Read the counts as a funnel by
route: for example `/identify`, then `/email/otp/verify`, then `/web/session`. [Hosted sign-in flows](../reference/flows.md)
says which routes each flow of the hosted pages calls, so a funnel can be read against the steps people take.

**`outcome`** is one of:

- `ok`: the request succeeded (a 2xx or 3xx answer).
- `mfa_required`: a sign-in answered with a second-factor challenge instead of tokens.
- `password_change_required`: a sign-in answered that a new password is owed instead of tokens.
- an error code from the [error reference](../reference/errors.md), for a refused request.
- `other`: a 4xx or 5xx answer with no error code.

**`client`** is the `client_id` of an [OAuth client](./custom-clients.md) you registered (in `[[clients]]` or the
console), `dynamic` for any client created by dynamic client registration, `none` when the request named no client,
and `unknown` for an id nobody registered. Dynamic clients are not limited by you, so they share one label.

`lullaby_sign_ins_total` counts these routes: `/login`, `/login/mfa`, `/login/phone`, `/login/passkey/finish`,
`/login/mfa/passkey/finish`, `/login/ldap`, `/otp/verify`, `/phone/otp/verify`, `/email/otp/verify`,
`/magic-link/verify`, `/social/token`, `/upstream/:provider/token`, `/register/email/complete`, `POST /web/session`,
and `POST /token` and `/oauth/token` for the authorization-code grant only (a refresh or a machine grant is not a
sign-in). Native apps' sign-ins count even though they never load the hosted pages. A sign-in that is answered with a
second-factor challenge is not complete: it counts in `lullaby_auth_requests_total` as `mfa_required`, and the
`/login/mfa` request that finishes it counts as the sign-in.

The number of series is bounded by the declared routes, the error codes, the fixed outcomes and the clients you
registered, so a flood of made-up client ids or addresses does not grow `/metrics`.

## What it never contains

- No user id, email address, phone number or other identifier.
- No IP address and no user-agent string.
- No free text: every label is a route pattern, an outcome from the fixed list or a client id you registered.

The rate limiter's use of IP addresses is separate and unchanged.

A sample:

```text
lullaby_auth_requests_total{route="/email/otp/verify",outcome="ok",client="web"} 412
lullaby_auth_requests_total{route="/email/otp/verify",outcome="invalid_code",client="web"} 37
lullaby_sign_ins_total{route="/email/otp/verify",client="web"} 398
```

## For your privacy notice

Adapt this paragraph:

> To keep the service reliable we count, in aggregate, how many sign-in requests reach each part of the sign-in
> service, whether they succeeded or why they failed, and which of our applications they came from. These counts hold
> no information about any person: no name, email address, phone number, account identifier, IP address or device
> details. They are stored only in our own systems and are not shared with anyone.

Counts that identify no one are not personal data, which is how this fits under India's Digital Personal Data
Protection Act 2023 and the GDPR. Your own assessment still applies: it depends on who can read `/metrics` and how long
your monitoring keeps what it scrapes.
