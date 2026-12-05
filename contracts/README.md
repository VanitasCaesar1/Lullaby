# Contracts

What Lullaby promises its integrators, one list per surface, committed here so that a change to it is a reviewed
diff. The design is `docs/designs/flows-and-contracts.md` §4.

| File | Surface | Written from | Checked by |
|---|---|---|---|
| `authorize-params.txt` | `/authorize` parameters and their status | `AUTHORIZE_PARAMS` (`crates/api/src/handlers/authorize.rs`) | `contracts_tests` |
| `hook-events.txt` | webhook event names | `HookEvent::ALL` | `contracts_tests` |
| `css.txt` | `data-lx-part`, `-state`, `-variant` names and `data-lx-page` ids | `PARTS`, `STATES`, `VARIANTS`, `PAGES` (`crates/common/src/branding/css.rs`) | `contracts_tests`; `web/src/lib/pages.test.ts` (`PAGE_IDS`) |
| `metrics.txt` | Prometheus metric names, types and labels | a rendered `/metrics` | `contracts_tests` (needs the test database) |
| `hosted-pages.txt` | hosted page paths and their tab-title words | `HOSTED_PAGES` (`crates/api/src/brand_page.rs`) | `contracts_tests`; `web/src/lib/pages.test.ts` (`pageLabelOf`) |
| `headers.txt` | `X-Lullaby-*` and Standard Webhooks headers, with their direction | `HEADERS` (`crates/common/src/headers.rs`) | `contracts_tests` |
| `oidc.txt` | token claims, discovery fields, scopes and `acr` values | serialized samples of `Claims`, `IdTokenClaims`, `OrgM2mClaims` and `UserInfoResponse`; `OpenIdConfiguration`; `all_scopes()`, `management_keys::SCOPES`, `MACHINE_SCOPES` | `contracts_tests` |
| `webhooks/<event>.v1.json` | each event's delivery body as a JSON Schema | `WebhookPayload` (`crates/common/src/webhook.rs`), one file per `HookEvent::ALL` entry; `metadata` from `HookEvent::metadata_schema` where the event has a metadata struct (`SecurityAlertMetadata`) | `contracts_tests` |
| `config.txt` | every `config.toml` key and environment variable, with type, override variable and default | `CONFIG_KEYS` (`crates/common/src/config_keys.rs`) | `contracts_tests`; `config_keys` tests in `lullaby-common` (every `Config` field and every variable the code names has a row) |
| `branding.txt` | the brand settings an operator can set and every text key | `LOOK_FIELDS`, `ORG_LOOK_FIELDS`, `text_keys()` (`crates/common/src/branding.rs`, `branding/texts.rs`) | `contracts_tests`; `lullaby-common` tests (the lists equal `BrandLook`'s fields) |
| `tokens.txt` | public `--lx-*` CSS tokens (`alias` marks an alias) | `web/scripts/gen-tokens.mjs` | `npm run check:contracts` in `web/` |
| `auth-client.txt` | `@lullaby/auth-client` exports per entry point | the built `dist/` | `packages/auth-client/scripts/check-dist.mjs` (`npm run build`) |
| `errors.json` | error codes with status and audience | `ErrorCode::ALL` | `docs_tests` (`UPDATE_DOCS=1` writes it with `site/content/docs/reference/errors.mdx`) |
| `deprecations.toml` | deprecated and removed names | written by hand | every check above |

Format: one entry per line, `name<TAB>attributes` (the tab and attributes may be left out), sorted by name, no name twice;
`#` starts a comment line. `css.txt` writes each name with its kind: `part:card`, `state:error`, `variant:primary`,
`page:sign-in`.

## The check

Each check generates its list from the code and compares it with the committed file.

- A name added in the code and missing from the file fails with "add it (`UPDATE_CONTRACTS=1`)". A changed attribute
  fails the same way.
- A name in the file but gone from the code fails unless the lifecycle below allows it.

`UPDATE_CONTRACTS=1` writes the file, so every addition is a reviewed diff. It refuses to drop a name the lifecycle does
not allow to go:

```bash
UPDATE_CONTRACTS=1 cargo test -p lullaby-api contracts_tests       # authorize-params, hook-events, css, hosted-pages, headers, oidc, config, branding, webhooks/
UPDATE_CONTRACTS=1 LULLABY_TEST_DATABASE_URL=postgres://localhost/lullaby_test_x \
  cargo test -p lullaby-api contracts_tests                        # also metrics
cd web && UPDATE_CONTRACTS=1 npm run check:contracts               # tokens
cd packages/auth-client && UPDATE_CONTRACTS=1 npm run build        # auth-client
UPDATE_DOCS=1 cargo test -p lullaby-api docs_tests                 # errors.json and the error reference
```

Flow behaviour (which step follows which) is not a public contract: it is reviewed in the definition diffs and guarded
by the browser suite.

## The lifecycle

From 1.0 these rules apply as written. Before 1.0 a removal or a split needs a `deprecations.toml` entry and lands in the
next minor release, with no day floor.

| State | In the code | In its list | In `deprecations.toml` |
|---|---|---|---|
| Active | yes | yes | no |
| Deprecated | yes, still works | yes | yes: `surface`, `name`, `replacement`, `deprecated_in`, `deprecated_on` (a date), `removed_in`, `reason` |
| Removed | no | no | yes, kept as history |

- **`removed_in`:** from 1.0, a major release. Before 1.0, the next minor.
- **When removal is allowed:** from 1.0, only when the workspace version has reached `removed_in` and at least 90 days have
  passed since `deprecated_on`. Before 1.0, only the first condition applies. The checks enforce both.
- **Error codes:** from 1.0, a code is never renamed. A minor release may add a code only for a situation that didn't exist
  before or used to return 5xx. A deprecated code keeps being sent for its situation until it is removed.

### How each surface warns while deprecated

| Surface | Warning |
|---|---|
| HTTP operations | `Deprecation: @<deprecated_on as a Unix time>` and `Link: <compatibility doc>; rel="deprecation"` (RFC 9745). No `Sunset`: a self-hosted deployment has no fixed shutdown date. |
| Authorize parameters | A log warning and a counter. The response is a browser redirect, so headers wouldn't reach the integrator. |
| CSS part names, page ids, tokens | Flagged when custom CSS is saved, and counted per app when the page is served (the path the design system's `contract_version` warnings use). |
| Config keys and environment variables | A warning at boot. |
| Webhook events and payload fields | The release notes, and the schema's `deprecated` keyword. |
| auth-client exports, text keys, claims, headers | The changelog, plus TypeScript `@deprecated` where it applies. |

Built: this page, `deprecations.toml`, the checks and the server code that emits the warnings (`crates/api/src/deprecation.rs`
and `crates/common/src/deprecation.rs`). `deprecations.toml` has no entry yet, so no warning fires today; the tests use fixture
entries. See [how the server warns](#how-the-server-warns).

### How the server warns

The server embeds `deprecations.toml` and warns for the surfaces that exist today:

- **HTTP operation** (`openapi`, name `GET /path` as the OpenAPI document writes it): `Deprecation: @<deprecated_on as a
  Unix time>` and `Link: <compatibility doc>; rel="deprecation"` on every response of that route.
- **Authorize parameter** (`authorize-params`): a `warn` log line and a count, on `GET /authorize`. A parameter sent in a
  pushed authorization request's form body is not checked.
- **CSS part, state, variant, page id** (`css`) **and token** (`tokens`): listed with the other custom-CSS warnings when
  the stylesheet is saved or previewed (with the replacement), and counted per app when `/branding/custom.css` or
  `/branding/apps/:client_id/custom.css` is served.
- **Config key or environment variable** (`config`; a key is named `section.key`, a variable with no key `env:NAME`):
  a `warn` log line at boot when `config.toml` has the key or its variable is set.
- **Webhook event or field** (`webhooks`; `<event>`, `<event>.<field>` or `<event>.metadata.<field>`): the `deprecated`
  keyword in the event's schema, written by `UPDATE_CONTRACTS=1`.

Every use the server sees is counted in `lullaby_deprecated_use_total{surface,name,app}`; the series exists only once
something deprecated was used. The console has no list of deprecated names: §4.3 does not ask for one.

## HTTP operations

HTTP operations live in the three OpenAPI documents (`packages/auth-client/openapi.json`, `openapi.internal.json` and
`openapi.management.json`), not in a list here. In CI, `oasdiff` compares each committed document with the one on the pull
request's base and fails when an operation, a response field or an enum value is removed, a request field becomes required
or a type changes. `contracts_tests` writes `target/oasdiff-ignore.txt` from the `openapi` entries of `deprecations.toml`
(name `GET /path`), so a planned removal passes.

## Not yet listed

`webhooks/` pins the envelope of a delivery (`WebhookPayload`), the same struct for every event, and types `metadata` for
one event: `Security.Alert` (`SecurityAlertMetadata`, built where alerts are raised in `handlers/security_alert.rs`). The
other 21 events keep a free-form `metadata`. An event's metadata is whatever its audit rows carry, and one event covers
several audit keys that are recorded at about a hundred call sites (`AuditEvent::metadata(json!({...}))`); typing them
means giving each audit key a metadata struct and changing every site to build it, which is too wide for one change.
`User.Data.Updated` (seven audit keys), `Organization.Data.Updated` and `Session.Revoked` are the next to type.

`config.txt` lists the keys of `Config` and the variables read while the configuration loads (`config.rs`, `sms.rs`,
`email.rs`, `branding.rs`). Variables read elsewhere are not in it: `KEYS_PATH`, `JWT_SECRET`, `RSA_PRIVATE_KEY`,
`LOG_FORMAT`, `RUST_LOG`, `GEOIP_DB_PATH`, `TRUSTED_PROXY_CIDRS`, `CLOUDFLARE_IP_RANGES`, `TRUSTED_FORWARDER_KEYS`, the social
sign-in secrets (`GOOGLE_CLIENT_SECRET`, `APPLE_*`) and the upstream providers' variables. They are read at their call
sites in `main.rs` and the handlers, with no table to test them against.

`branding.txt` lists the settings and texts by name and layer; the allowed values of an enumerated look field (`layout`,
`font`, ...) are not in it.

Every list is described in `site/content/docs/reference/compatibility.mdx`, and a test (`docs_tests`) fails when a file here has no
section there.
