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
| `webhooks/<event>.v1.json` | each event's delivery body as a JSON Schema | `WebhookPayload` (`crates/common/src/webhook.rs`), one file per `HookEvent::ALL` entry | `contracts_tests` |
| `tokens.txt` | public `--lx-*` CSS tokens (`alias` marks an alias) | `web/scripts/gen-tokens.mjs` | `npm run check:contracts` in `web/` |
| `auth-client.txt` | `@lullaby/auth-client` exports per entry point | the built `dist/` | `packages/auth-client/scripts/check-dist.mjs` (`npm run build`) |
| `errors.json` | error codes with status and audience | `ErrorCode::ALL` | `docs_tests` (`UPDATE_DOCS=1` writes it with `docs/src/reference/errors.md`) |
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
UPDATE_CONTRACTS=1 cargo test -p lullaby-api contracts_tests       # authorize-params, hook-events, css, hosted-pages, headers, oidc, webhooks/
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

Built now: this page, `deprecations.toml`, the checks and the table above. Built with the first real entry (it would be empty
today): the server code that emits the warnings.

## HTTP operations

HTTP operations live in the three OpenAPI documents (`packages/auth-client/openapi.json`, `openapi.internal.json` and
`openapi.management.json`), not in a list here. In CI, `oasdiff` compares each committed document with the one on the pull
request's base and fails when an operation, a response field or an enum value is removed, a request field becomes required
or a type changes. `contracts_tests` writes `target/oasdiff-ignore.txt` from the `openapi` entries of `deprecations.toml`
(name `GET /path`), so a planned removal passes.

## Not yet listed

`config.txt` (`config.toml` keys and environment variables) and `branding.txt` (branding settings fields and text keys)
join once the code can list them. `config.rs` is a set of `Deserialize` structs with the environment read in a dozen
`apply_env` functions, and the branding fields are spread over several structs: neither has one typed list to export, and
a hand-kept list would be a third copy. Each needs its own change first (a key list generated from the structs).

`webhooks/` pins the envelope of a delivery (`WebhookPayload`), the same struct for every event. An event's `metadata`
is free-form JSON built by its emitter and is not in the schema; typing it per event is a larger change.

Every list is described in `docs/src/reference/compatibility.md`, and a test (`docs_tests`) fails when a file here has no
section there.
