# OAuth clients

Every app that signs people in through Lullaby, and every service that calls it, is an OAuth client. No client exists
until you create one, in one of three ways:

- **Console** (**Applications**) or its API, `POST /clients` (an administrator's console session; a bearer token is
  refused). A confidential client's secret is shown once. Creating a first-party client needs a step-up proof.
- **`[[clients]]` in `config.toml`**, created or brought back to the declared fields at every boot (see below).
- **Dynamic client registration** (`POST /clients/register`, RFC 7591).

## Client types

| Type | Description | Use case |
|------|-------------|----------|
| `confidential` | Holds a secret | server-side apps, backends-for-frontends, machine clients |
| `public` | Cannot hold a secret; PKCE is required | single-page apps, mobile and desktop apps |

Per-client settings: `first_party` (skip the consent screen), `native` (installed-app session lifetime),
`rotate_refresh_tokens` (default on), `max_sessions_per_user` (1 to 100, default 5), `require_pkce` (default on),
token lifetimes, allowed browser origins, and branding (name, logo, colours, privacy and terms links) that the hosted
sign-in shows while that app is signing someone in (`GET /clients/:id/branding`).

## Clients at boot (`[[clients]]`)

```toml
[[clients]]
id = "my-web"                      # A-Z a-z 0-9 . _ - (1 to 128)
name = "My web app"
type = "confidential"              # or "public"
secret_env = "MY_WEB_CLIENT_SECRET" # the environment variable holding the secret (32+ bytes)
redirect_uris = ["https://app.example.com/api/auth/callback"]
allowed_origins = ["https://app.example.com"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = true
# native = false
# rotate_refresh_tokens = true
# max_sessions_per_user = 5
# require_pkce = true
# access_token_ttl_secs = 900
# refresh_inactivity_ttl_secs = 604800
# refresh_absolute_ttl_secs = 2592000
```

Every entry is validated before anything is written, and an invalid entry refuses boot. A missing client is created;
an existing one gets the declared fields back at every boot (a console edit to one of them lasts until the next
restart), while its branding and description stay the console's. Removing an entry does not delete the client. A
literal `secret = ...` key is refused: secrets live in the environment. A client with no redirect URIs, confidential
and first-party, is a [machine client](machine-clients.md).

## Register a Client

```http
POST /clients
Content-Type: application/json

{
  "name": "My Application",
  "redirect_uris": [
    "https://myapp.com/callback",
    "http://localhost:3000/callback"
  ],
  "client_type": "confidential"
}
```

**Response:**
```json
{
  "client_id": "abc123def456",
  "client_secret": "secret_xyz789",
  "name": "My Application",
  "redirect_uris": ["https://myapp.com/callback"],
  "client_type": "confidential",
  "created_at": "2024-01-15T10:00:00Z"
}
```

> ⚠️ Save the `client_secret` - it's only shown once!

## List Clients

```http
GET /clients
```

## Get Client

```http
GET /clients/:client_id
```

## Delete Client

```http
DELETE /clients/:client_id
```

## Client Configuration

### Redirect URIs

- Must be HTTPS in production
- Localhost allowed for development
- Custom schemes for native apps (`yourapp://`)
- Exact match required

### Scopes

Available scopes:
- `openid` - Required for OIDC
- `profile` - Name, avatar
- `email` - Email address
- `offline_access` - Refresh tokens

### Session settings

Each client sets how the sessions it creates behave. All three are optional in
`POST /clients` and `PUT /clients/:client_id` (absent keeps the stored value) and are
returned by `GET /clients/:client_id`.

| Field | Default | Meaning |
|-------|---------|---------|
| `native` | `false` | Sessions last as an installed app's: 30 days idle, 90 days in all. Otherwise a browser's: 1 hour idle, 24 hours in all. Recorded on each session when it is created, so changing it affects new sign-ins only. |
| `rotate_refresh_tokens` | `true` | A new refresh token on every refresh; the spent one is remembered and a replay revokes the token family. `false` keeps one refresh token for the session's life (for a server-side app that holds its tokens in an encrypted cookie). Read at every refresh. |
| `max_sessions_per_user` | `5` | Live sessions one person may hold for this client (1 to 100). A new sign-in past the cap ends the oldest. |

### Branding on the hosted pages

The hosted sign-in, consent and device pages take each client's look from the public
`GET /clients/:client_id/branding`, which answers `name`, `logo_url`, `primary_color`,
`background_color`, `accent_color`, `custom_css_url`, `favicon_url`, `login_message`,
`privacy_policy_url` and `terms_url` (each `null` when unset). Without them the pages use
Lullaby's neutral look.

| Field | On the hosted pages |
|-------|---------------------|
| `name` | "to continue to &lt;name&gt;" and the consent heading |
| `logo_url` | Above the card, instead of the product mark (https only) |
| `primary_color` | Buttons, focus and selection, light and dark (`#rgb` or `#rrggbb`); the label on it is white or dark, whichever reads better |
| `background_color`, `accent_color` | The page background and the tint behind the card, light mode only |
| `login_message` | One line above the card |
| `privacy_policy_url`, `terms_url` | The links under the card and in "By continuing, you agree to..." (shown only when set) |
| `custom_css_url` | A stylesheet loaded on the page; it may redefine any token in `web/src/styles/tokens.css` (https only) |
| `favicon_url` | The tab icon (https only) |

A value that is not a hex colour or an https URL is ignored. The product name in titles and copy
comes from `[branding] product_name` through `GET /sign-in-experience` (`product_name`), which also
says whether the directory sign-in is on (`ldap_sign_in`).

## Security Recommendations

1. **Use confidential clients** when possible
2. **Rotate secrets** periodically
3. **Limit redirect URIs** to necessary domains
4. **Use PKCE** for all clients
5. **Request minimal scopes**
