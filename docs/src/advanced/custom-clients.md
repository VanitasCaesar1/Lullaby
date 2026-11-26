# Custom OAuth Clients

Register and manage OAuth clients for your applications.

No client exists until you create one: here, in the console, or declared as `[[clients]]` in
`config.toml` so it is registered at boot (see
[Configuration](../getting-started/configuration.md#oauth-clients-at-boot)).

## Client Types

| Type | Description | Use Case |
|------|-------------|----------|
| `confidential` | Can securely store secrets | Server-side apps |
| `public` | Cannot store secrets | SPAs, mobile, desktop |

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
| `name` | "to continue to <name>" and the consent heading |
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
