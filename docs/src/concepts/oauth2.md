# OAuth 2.0

Lullaby is a full OAuth 2.0 authorization server, allowing third-party applications to authenticate users.

## Supported Flows

| Flow | Use Case | PKCE |
|------|----------|------|
| Authorization Code | Web apps, mobile apps | Required for public clients |
| Authorization Code + PKCE | SPAs, native apps | Required |

## Authorization Code Flow

```
┌──────────┐                               ┌─────────┐                              ┌─────────┐
│  User    │                               │  App    │                              │  Lullaby │
└────┬─────┘                               └────┬────┘                              └────┬────┘
     │  1. Click "Login with Lullaby"            │                                        │
     │─────────────────────────────────────────>│                                        │
     │                                          │                                        │
     │  2. Redirect to /authorize               │                                        │
     │<─────────────────────────────────────────│                                        │
     │                                          │                                        │
     │  3. User logs in at Lullaby               │                                        │
     │─────────────────────────────────────────────────────────────────────────────────>│
     │                                          │                                        │
     │  4. Redirect back with code              │                                        │
     │<─────────────────────────────────────────────────────────────────────────────────│
     │                                          │                                        │
     │  5. App receives code                    │                                        │
     │─────────────────────────────────────────>│                                        │
     │                                          │                                        │
     │                                          │  6. POST /token (code)                 │
     │                                          │───────────────────────────────────────>│
     │                                          │                                        │
     │                                          │  7. Returns access_token               │
     │                                          │<───────────────────────────────────────│
```

## Step 1: Register Your Application

First, register your OAuth client:

```bash
curl -X POST http://localhost:3005/clients \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My App",
    "redirect_uris": ["https://myapp.com/callback"],
    "client_type": "confidential"
  }'
```

**Response:**
```json
{
  "client_id": "abc123",
  "client_secret": "secret456",
  "name": "My App",
  "redirect_uris": ["https://myapp.com/callback"]
}
```

## Step 2: Authorization Request

Redirect users to the authorization endpoint:

```
GET /authorize?
  response_type=code&
  client_id=abc123&
  redirect_uri=https://myapp.com/callback&
  scope=openid profile email&
  state=random_state_string&
  code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&
  code_challenge_method=S256
```

### Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `response_type` | Yes | Must be `code` |
| `client_id` | Yes | Your client ID |
| `redirect_uri` | Yes | Must match registered URI |
| `scope` | No | Space-separated scopes |
| `state` | Recommended | CSRF protection |
| `code_challenge` | Required* | PKCE challenge |
| `code_challenge_method` | Required* | Must be `S256` |

*Required for public clients (SPAs, mobile apps)

### PKCE Code Challenge

Generate a code verifier and challenge:

```javascript
// Generate random code verifier
const codeVerifier = generateRandomString(64);

// Create SHA256 hash, base64url encode
const codeChallenge = base64url(sha256(codeVerifier));
```

## Step 3: User Authentication

Lullaby displays a login page. After successful login, the user is redirected:

```
https://myapp.com/callback?code=AUTH_CODE&state=random_state_string
```

## Step 4: Exchange Code for Tokens

```bash
curl -X POST http://localhost:3005/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code" \
  -d "code=AUTH_CODE" \
  -d "redirect_uri=https://myapp.com/callback" \
  -d "client_id=abc123" \
  -d "client_secret=secret456" \
  -d "code_verifier=original_code_verifier"
```

**Response:**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 900,
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2g...",
  "id_token": "eyJhbGciOiJSUzI1NiIs...",
  "scope": "openid profile email"
}
```

## Scopes

| Scope | Description |
|-------|-------------|
| `openid` | Required for OIDC, returns ID token |
| `profile` | User's name and avatar |
| `email` | User's email address |
| `offline_access` | Returns refresh token |

## Token Introspection

Validate a token:

```bash
curl -X POST http://localhost:3005/token/introspect \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=ACCESS_TOKEN" \
  -d "client_id=abc123" \
  -d "client_secret=secret456"
```

The caller authenticates as a confidential client. A person's access or refresh token is `"active": true` only while
its record is unrevoked and unexpired, the session it was issued under is neither revoked nor expired, and the account
is neither deleted nor suspended; otherwise the answer is `{"active": false}`.

## Token Revocation

Revoke a token:

```bash
curl -X POST http://localhost:3005/token/revoke \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=REFRESH_TOKEN" \
  -d "client_id=abc123" \
  -d "client_secret=secret456"
```

Revoking a refresh token ends its session and every access token minted under it. Revoking an access token ends only
that token, at once on every route; its session and refresh token keep working. See
[What a revocation ends](../api/oauth.md#what-a-revocation-ends).

## Registered clients

No client exists until you create one: in the console (**Applications**), with `[[clients]]` in `config.toml` (created
or updated at every boot), or through dynamic client registration (`POST /clients/register`) when you allow it. See
[OAuth clients](../advanced/custom-clients.md).
