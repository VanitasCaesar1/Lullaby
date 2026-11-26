# OAuth 2.0 Endpoints

## Authorization Endpoint

```http
GET /authorize
```

### Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `response_type` | Yes | Must be `code` |
| `client_id` | Yes | Your OAuth client ID |
| `redirect_uri` | Yes | Must match registered URI |
| `scope` | No | Space-separated scopes |
| `state` | Recommended | CSRF protection string |
| `code_challenge` | Required* | PKCE challenge (base64url) |
| `code_challenge_method` | Required* | Must be `S256` |

*Required for public clients

### Example

```
GET /authorize?
  response_type=code&
  client_id=my-app&
  redirect_uri=https://myapp.com/callback&
  scope=openid%20profile%20email&
  state=abc123&
  code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&
  code_challenge_method=S256
```

### Response

Redirects to login page, then to `redirect_uri` with:

```
https://myapp.com/callback?code=AUTH_CODE&state=abc123
```

---

## Token Endpoint

Exchange authorization code for tokens.

```http
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&
code=AUTH_CODE&
redirect_uri=https://myapp.com/callback&
client_id=my-app&
client_secret=secret123&
code_verifier=original_verifier
```

### Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `grant_type` | Yes | `authorization_code` or `refresh_token` |
| `code` | Yes* | Authorization code |
| `redirect_uri` | Yes* | Same as authorization request |
| `client_id` | Yes | Your client ID |
| `client_secret` | Yes** | Your client secret |
| `code_verifier` | Yes*** | Original PKCE verifier |
| `refresh_token` | Yes**** | For refresh grant |

*Required for authorization_code grant
**Required for confidential clients
***Required if code_challenge was used
****Required for refresh_token grant

### Response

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

---

## Token Introspection

Validate and get information about a token.

```http
POST /token/introspect
Content-Type: application/x-www-form-urlencoded

token=ACCESS_TOKEN&
client_id=my-app&
client_secret=secret123
```

### Response (Active Token)

```json
{
  "active": true,
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "client_id": "my-app",
  "scope": "openid profile email",
  "exp": 1699900900,
  "iat": 1699900000
}
```

### Response (Invalid Token)

```json
{
  "active": false
}
```

---

## Token Revocation

Revoke an access or refresh token.

```http
POST /token/revoke
Content-Type: application/x-www-form-urlencoded

token=REFRESH_TOKEN&
client_id=my-app&
client_secret=secret123
```

### Response

```
200 OK
```

Always returns 200, even if token was already invalid (per RFC 7009). `POST /oauth/revoke` is the same revocation
(the discovery document's `revocation_endpoint`) and answers `{}`.

### What a revocation ends

| Token revoked | Ends | Keeps working |
|---|---|---|
| Refresh token | Its session, so the refresh token and every access token minted under that session | Other sessions |
| Access token | That access token, at once | Its session, its refresh token, and the session's other access tokens |

A revoked access token is refused at once everywhere Lullaby takes one: the account routes (`401`), `/userinfo`
(`401`), `POST /authorize`, device-code approval, the `mode=link` starts, the browser-session exchange, token exchange, and introspection
(`{"active": false}`). It is not honoured until it expires just because its signature is valid. This covers an access
token issued by a direct sign-in (no OAuth record): revoking it writes a revoked record that lives until the token
expires.

RFC 7009 lets a server also revoke the refresh token when an access token is revoked; Lullaby does not, so an app can
drop one access token and refresh. To sign a person out, revoke the refresh token (`token_type_hint=refresh_token`).
Withdrawing an app's access (`DELETE /apps/:client_id`) and an administrator revoking an account's tokens end the
access tokens the same way.

Every check reads the token's record in PostgreSQL by primary key (the source of truth, read on the same request as
the account and session), not a cache that could lose a revocation. A record that cannot be read refuses the request.

---

## Discovery Endpoints

### OpenID Configuration

```http
GET /.well-known/openid-configuration
```

### JWKS (Public Keys)

```http
GET /.well-known/jwks.json
```

---

## UserInfo Endpoint

Get user information with access token.

```http
GET /userinfo
Authorization: Bearer <access_token>
```

### Response

```json
{
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "email_verified": true,
  "name": "John Doe",
  "picture": "https://example.com/avatar.jpg"
}
```

Claims returned depend on granted scopes.
