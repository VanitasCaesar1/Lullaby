# OpenID Connect

Treato ID implements OpenID Connect (OIDC) on top of OAuth 2.0, providing identity verification and user information.

## What OIDC Adds

| OAuth 2.0 | OpenID Connect |
|-----------|----------------|
| Authorization only | Authentication + Authorization |
| Access tokens | Access tokens + ID tokens |
| No standard user info | Standard claims (sub, email, name) |
| No discovery | Discovery document + JWKS |

## ID Tokens

When you request the `openid` scope, you receive an ID token - a JWT containing user identity claims.

```json
{
  "iss": "https://auth.treatoapp.com",
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "aud": "your-client-id",
  "exp": 1699900900,
  "iat": 1699900000,
  "email": "user@example.com",
  "email_verified": true,
  "name": "John Doe",
  "picture": "https://example.com/avatar.jpg"
}
```

### ID Token vs Access Token

| ID Token | Access Token |
|----------|--------------|
| For your app | For API calls |
| Contains user info | Contains authorization |
| RS256 signed | HS256 signed |
| Verify locally | Verify with introspection |

## Discovery Document

Treato ID publishes its configuration at:

```
GET /.well-known/openid-configuration
```

**Response:**
```json
{
  "issuer": "https://auth.treatoapp.com",
  "authorization_endpoint": "https://auth.treatoapp.com/authorize",
  "token_endpoint": "https://auth.treatoapp.com/token",
  "userinfo_endpoint": "https://auth.treatoapp.com/userinfo",
  "jwks_uri": "https://auth.treatoapp.com/.well-known/jwks.json",
  "scopes_supported": ["openid", "profile", "email", "offline_access"],
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
  "code_challenge_methods_supported": ["S256"]
}
```

## JWKS (JSON Web Key Set)

Public keys for verifying ID tokens:

```
GET /.well-known/jwks.json
```

**Response:**
```json
{
  "keys": [
    {
      "kty": "RSA",
      "use": "sig",
      "alg": "RS256",
      "kid": "key-1",
      "n": "0vx7agoebGcQSuu...",
      "e": "AQAB"
    }
  ]
}
```

## UserInfo Endpoint

Get user information with an access token:

```bash
curl https://auth.treatoapp.com/userinfo \
  -H "Authorization: Bearer ACCESS_TOKEN"
```

**Response:**
```json
{
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "email_verified": true,
  "name": "John Doe",
  "picture": "https://example.com/avatar.jpg"
}
```

## Standard Claims

| Claim | Scope | Description |
|-------|-------|-------------|
| `sub` | openid | Unique user identifier |
| `email` | email | Email address |
| `email_verified` | email | Email verification status |
| `name` | profile | Full name |
| `picture` | profile | Avatar URL |

## Verifying ID Tokens

### 1. Fetch JWKS

```javascript
const jwks = await fetch('/.well-known/jwks.json').then(r => r.json());
```

### 2. Verify Signature

```javascript
import jwt from 'jsonwebtoken';
import jwkToPem from 'jwk-to-pem';

const key = jwks.keys.find(k => k.kid === decodedToken.header.kid);
const pem = jwkToPem(key);
const verified = jwt.verify(idToken, pem, { algorithms: ['RS256'] });
```

### 3. Validate Claims

```javascript
// Check issuer
if (verified.iss !== 'https://auth.treatoapp.com') throw new Error('Invalid issuer');

// Check audience
if (verified.aud !== 'your-client-id') throw new Error('Invalid audience');

// Check expiry
if (verified.exp < Date.now() / 1000) throw new Error('Token expired');
```

## Example: Node.js Integration

```javascript
const { Issuer } = require('openid-client');

// Discover Treato ID configuration
const treatoIssuer = await Issuer.discover('https://auth.treatoapp.com');

// Create client
const client = new treatoIssuer.Client({
  client_id: 'your-client-id',
  client_secret: 'your-client-secret',
  redirect_uris: ['https://yourapp.com/callback'],
  response_types: ['code'],
});

// Generate authorization URL
const authUrl = client.authorizationUrl({
  scope: 'openid profile email',
  code_challenge: codeChallenge,
  code_challenge_method: 'S256',
});

// Exchange code for tokens
const tokenSet = await client.callback('https://yourapp.com/callback', params, {
  code_verifier: codeVerifier,
});

console.log(tokenSet.id_token);
console.log(tokenSet.claims());
```
