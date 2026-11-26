# Security Best Practices

Recommendations for secure Treato ID integration.

## Token Storage

### Web Applications

| Storage | Security | Recommendation |
|---------|----------|----------------|
| localStorage | XSS vulnerable | ⚠️ Use with CSP |
| sessionStorage | XSS vulnerable, session only | ⚠️ Use with CSP |
| httpOnly cookie | XSS protected | ✅ Recommended |
| Memory only | Most secure, lost on refresh | ✅ For SPAs |

### Mobile Apps

- iOS: Keychain
- Android: EncryptedSharedPreferences
- React Native: react-native-keychain

### Desktop Apps

- Windows: Credential Manager
- macOS: Keychain
- Linux: Secret Service API

## HTTPS

Always use HTTPS in production:
- Prevents token interception
- Required for secure cookies
- Required for WebAuthn

## PKCE

Always use PKCE, even for confidential clients:
- Prevents authorization code interception
- Required for public clients (SPAs, mobile)

## Token Lifetimes

| Token | Recommended TTL |
|-------|-----------------|
| Access token | 15 minutes |
| Refresh token | 7-30 days |
| ID token | 1 hour |

## Refresh Token Rotation

Treato ID rotates refresh tokens on each use unless the client turns it off
(`rotate_refresh_tokens`, see [Custom OAuth Clients](../advanced/custom-clients.md)):
- Old token is invalidated
- New token issued
- Detects token theft

## Rate Limiting

Treato ID enforces rate limits:
- 5 login attempts per 15 minutes
- 3 password reset requests per hour
- 10 API requests per second

## Content Security Policy

For web apps, use strict CSP:

```
Content-Security-Policy: 
  default-src 'self';
  script-src 'self';
  connect-src 'self' https://auth.treatoapp.com;
```

## CORS

Configure allowed origins:
- Only your domains
- No wildcards in production

## Logout

On logout:
1. Revoke refresh token
2. Clear stored tokens
3. Clear session cookies

## 2FA Recommendations

1. Encourage TOTP or Passkeys
2. Require 2FA for admin accounts
3. Provide backup codes
4. Log 2FA events

## Audit Logging

Monitor for:
- Failed login attempts
- Password changes
- 2FA changes
- Unusual locations
