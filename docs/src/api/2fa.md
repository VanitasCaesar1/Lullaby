# Two-Factor Authentication API

All endpoints require `Authorization: Bearer <access_token>`.

## TOTP

### Setup TOTP

Get secret and QR code for authenticator app.

```http
POST /2fa/totp/setup
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "secret": "JBSWY3DPEHPK3PXP",
  "qr_code": "data:image/png;base64,iVBORw0KGgo...",
  "manual_entry_key": "JBSWY3DPEHPK3PXP"
}
```

### Enable TOTP

Verify and enable TOTP with a code from your app.

```http
POST /2fa/totp/enable
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "code": "123456"
}
```

**Response:**
```json
{
  "message": "TOTP enabled successfully",
  "backup_codes": [
    "ABCD-1234-EFGH",
    "IJKL-5678-MNOP",
    "..."
  ]
}
```

### Verify TOTP (sign-in)

Complete a sign-in that answered `requires_mfa: true`.

```http
POST /login/mfa
Content-Type: application/json

{
  "mfa_token": "...",
  "code": "123456",
  "method": "totp"
}
```

(`POST /2fa/totp/verify` with `{code}` and a bearer token checks a code for an already signed-in account.)

**Response:**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2g...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

### Get TOTP Status

```http
GET /2fa/totp/status
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "enabled": true,
  "configured_at": "2024-01-15T10:00:00Z"
}
```

### Disable TOTP

```http
DELETE /2fa/totp
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "code": "123456"
}
```

---

## Passkeys (WebAuthn)

### Start Registration

```http
POST /2fa/passkey/register/start
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "name": "My YubiKey"
}
```

**Response:** WebAuthn PublicKeyCredentialCreationOptions

### Complete Registration

```http
POST /2fa/passkey/register/finish
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "name": "My YubiKey",
  "credential": { /* WebAuthn credential response */ }
}
```

**Response:**
```json
{
  "id": "passkey-id",
  "name": "My YubiKey",
  "created_at": "2024-01-15T10:00:00Z"
}
```

### List Passkeys

```http
GET /2fa/passkeys
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "passkeys": [
    {
      "id": "passkey-id",
      "name": "My YubiKey",
      "created_at": "2024-01-15T10:00:00Z",
      "last_used": "2024-01-20T15:30:00Z"
    }
  ]
}
```

### Delete Passkey

```http
DELETE /2fa/passkeys/:id
Authorization: Bearer <access_token>
```

---

## Backup Codes

### Verify Backup Code (sign-in)

```http
POST /login/mfa
Content-Type: application/json

{
  "mfa_token": "...",
  "code": "ABCD-1234-EFGH",
  "method": "backup"
}
```

### Regenerate Backup Codes

```http
POST /2fa/backup/regenerate
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "codes": [
    "ABCD-1234-EFGH",
    "IJKL-5678-MNOP",
    "..."
  ],
  "message": "Save these codes securely"
}
```

### Get Remaining Count

```http
GET /2fa/backup/count
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "remaining": 8,
  "total": 10
}
```
