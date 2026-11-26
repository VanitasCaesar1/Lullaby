# Phone Authentication API

Treato ID supports phone-based authentication using a "bring your own OTP" model. You configure webhooks to your SMS provider, and Treato ID handles the auth flow.

## Overview

| Identifier | Login Methods |
|------------|---------------|
| Email | Password only |
| Phone | OTP or Password (if set) |

Phone users can:
- Register and login with OTP only (no password required)
- Optionally set a password for faster login
- Use both OTP and password interchangeably

## Endpoints

### Request OTP

Request an OTP to be sent to a phone number.

```http
POST /phone/otp/request
Content-Type: application/json

{
  "phone": "+919876543210"
}
```

**Response:**
```json
{
  "request_id": "550e8400-e29b-41d4-a716-446655440000",
  "message": "OTP sent to your phone number"
}
```

The `request_id` is required for verification. Store it client-side.

**Errors:**
- `400` - Invalid phone format (use E.164: +919876543210)
- `503` - Phone auth not configured

### Verify OTP

Verify the OTP and login/register the user.

```http
POST /phone/otp/verify
Content-Type: application/json

{
  "request_id": "550e8400-e29b-41d4-a716-446655440000",
  "phone": "+919876543210",
  "otp": "123456"
}
```

**Response:**
```json
{
  "user_id": "user-uuid",
  "access_token": "eyJ...",
  "refresh_token": "abc123...",
  "token_type": "Bearer",
  "expires_in": 900,
  "is_new_user": true
}
```

- `is_new_user: true` means a new account was created
- `is_new_user: false` means existing user logged in

**Errors:**
- `401` - Invalid or expired OTP

### Login with Phone + Password

For users who have set a password, login without OTP.

```http
POST /login/phone
Content-Type: application/json

{
  "phone": "+919876543210",
  "password": "SecurePassword123!"
}
```

**Response:** Same as verify OTP (without `is_new_user`).

**Errors:**
- `400` - Account uses OTP only (no password set)
- `401` - Invalid credentials
- `403` - Account locked

### Set Password (Authenticated)

Phone-only users can set a password for faster login.

```http
POST /phone/password
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "password": "SecurePassword123!"
}
```

**Response:**
```json
{
  "message": "Password set successfully. You can now login with phone + password."
}
```

**Errors:**
- `400` - Password too short
- `401` - Not authenticated

## Flow Examples

### New User Registration (Phone)

```
1. POST /phone/otp/request {phone: "+91..."}
   → {request_id: "abc"}

2. User receives SMS with OTP

3. POST /phone/otp/verify {request_id: "abc", phone: "+91...", otp: "123456"}
   → {access_token: "...", is_new_user: true}

4. (Optional) POST /phone/password {password: "..."}
   → User can now login with password too
```

### Existing User Login (OTP)

```
1. POST /phone/otp/request {phone: "+91..."}
   → {request_id: "abc"}

2. POST /phone/otp/verify {request_id: "abc", phone: "+91...", otp: "123456"}
   → {access_token: "...", is_new_user: false}
```

### Existing User Login (Password)

```
1. POST /login/phone {phone: "+91...", password: "..."}
   → {access_token: "..."}
```

## Phone Number Format

Use E.164 format:
- ✅ `+919876543210` (India)
- ✅ `+14155551234` (USA)
- ❌ `9876543210` (missing country code)
- ❌ `+91 98765 43210` (spaces not allowed)

## Webhook Configuration

See [Webhooks Documentation](../advanced/webhooks.md) for setting up your OTP provider integration.
