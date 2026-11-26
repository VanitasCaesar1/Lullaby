# Admin API

Admin endpoints require `Authorization: Bearer <access_token>` from a user with Admin or SuperAdmin role.

## User Management

### List Users

```http
GET /admin/users
Authorization: Bearer <admin_token>
```

**Query Parameters:**
- `limit` - Results per page (default: 50, max: 100)
- `offset` - Pagination offset

**Response:**
```json
{
  "users": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "email": "user@example.com",
      "email_verified": true,
      "name": "John Doe",
      "status": "active",
      "role": "user",
      "created_at": "2024-01-15T10:00:00Z",
      "last_login": "2024-01-20T15:30:00Z",
      "has_2fa": true,
      "failed_login_attempts": 0,
      "locked_until": null
    }
  ],
  "total": 150,
  "limit": 50,
  "offset": 0
}
```

### Get User Details

```http
GET /admin/users/:id
Authorization: Bearer <admin_token>
```

**Response:** Same format as user object above.

### Update User Status

Suspend or reactivate a user.

```http
PUT /admin/users/:id/status
Authorization: Bearer <admin_token>
Content-Type: application/json

{
  "status": "suspended",
  "reason": "Terms of service violation"
}
```

**Status values:** `active`, `suspended`

**Response:**
```json
{
  "message": "User status updated to suspended",
  "user_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

### Update User Role

Change a user's role. **Requires SuperAdmin.**

```http
PUT /admin/users/:id/role
Authorization: Bearer <superadmin_token>
Content-Type: application/json

{
  "role": "admin"
}
```

**Role values:** `user`, `admin`, `super_admin`

**Response:**
```json
{
  "message": "User role updated to admin",
  "user_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

### Unlock User Account

Clear failed login attempts and unlock.

```http
POST /admin/users/:id/unlock
Authorization: Bearer <admin_token>
```

**Response:**
```json
{
  "message": "User account unlocked",
  "user_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

### Delete User

Permanently delete a user. **Requires SuperAdmin.**

```http
DELETE /admin/users/:id
Authorization: Bearer <superadmin_token>
```

**Response:**
```json
{
  "message": "User deleted",
  "user_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

---

## Audit Logs

### Get Audit Logs

```http
GET /admin/audit
Authorization: Bearer <admin_token>
```

**Query Parameters:**
- `user_id` - Filter by user (optional)
- `limit` - Results (default: 100, max: 500)

**Response:**
```json
{
  "logs": [
    {
      "id": "log-id",
      "user_id": "550e8400-e29b-41d4-a716-446655440000",
      "action": "PasswordChanged",
      "ip_address": "192.168.1.1",
      "details": "Password changed by user",
      "timestamp": "2024-01-20T15:30:00Z"
    }
  ]
}
```

**Action types:**
- `Login`, `Logout`, `LogoutAll`
- `PasswordChanged`, `PasswordResetRequested`
- `EmailVerificationSent`, `EmailVerified`
- `TotpEnabled`, `TotpDisabled`
- `PasskeyAdded`, `PasskeyRemoved`
- `ProfileUpdated`, `AccountDeleted`
- `AccountSuspended`, `AccountReactivated`
- `RoleChanged`

---

## System Statistics

```http
GET /admin/stats
Authorization: Bearer <admin_token>
```

**Response:**
```json
{
  "total_users": 1500,
  "active_users": 1450,
  "suspended_users": 50,
  "users_with_2fa": 800,
  "verified_emails": 1200,
  "admins": 5
}
```

---

## Branding

`GET`, `PUT`, `DELETE /admin/branding`; `GET`, `PUT`, `DELETE /admin/clients/:client_id/branding`;
`GET`, `POST /admin/branding/assets` and `DELETE /admin/branding/assets/:id`. Saving and resetting need a
`console_branding_change` step-up proof. See [Branding your sign-in](../advanced/branding.md#api).

## Roles and Scopes

Global roles, organization scopes and the organization role template:
`/admin/global-roles`, `/admin/organization-scopes` and `/admin/organization-roles` (`GET`, `POST`,
and `PUT`/`DELETE` on `/:name`). Writes need the console Admin role and a
`console_access_catalog_change` step-up proof. The routes, their bodies and the rules that refuse a
change are in [Organizations and Roles](../concepts/organizations.md#managing-roles-and-scopes).

---

## Role Permissions

| Action | User | Admin | SuperAdmin |
|--------|------|-------|------------|
| List users | ❌ | ✅ | ✅ |
| View user details | ❌ | ✅ | ✅ |
| Suspend/activate | ❌ | ✅ | ✅ |
| Unlock account | ❌ | ✅ | ✅ |
| Change role | ❌ | ❌ | ✅ |
| Delete user | ❌ | ❌ | ✅ |
| View audit logs | ❌ | ✅ | ✅ |
| View stats | ❌ | ✅ | ✅ |
