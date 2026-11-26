# User metadata and the users console API

What an administrator can store on an account, and the console's user routes around it (`handlers/admin_users.rs`,
`storage/src/user_admin.rs`).

## Metadata

Every user has two JSON objects, stored in `user_metadata`, written only by an
administrator (`PUT /admin/users/:id/metadata`).

| Field | Size limit | Who can read it |
| --- | --- | --- |
| `public_metadata` | 1,024 bytes of compact JSON | Apps, through the access token claim `lullaby.public_metadata` |
| `private_metadata` | 4,096 bytes | Administrators only, through `GET /admin/users/:id/metadata` |

Both must be JSON objects, at most six levels deep.

**Token claim.** A token carries the user's public metadata as `lullaby.public_metadata` when the
user has any. The claims builder (`handlers/claims.rs`) adds it after the user's seats are fitted
to the token budget, so metadata never displaces seats; if it does not fit it is left out and
`lullaby.public_metadata_truncated` is `true`. A change shows in tokens issued after it (a refresh
issues a new one). Tokens built outside the builder (impersonation, SSO callback) carry none.

**Custom claims.** An application can also have a JWT template that builds claims of its own from
this metadata (and from the organization's); they arrive in `lullaby.custom`, never in
`lullaby.public_metadata`. See "Custom claims (JWT templates)" in
[the developer guide](../guides/developer-guide.md#admin-admin-role-required).

**Private metadata never leaves the admin API.** The storage method used for tokens
(`UserAdminStore::public_metadata`) does not select the private column. Userinfo, account pages,
introspection and webhooks do not read either field. Audit events record sizes, never values.

Both objects are erased with the account (`ERASED_TABLES`).

## Suspension (the "ban")

A suspended account is already refused everywhere and has its sessions and tokens revoked, so
"ban" is not a second state. Suspending now requires a reason (1 to 500 characters), stored in
`user_suspensions` (050) with who set it and when, and shown on the user page and in
`GET /admin/users/:id` as `suspension`. Reactivating deletes it. The sign-in lock from failed
attempts is separate (`locked`, `locked_until`); `POST /admin/users/:id/unlock` clears it.

## Invitations

`POST /admin/users` with `invite: true` creates the account and, for an email, sends a one-time
link (seven days) to choose a password, using the password-reset page. The record is in
`user_invitations` (051). A phone-only invitation sends nothing yet (an invitation text is not
built). The person signs in with the code sent at sign-in, which finds the
account by its phone number.

## Who may act on whom

Only an administrator reaches these routes. A change to how an account is secured (email, phone,
verification, factors, reset link, sign-out) is refused on the administrator's own account, and
acting on another administrator or a super admin needs a super admin.

## Export

`GET /admin/users/export` streams CSV in pages of 500 (at most 250,000 rows) for the list filters
`q`, `status`, `role`, `mfa`. Columns: id, email, email_verified, phone, phone_verified, name,
status, role, two_factor, created_at, last_sign_in. No password hash, secret, token or metadata.
Cells starting with `=`, `+`, `-` or `@` (a `+digits` phone excepted) get a leading `'` so a
spreadsheet does not run them. The audit row `Admin.Users.Exported` is written before the first
byte; if it cannot be written there is no export.
