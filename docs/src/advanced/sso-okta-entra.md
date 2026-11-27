# Okta and Microsoft Entra ID

How to connect an organization's Okta or Microsoft Entra ID tenant to Lullaby, over SAML or OpenID Connect, and what
Lullaby does with what each sends.

**Status.** Documented and tested against synthetic responses shaped like each IdP's (their attribute and claim names,
which element they sign, Entra ID's groups overage): `crates/api/src/handlers/sso_saml_tests/idp_shapes.rs` and
`sso_oidc_tests/idp_shapes.rs`. **Not yet tested against live Okta or Entra ID tenants.** The IdP-side steps below
follow Okta's and Microsoft's own documentation; the menus may have moved.

Before either: create the organization, verify its email domain (people sign in through SSO only with an address on a
verified domain of the organization, unless they are already linked), and turn on `ENTERPRISE_SSO_ENABLED` on the
server. See [Single sign-on](sso.md).

## The values the IdP needs

`<base>` is the server's public URL (`JWT_ISSUER`), `<slug>` the organization's slug. The console's SSO tab and the setup
wizard show them filled in.

| What the IdP calls it | Value |
|---|---|
| SAML entity ID, Audience URI, Identifier | `<base>/sso/saml/<slug>/metadata` |
| SAML ACS URL, Single sign-on URL, Reply URL | `<base>/sso/saml/<slug>/acs` |
| SAML SP metadata (to import) | `<base>/sso/saml/<slug>/metadata` |
| SAML logout URL (only with an SP key) | `<base>/sso/saml/<slug>/slo` |
| OIDC redirect URI, Sign-in redirect URI | `<base>/sso/oidc/<slug>/callback` |

## Which identity key to use

Lullaby links a person to the organization by a stable key from the IdP, never by the email address. For SAML it is the
NameID unless `attribute_mapping.id` names an attribute; for OIDC it is the issuer and `sub`.

- **Entra ID SAML**: the default NameID is the user principal name, which changes when a person is renamed. Map the
  object id: `"id": "http://schemas.microsoft.com/identity/claims/objectidentifier"` (Entra sends it by default).
- **Okta SAML**: the default NameID is the Okta username, which can change. Add an attribute statement `id` =
  `user.id` and map `"id": "id"`, or set the NameID format to persistent.
- A **transient** NameID is new at every sign-in. Lullaby refuses to save it without an `id` attribute (`400`,
  "A transient NameID changes at every sign-in").
- **OIDC**: nothing to do. Entra's `sub` is per application and stable, Okta's is the user id.

## Microsoft Entra ID over SAML

In the Entra admin center: **Enterprise applications** → **New application** → **Create your own application**
("Integrate any other application you don't find in the gallery") → **Single sign-on** → **SAML**.

1. **Basic SAML Configuration**: Identifier = the entity ID, Reply URL = the ACS URL. Leave Sign on URL and Relay State
   empty. Logout URL only if the organization has an SP key and wants IdP-initiated logout.
2. **Attributes & Claims**: the defaults work. Entra sends the claim URIs below, and Lullaby reads them without any
   mapping:

   | Entra claim | Lullaby reads it as |
   |---|---|
   | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` | email |
   | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname`, `.../surname` | name (first and last) |
   | `http://schemas.microsoft.com/identity/claims/displayname` (if added) | name |
   | `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` (if added) | groups |
   | `http://schemas.microsoft.com/identity/claims/objectidentifier` | the identity key, when mapped as `id` |
   | `http://schemas.microsoft.com/claims/authnmethodsreferences` | `idp_mfa` when it carries `multipleauthn` |

   The `emailaddress` claim is the user's `mail` attribute and is empty for a user without a mailbox. Either give
   every user a mail address on the verified domain, or keep the NameID format as email address (the default), which
   Lullaby falls back to.
3. **SAML Certificates**: download **Certificate (Base64)** or copy the **App Federation Metadata Url**. Keep the
   signing option at its default, **Sign SAML assertion**: Lullaby accepts a signed assertion inside an unsigned
   Response. SHA-256.
4. **Users and groups**: assign the people or groups who may sign in.
5. In Lullaby, configure the connection with the metadata URL, or with the entity ID (`https://sts.windows.net/<tenant
   id>/`), the login URL (`https://login.microsoftonline.com/<tenant id>/saml2`) and the certificate:

   ```json
   POST /organizations/{org_id}/sso/saml
   {
     "metadata_url": "https://login.microsoftonline.com/<tenant id>/federationmetadata/2007-06/federationmetadata.xml?appid=<app id>",
     "attribute_mapping": {
       "email": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
       "id": "http://schemas.microsoft.com/identity/claims/objectidentifier",
       "groups": "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
     }
   }
   ```

   Then submit and approve the draft (see [SAML](saml.md), "Signed AuthnRequests"), and use **Test sign-in**.

**Token encryption.** Leave it off in Entra. Lullaby accepts only AES-128 with RSA-OAEP (SHA-1) for encrypted
assertions ([SAML](saml.md), "What an IdP must be set to"), and Entra's token encryption is not known to offer it
(*unverified*).

**Groups.** Entra sends group **object ids**, not names, unless the groups are synced from on-premises Active
Directory and the claim is set to send their names. Over 150 groups a person's assertion carries a Microsoft Graph link
(`http://schemas.microsoft.com/claims/groups.link`) instead of the list. Lullaby does not call Graph: it signs the person
in with no groups, writes a warning to the log and sets `groups_overage: true` in the member's SSO identity
(`sso_identity.raw_attributes`). To avoid it, choose **Groups assigned to the application** in the groups claim, or use
app roles.

## Microsoft Entra ID over OpenID Connect

In the Entra admin center: **App registrations** → **New registration**.

1. **Supported account types**: **Accounts in this organizational directory only** (single tenant). Lullaby refuses the
   `common`, `organizations` and `consumers` issuers: their tokens come from any tenant.
2. **Redirect URI**: platform **Web**, the redirect URI above.
3. **Certificates & secrets** → **New client secret**. Note its expiry: Lullaby cannot renew it, and sign-ins fail with
   `exchange_failed` once it has expired.
4. **Token configuration**: add the optional claim `email` to the ID token. For groups, **Add groups claim** (object ids
   in the ID token), or define app roles and map `groups` to `roles`.
5. In Lullaby:

   ```json
   POST /organizations/{org_id}/sso/oidc
   {
     "issuer": "https://login.microsoftonline.com/<tenant id>/v2.0",
     "client_id": "<application (client) id>",
     "client_secret": "<secret value>",
     "scopes": ["openid", "email", "profile"]
   }
   ```

**Email.** Entra sends `email` only when the user has a mail address, and never sends `email_verified`. Lullaby counts a
missing `email_verified` as verified; what admits a person is the address being on the organization's verified domain.
Where users have no mailbox but their user principal name is their address, map it:
`"claim_mapping": {"email": "preferred_username"}`.

**Groups.** Object ids by default. Over 200 groups the ID token has `_claim_names: {"groups": ...}` (or `hasgroups`)
instead of the list; Lullaby treats it as for SAML above (`groups_overage: true`, no groups, a warning in the log).

## Okta over SAML

In the Okta admin console: **Applications** → **Create App Integration** → **SAML 2.0**.

1. **Single sign-on URL** = the ACS URL (keep "Use this for Recipient URL and Destination URL" ticked); **Audience URI
   (SP Entity ID)** = the entity ID.
2. **Name ID format**: EmailAddress, **Application username**: Email. Or Persistent with an `id` attribute (above).
3. **Attribute Statements**: `email` = `user.email`, `firstName` = `user.firstName`, `lastName` = `user.lastName`,
   and `id` = `user.id` if you use it as the key. Lullaby's default mapping reads exactly these names.
4. **Group Attribute Statements**: `groups`, with a filter (for example "Matches regex" `.*`, or a prefix). Okta sends
   group names.
5. **Advanced settings**: Response and Assertion signature **Signed** (Okta's default; Lullaby accepts both signed),
   RSA-SHA256. Assertion encryption off, or AES128-GCM with RSA-OAEP (see [SAML](saml.md)). Signed requests: upload the
   SP certificate from Lullaby's metadata only after turning signed requests on in Lullaby.
6. Assign people or groups. Then copy the **Metadata URL** from the app's **Sign On** tab and configure Lullaby with it:

   ```json
   POST /organizations/{org_id}/sso/saml
   { "metadata_url": "https://<your org>.okta.com/app/<app id>/sso/saml/metadata" }
   ```

**MFA.** Okta's assertions do not say which factors were used in a form Lullaby reads. If an Okta policy requires MFA for
this app, an owner can attest it (`idp_enforces_mfa`), or list the `AuthnContextClassRef` values Okta sends after MFA
in `mfa_context_classes`.

## Okta over OpenID Connect

**Applications** → **Create App Integration** → **OIDC - OpenID Connect** → **Web Application**.

1. **Grant type**: Authorization Code. **Sign-in redirect URIs**: the redirect URI above. No sign-out redirect.
2. **Client authentication**: Client secret (Lullaby sends it with HTTP Basic). PKCE is used either way.
3. **Sign On** tab → **OpenID Connect ID Token** → **Groups claim type** Filter, name `groups`, and a filter. Okta then
   puts group names in the ID token.
4. Assign people or groups. In Lullaby, use the org authorization server's issuer, or a custom one:

   ```json
   POST /organizations/{org_id}/sso/oidc
   {
     "issuer": "https://<your org>.okta.com",
     "client_id": "<client id>",
     "client_secret": "<client secret>",
     "scopes": ["openid", "email", "profile"]
   }
   ```

   With a custom authorization server (`https://<your org>.okta.com/oauth2/default`), add the `groups` claim to that
   server instead of the app.

Okta sends `email_verified`; an address Okta marks unverified is refused (`email_unverified`) for anyone not yet linked.

## When a sign-in fails

The admin's **Test sign-in** and the `Interaction.SignIn.Submit` audit rows carry the reason code. The common ones with
these IdPs:

| Reason | Usual cause |
|---|---|
| `email_missing` | Entra user without a mail address (map `preferred_username`, or email the NameID) |
| `domain_not_allowed` | The address is not on a verified domain of the organization |
| `subject_missing` | `attribute_mapping.id` is set and the IdP does not send that attribute |
| `verification_failed` (SAML) | Entity ID or ACS URL typed differently at the IdP, an old certificate, or a clock off by minutes; the server log has the detail |
| `exchange_failed` | OIDC client secret wrong or expired |
| Saving is refused: "Use your tenant's own issuer" | An Entra `common`, `organizations` or `consumers` issuer |
