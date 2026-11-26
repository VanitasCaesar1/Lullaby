# SAML in Lullaby

What the SAML service provider does today, how its parts fit, and which test covers which promise. Design:
`docs/designs/enterprise-sso-phase-c.md` (rev 2, approved for build 31 Oct 2026); the earlier phases are
`enterprise-sso-scim.md` (A, B). `docs/SAML_SIGNATURE_VALIDATION.md` is superseded by this file.

**Status of the claims here.** Everything below is source that is built and covered by tests of a SAML IdP the tests
make themselves (`samael`'s IdP helpers, OpenSSL, hand-built XML). **One live IdP has been checked: Keycloak 26.4.7, on DEV
only, 3 Nov 2026** (see "Live test 3 Nov 2026" in `docs/SCIM.md`; SP-initiated sign-in, signed requests, encrypted
assertions, both logout bindings and SP certificate rotation passed with the settings below). **No live Entra, Okta, ADFS or
Shibboleth tenant has been checked** (design Q10): conformance with them is *planned*, not claimed. Vendor behaviour below
is marked *unverified*.

## What exists

| Part | Where |
|---|---|
| Wrapper over `samael` (verification, metadata, signed redirects) | `crates/auth/src/saml.rs` |
| Encrypted-assertion policy (scan before samael decrypts) | `crates/auth/src/saml_encryption.rs` |
| Logout request verification and the logout response | `crates/auth/src/saml_slo.rs` |
| SP keys: generation, trust rule, per-organization cache | `crates/auth/src/saml_keys.rs` |
| SP key store, epoch and notify | `crates/storage/src/saml_sp_keys.rs`, migration 088 |
| IdP sessions for logout | `crates/storage/src/sso_idp_sessions.rs`, migration 089 |
| Handlers | `crates/api/src/handlers/sso_saml.rs` (configure, metadata, prepare, ACS), `sso_slo.rs`, `sso_sp_key.rs` |
| Console and wizard | `web/src/components/dashboard/SamlSettings.tsx`, `web/src/lib/samlSp.ts`, `web/src/pages/OrgSetup.tsx` |

Migration numbers are those at build time (088, 089); renumber on rebase if another lane took them.

## The SP key

One RSA-3072 key and one self-signed certificate (`CN=Lullaby SAML SP <slug>`, five years) per organization, created
the first time an owner, an admin or a setup link saves a SAML draft or presses **Prepare**
(`POST /organizations/:org_id/sso/saml/prepare`, `POST /setup/sso/saml/prepare`). Never by an anonymous request: the
public metadata only reads. There is no backfill at deploy: a connection that exists today gets a key when an owner
presses "Turn on signed requests and single logout" (Q4).

* **At rest** a `v1.` SecretBox blob of the PKCS#8 PEM under `SECRETS_MASTER_KEYS`, associated data
  `saml_sp_key:<org>:<id>`. A row is used only if it opens under its own org and row **and** the certificate's public key
  is the key's (`SpKey::open`): someone who can write the table cannot publish a certificate for a key Lullaby does not hold.
  Master-key rotation reseals it (`rotate_saml_sp_keys`) and never seals a plaintext value.
* **No master key, no key.** `ensure_active` answers `Unavailable` and writes nothing; a save stores the connection
  without a key, `prepare` answers `409 secrets_master_key_required`.
* **Never returned or logged.** Console answers carry the SHA-256 fingerprint and the expiry only.
* **Cache.** Opened keys are cached per organization; every change takes the advisory lock, bumps
  `saml_sp_key_epoch` and `pg_notify`s, and each instance's `LISTEN` task (and a 10-second epoch poll) empties its cache.

States: `active` (signs, decrypts, published), `next` (published, decrypts), `retired` (decrypts for seven days, then
wiped), `revoked` (wiped). One of each of the first three per organization (partial unique indexes).

**Life cycle** (owner with an anchored `sso_sp_key_change` proof, or a platform admin by power with
`console_org_sp_key_change`; bound sessions refused; no setup-link route): `POST .../sso/saml/sp-key/rotate` publishes a
next key, `.../promote` makes it active and retires the old for seven days (`409 retired_key_pending` while one is held),
`DELETE .../sp-key/next` drops it, `.../revoke` wipes every key and makes a new active one in one transaction. Rotate and revoke check the caller's proof (read, not spent) before they
generate the RSA-3072 key, so a call with no spendable proof makes none (`403 step_up_required`), and an organization may
make five keys an hour (`429 sp_key_rate_limited`, counted after the proof check); the key is still generated before the
transaction that spends the proof. Every step also answers its `409` (`sp_key_missing`, `next_key_exists`, `no_next_key`,
`retired_key_pending`) from the keys as they are before the proof is spent, so a refused step leaves a platform admin's
console proof unspent; storage re-checks under its lock. Rotate,
promote and revoke raise `Security.Alert` to the owners with fixed text. The daily task wipes retired keys past their week
(`wipe_sp_keys`, every organization, live connection or not). The `sp_key` of `GET /organizations/:id/sso` and of every
step's answer carries `change_as`: `owner` (any owner seat, co-owners included: an anchored proof), `platform_admin` (a
console proof) or `null` (an admin, who may see the key but not change it). The console picks its proof from it, never
from who `owner_id` is. Owners are mailed when the active or next certificate is
30, 14, 7 and 1 days from expiry and once after (`notify_sp`).

## SP metadata

`GET /sso/saml/:org_slug/metadata` (public): entity id, ACS, name-id format, and for an organization with a key one
`KeyDescriptor use="signing"` and one `use="encryption"` per published certificate (active, next; never retired), the
encryption methods exactly `aes128-gcm`, `aes128-cbc` and `rsa-oaep-mgf1p`; `AuthnRequestsSigned="true"` only for a signing
connection; both `SingleLogoutService` bindings only with a key and a SAML connection (live or draft);
`WantAssertionsSigned` is **not** written (samael writes `true`; the SP accepts a signed Response around an unsigned
assertion, and for an encrypted assertion only the Response signature can be checked).

## Signed AuthnRequests

HTTP-Redirect binding, RSA-SHA256. `saml::redirect_binding_url` signs exactly `SAMLRequest[&RelayState]&SigAlg` with
OpenSSL and keeps the IdP URL's own query outside the signed octets (samael's `signed_redirect` signs it, which an IdP
verifying per the binding cannot reproduce: pinned by the C0 spike). `login_hint` is appended after the signature.
`sign_requests`: an explicit value wins; else a metadata-sourced setup follows the IdP's `WantAuthnRequestsSigned` when a key
exists (with a note); else the previous value. A refresh with no explicit value turns it on again if the IdP's metadata still
asks.

**Turning it on is not live until an owner approves it** (live test, 3 Nov 2026; read from `sso_draft.rs`, `sso_approval.rs`).
Every write of the SAML settings, `sign_requests` included, is saved as the organization's **draft** (`POST
/organizations/:org_id/sso/saml`, and the metadata refresh); the live connection is unchanged. It goes live only by

1. `POST .../sso/draft/submit` (an owner, an admin, or a platform admin with the console proof), which freezes the draft and
   mails the owners what it changes, and then
2. `POST .../sso/draft/approve` by an **owner** (or a platform admin) with a fresh `sso_config_approve` proof from a passkey or
   the authenticator app (TOTP) that is anchored for the organization, spent in the transaction that publishes the draft. A
   code to a phone or inbox, or an IdP re-authentication, is not accepted. While single sign-on is enforced the draft must also
   have a verified test sign-in of its own version (`409 draft_not_tested`).

The `change_class: "immediate"` that a draft shows for "only `sign_requests` off to on" (also after a metadata refresh, which
moves `metadata_fetched_at`: that field is ignored when classifying) is a **label only**: it says the change asks the IdP for
less trust, not more. It does not skip submit or approval, and nothing in the console reads it. Turning signing **off** is
classed `approval` and takes the same two steps.

## Encrypted assertions

A Response whose assertion is encrypted must itself be signed: samael checks the Response signature **before** it
decrypts and never verifies a signature inside the decrypted assertion. `saml_encryption::scan_encryption` (a `quick-xml`
pass, DOCTYPE refused) decides before samael sees ciphertext:

| Refused with a name | Why |
|---|---|
| `rsa-1_5`, `rsa-oaep-xmlenc11`, unknown key transport | PKCS#1 v1.5 is the Bleichenbacher oracle; xmlenc11 names a digest and MGF samael ignores |
| `oaep-digest-not-sha1`, `oaep-mgf-not-mgf1sha1` | samael's OAEP is SHA-1 whatever the document says |
| `aes192-*`, `aes256-*`, `tripledes-cbc`, unknown cipher | samael 0.0.22 decrypts AES-128 CBC and GCM only |
| `malformed-cipher-value` | empty, not base64, CBC not a multiple of 16 (or under 32), GCM under 28: samael **panics** on a short GCM value |
| more than one assertion or key | |

Keys are tried active, next, retired; only `CryptoProviderError` and `FailedToDecryptAssertion` move on, a signature
failure ends it; when none works the result is `assertion_decrypt_failed`. A panic in the verification task is a refusal
(`verify_blocking`), never a 500. The browser always gets the same public code; the audit reason and the admin's test result
say `assertion_encryption_unsupported` or `assertion_decrypt_failed`.

**What a refusal records** (3 Nov 2026). The `Interaction.SignIn.Submit` row of an `assertion_encryption_unsupported` refusal
carries `metadata.encryption`: `refused` (the fixed name above, the first check that failed) and the identifiers the assertion
asked for, `key_transport`, `key_digest`, `key_mgf` (when written) and `data_encryption`, each the algorithm URI (for example
`http://www.w3.org/2009/xmlenc11#aes256-gcm`). The admin's test result has the same object as `result.encryption`, beside
`result.encryption_algorithm` (the name). Only identifiers: no key material, no ciphertext. The scan runs **before** the
Response signature is checked, so an identifier is anyone's input: one that is not a plain URI (`http://`, `https://` or
`urn:` followed by letters, digits and `: / . _ # -`, 120 characters at most) is stored as `unrecognised`.

### What an IdP must be set to

Lullaby accepts exactly one combination family: key transport **RSA-OAEP with the MGF1P identifier and SHA-1** (`rsa-oaep-mgf1p`
with a SHA-1 `DigestMethod`, or none written), and data cipher **AES-128-GCM** or AES-128-CBC. Live check against Keycloak 26.4.7:

| Keycloak setting | Algorithms on the wire | Lullaby |
|---|---|---|
| Encryption algorithm `aes128-gcm`, key algorithm `rsa-oaep-mgf1p`, digest `sha1` | `xmlenc11#aes128-gcm`, `xmlenc#rsa-oaep-mgf1p`, SHA-1 | **works** (signed in) |
| 26.4 default: `aes256-gcm`, key algorithm `rsa-oaep` | `xmlenc11#aes256-gcm`, `xmlenc11#rsa-oaep` | refused: `rsa-oaep-xmlenc11` (by the order of the checks the key transport is named first; the AES-256 data cipher is refused too) |
| `aes128-gcm`, `rsa-oaep-mgf1p`, Keycloak's default digest `sha256` | `xmlenc#sha256` digest | refused: `oaep-digest-not-sha1` |

So an administrator must change **both** the key algorithm to `rsa-oaep-mgf1p` and the digest to `sha1`, and the encryption
algorithm to `aes128-gcm`. A refusal shows the name of the first failing check; the `metadata.encryption` object above lists
everything the assertion asked for, so one look at the row says what to change.

**Why SHA-256 OAEP and AES-256-GCM are not accepted** (decision, 3 Nov 2026). Both would be better cryptography, and accepting
them was considered. samael 0.0.22 (`src/crypto/xmlsec/mod.rs`) cannot do either: `decrypt_assertion_key_info` calls OpenSSL
`PKCS1_OAEP` padding, which is SHA-1 with MGF1-SHA-1, and ignores the `DigestMethod` and `MGF` elements; `decrypt_assertion_value_info`
knows only `aes128-cbc` and `aes128-gcm` and returns `EncryptedAssertionValueMethodUnsupported` for anything else. Letting the
identifiers through anyway would have samael unwrap the key with the wrong digest and fail opaquely, which is what the scan exists
to prevent. The only way to accept them is Lullaby code that unwraps the
key and decrypts the data itself, which `docs/RUST_RULES.md` rule 6 forbids (parent Alternative J); the route is a samael release
that supports them (none newer than 0.0.22 on 1 Nov 2026) or a different SAML stack, each its own decision. Until then
RSA 1.5 stays refused, and nothing new is accepted: no other key transport, no AES-192/256, no 3DES, no new CBC mode. The accepted set is not weak in
practice: OAEP's SHA-1 does not weaken it (OAEP security rests on the MGF and the padding, not on collision resistance),
AES-128-GCM is authenticated, the existing AES-128-CBC acceptance is safe only because the Response signature is verified before
any decryption (an unsigned Response with an encrypted assertion is refused), and the SP key never leaves the server.

## Single logout (IdP-initiated only)

`GET` and `POST /sso/saml/:org_slug/slo`, public, in the `sso` rate tier plus its own `sso_slo_org` budget (300 a minute per
organization; it never touches `sso_org`). Active only for an organization with a live SAML connection **and** an active
SP key, and only while `ENTERPRISE_SSO_ENABLED` is on. Order: verify (Redirect: the IdP's RSA-SHA256/384/512 signature over
the raw octets in the binding's order, any parameter order, no repeats; POST: xmlsec reduce with the response algorithms),
semantics (issuer, destination, freshness 5 minutes, id charset), **then** claim the request id in the cache for ten
minutes (a cache that cannot be reached refuses), then end every session of the person bound to this organization and
delete the IdP-session rows, in one transaction. `SessionIndex` is read and ignored (Q3). Every refusal, replay, unknown
organization and no-effect case is the same neutral `200` page; a person Lullaby has no row for is answered like a known one.
A verified request gets a `303` with a signed `LogoutResponse` to the stored IdP logout URL (validated again at use);
with no usable URL the sessions still end and the page is neutral (Q5). Access tokens already issued last until they expire.

`sso_idp_sessions` holds `(organization, user, keyed hash of the NameID)` with its own expiry (90 days plus one) and **no
foreign key to `sessions`**: the hosted session is deleted after a day while the app sessions made from it live 90 days.
A first-link sign-in records its row after the proof (the hash rides in the pending row). Rotating or losing
`PROTECTION_KEY` orphans every row: a logout then ends nothing for older sessions and logs `sso_slo_no_identity`.
SP-initiated logout (Lullaby sign-out ends the IdP session) is **not built** (Q1, waits for Wave 5).

## Rollout and rollback

Additive: no flag, no backfill. A server without `SECRETS_MASTER_KEYS` keeps every earlier behaviour. Before redeploying
a build older than the signed-request commit, switch signing off wherever it is on (the older build refuses it):

```sql
UPDATE organizations SET sso_config = jsonb_set(sso_config, '{sign_requests}', 'false')
 WHERE sso_config->>'type' = 'saml' AND (sso_config->>'sign_requests')::boolean;
UPDATE sso_config_drafts SET config = jsonb_set(config, '{sign_requests}', 'false')
 WHERE config->>'type' = 'saml' AND (config->>'sign_requests')::boolean;
```

Tables `saml_sp_keys`, `saml_sp_key_epoch` and `sso_idp_sessions` can be dropped after the code is rolled back (notes in
migrations 088 and 089). **Do not deploy the keys to production without the life cycle** (revoke exists since C9; before it a
compromised key could only be wiped by SQL).

## Which test covers which promise

| Promise | Test |
|---|---|
| samael behaves as the design assumes | `crates/auth/src/saml_spike_tests.rs` (14) |
| Key store: one active under concurrency, sealed blobs only, AAD, rotation reseal, cascade, epoch | `crates/storage/tests/saml_sp_keys.rs` |
| Trust rule, no key without a master key, cross-instance cache | `saml_keys.rs` tests, `crates/api/src/saml_keys_tests.rs` |
| Metadata content, prepare, keyless save, logout URL validation | `saml.rs` tests, `sso_saml_tests/sp_keys.rs`, `link.rs` |
| Signed request verifies, query outside the octets, IdP wish, draft class | `saml.rs` tests, `sso_saml_tests/signed.rs`, `sso_draft.rs` tests |
| Encrypted assertions and every refusal | `saml_encryption_tests.rs`, `sso_saml_tests/encrypted.rs` |
| Logout verification and the response | `crates/auth/src/saml_slo_tests.rs` (17) |
| Logout effect, neutrality, replay, limits, erasure, retention | `sso_saml_tests/slo.rs`, `crates/storage/tests/sso_idp_sessions.rs` |
| Key life cycle, proofs, alerts, wipe | `sso_saml_tests/sp_key_life.rs`, storage life-cycle tests |
| SP certificate notices | `sso_cert_notice_tests.rs` |
| Console panels and wording | `web/src/lib/samlSp.test.ts`, `SamlSettings.test.tsx` |

## Not covered

No live Entra, Okta, ADFS or Shibboleth (Keycloak was checked on 3 Nov 2026, above): signed-request acceptance by ADFS, whether an IdP
rejects the extra `login_hint` on a signed redirect, which SLO binding and signing each IdP uses, and whether each
offers AES-128 and signs the Response when encrypting are all *unverified*. The SAML tab and wizard panels were not
looked at in a browser (the screenshot harness has no SSO mock). SP-initiated logout and AES-256 are not built.
