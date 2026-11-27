/**
 * What the console and the setup wizard say about a SAML connection's service-provider key.
 * The server sends public data only: the certificate's fingerprint and expiry, never a key. Everything here is pure
 * text and state, so it is tested without a DOM (`samlSp.test.ts`).
 */
import { tr } from './i18n'
import { DEFAULT_PRODUCT_NAME, readInjected } from './branding'

/** The deployment's name: the service the identity provider is set up to trust (never the IdP itself). */
export function productName(): string {
  return readInjected().deployment?.productName ?? DEFAULT_PRODUCT_NAME
}

/**
 * How the caller changes the SP key, as the server decided it (`sp_key.change_as`): `owner` holds an owner seat (the
 * primary owner or a co-owner) and pays with an anchored passkey or authenticator proof; `platform_admin` acts by
 * the platform's power and pays with a console proof. `null`: may not change the key.
 */
export type SpKeyActor = 'owner' | 'platform_admin'

/** `sp_key` of the SSO answers and of the setup state (`saml_sp_key`). */
export interface SpKeyState {
  /** Sent to people who can see the SSO settings; absent from the setup portal's answer. */
  change_as?: SpKeyActor | null
  /** `ready`: an active key exists. `none`: there is none yet and `prepare` can make one. `unavailable`: this server has
   * no master key and cannot hold one. `unknown`: the state could not be read. */
  status: 'ready' | 'none' | 'unavailable' | 'unknown'
  certificate_sha256?: string
  certificate_expires_at?: string | null
  /** A published next key (a rotation in progress), when there is one. */
  next?: { certificate_sha256: string; certificate_expires_at?: string | null } | null
}

/** `ab12...` as `AB:12:...`, the way IdP consoles print a fingerprint. Empty for anything that is not 64 hex digits. */
export function fingerprintDisplay(hex: string | null | undefined): string {
  if (!hex || !/^[0-9a-fA-F]{64}$/.test(hex)) return ''
  return hex.toUpperCase().match(/.{2}/g)!.join(':')
}

/** The step-up purpose an SP key change is confirmed with, from the actor the server named. */
export function spKeyProofPurpose(actor: SpKeyActor): 'sso_sp_key_change' | 'console_org_sp_key_change' {
  return actor === 'platform_admin' ? 'console_org_sp_key_change' : 'sso_sp_key_change'
}

export type SpKeyPanel = 'ready' | 'prepare' | 'unavailable' | 'unknown'

/** Which panel the SAML tab shows for the key. A state the page has not loaded is `unknown`, never `prepare`. */
export function spKeyPanel(sp: SpKeyState | null | undefined): SpKeyPanel {
  switch (sp?.status) {
    case 'ready': return 'ready'
    case 'none': return 'prepare'
    case 'unavailable': return 'unavailable'
    default: return 'unknown'
  }
}

export const PREPARE_TITLE = 'Turn on signed requests and single logout'
export const PREPARE_TEXT =
  'This connection has no service-provider key yet. Preparing it makes a key and a certificate for this organization. '
  + 'Give the new metadata to your identity provider afterwards: it then can verify signed requests and encrypt assertions.'
export const UNAVAILABLE_TEXT =
  'This server cannot hold a signing key (it has no master key), so signed requests and encrypted assertions are not available. '
  + 'The connection works as before.'
export const ENCRYPTION_NOTE =
  `Encrypted assertions: ${productName()} decrypts AES-128 (CBC or GCM) with RSA-OAEP (SHA-1) only. `
  + 'In your identity provider sign the SAML response, and if you encrypt, choose AES-128.'

/** The reason shown beside the "Sign requests" switch. */
export function signRequestsNote(args: { on: boolean; idpAsked?: boolean; keyPanel: SpKeyPanel }): string {
  if (args.keyPanel !== 'ready') {
    return args.keyPanel === 'unavailable'
      ? 'Needs a service-provider key, which this server cannot hold.'
      : 'Needs a service-provider key. Prepare the connection first.'
  }
  if (args.on && args.idpAsked) return 'On because your identity provider asked for signed requests.'
  if (args.on) return 'Every sign-in request is signed with this connection\'s key. The IdP verifies it with the certificate in the metadata.'
  return 'Off. Turn it on if your identity provider requires signed requests.'
}

/** Plain words for a refused encryption. `algorithm` is the fixed name the server sends (`aes256-cbc`), never input. */
export function encryptionRefusalText(algorithm: string | null | undefined): string {
  // The setup portal shows these on a hosted page, so they come from the catalogues (lib/i18n.ts).
  const hint = tr('saml.rsa_oaep_hint', "Choose RSA-OAEP key transport in your identity provider.")
  switch (algorithm) {
    case 'aes256-cbc':
    case 'aes256-gcm':
      return tr('saml.aes256', "Your IdP encrypts with AES-256; {product} decrypts AES-128 only. Change the IdP's encryption algorithm or turn encryption off.", { product: productName() })
    case 'aes192-cbc':
    case 'aes192-gcm':
      return tr('saml.aes192', "Your IdP encrypts with AES-192; {product} decrypts AES-128 only. Change the IdP's encryption algorithm or turn encryption off.", { product: productName() })
    case 'tripledes-cbc':
      return tr('saml.tripledes', "Your IdP encrypts with Triple DES; {product} decrypts AES-128 only. Change the IdP's encryption algorithm or turn encryption off.", { product: productName() })
    case 'rsa-1_5':
      return `${tr('saml.rsa15', "Your IdP wraps the key with RSA 1.5, which {product} refuses.", { product: productName() })} ${hint}`
    case 'rsa-oaep-xmlenc11':
      return `${tr('saml.xmlenc11', "Your IdP uses the XML Encryption 1.1 form of RSA-OAEP, which {product} doesn't support.", { product: productName() })} ${hint}`
    case 'oaep-digest-not-sha1':
    case 'oaep-mgf-not-mgf1sha1':
      return tr('saml.oaep_sha256', "Your IdP uses RSA-OAEP with a SHA-256 digest; {product} supports RSA-OAEP with SHA-1 only. Change it in your identity provider or turn encryption off.", { product: productName() })
    case 'malformed-cipher-value':
      return tr('saml.malformed', "The encrypted assertion is incomplete or malformed. Check the encryption settings of your identity provider.")
    default:
      return tr('saml.unsupported', "Your IdP encrypts in a way {product} doesn't support. Use AES-128 with RSA-OAEP, or turn encryption off.", { product: productName() })
  }
}

/** The text for a failed test's reason code, or `null` when this module has none for it. */
export function testReasonText(reason: string | null | undefined, algorithm?: string | null): string | null {
  switch (reason) {
    case 'assertion_encryption_unsupported':
      return encryptionRefusalText(algorithm)
    case 'assertion_decrypt_failed':
      return tr('saml.decrypt_failed', "{product} could not decrypt the assertion. Check that your identity provider encrypts to the certificate in this connection's metadata, and import the metadata again if it changed.", { product: productName() })
    default:
      return null
  }
}

/** The file name for the downloaded SP metadata. */
export function metadataFileName(slug: string): string {
  return `lullaby-${slug.replace(/[^a-z0-9-]/gi, '-').toLowerCase()}-saml-metadata.xml`
}

/** The single-logout part of the SAML tab. */
export type SloState = 'needs_key' | 'idp_url_missing' | 'ready'

/**
 * What to say about single logout. Without an SP key there is no logout endpoint to give the IdP. With one, the IdP's
 * logout URL decides whether Lullaby can also answer the IdP: a verified logout request ends the sessions either way.
 */
export function sloState(panel: SpKeyPanel, idpSloUrl: string | null | undefined): SloState {
  if (panel !== 'ready') return 'needs_key'
  return idpSloUrl && idpSloUrl.trim() ? 'ready' : 'idp_url_missing'
}

export const SLO_NEEDS_KEY_TEXT = 'Single logout needs the service-provider key. Prepare the connection first.'
export const SLO_IDP_URL_MISSING_TEXT =
  `${productName()} ends sessions on a signed logout request but can't answer your identity provider, because its logout URL isn't set. Add it to the IdP metadata or to the manual settings.`
export const SLO_READY_TEXT =
  'Give your identity provider the single logout URL. When it signs a logout request, every session of that person for this organization ends. Access tokens already issued last until they expire.'

/** The steps an owner takes on the SP key (the dialog's four). */
export type SpKeyAction = 'rotate' | 'promote' | 'cancel' | 'revoke'

/**
 * The dialog words for each step. "SP key" is Lullaby's own key for this connection; "IdP key" is the key your identity
 * provider signs with, whose change is a different thing. The words keep them apart.
 */
export function spKeyDialog(action: SpKeyAction): { title: string; confirm: string; body: string; danger: boolean } {
  switch (action) {
    case 'rotate':
      return {
        title: 'Publish a new SP key?',
        confirm: 'Publish new key',
        danger: false,
        body: `${productName()} makes a second SP key and lists its certificate in the metadata beside the current one. Nothing changes for sign-ins yet. Give your identity provider the new certificate, then promote the new key.`,
      }
    case 'promote':
      return {
        title: 'Switch to the new SP key?',
        confirm: 'Switch to the new key',
        danger: false,
        body: 'The new SP key signs from now on. The old one stays for seven days, only to decrypt assertions your identity provider encrypted to it, and is then wiped. Do this after your identity provider has the new certificate.',
      }
    case 'cancel':
      return {
        title: 'Drop the new SP key?',
        confirm: 'Drop new key',
        danger: false,
        body: 'The unpromoted SP key is wiped and its certificate leaves the metadata. The current key is not touched.',
      }
    case 'revoke':
      return {
        title: 'Revoke the SP keys?',
        confirm: 'Revoke and make a new key',
        danger: true,
        body: 'Every SP key of this connection is wiped now, and a new one is made. Until your identity provider imports the new certificate from the metadata, signed requests and encrypted assertions stop working. Use this when a key may have been exposed. It does not change your identity provider\'s own key (the IdP key).',
      }
  }
}

/** The line under a key that is waiting to be promoted. */
export function nextKeyText(next: SpKeyState['next']): string | null {
  if (!next) return null
  const fp = fingerprintDisplay(next.certificate_sha256)
  return `A new SP key is published${fp ? ` (${fp.slice(0, 23)}...)` : ''}. Give your identity provider its certificate, then switch to it.`
}

/** The error text for a refused step, or `null` when the server's own message is the better one. */
export function spKeyErrorText(code: string | null | undefined): string | null {
  switch (code) {
    case 'next_key_exists': return 'A new key is already published. Switch to it or drop it first.'
    case 'no_next_key': return 'There is no new key to switch to or drop.'
    case 'retired_key_pending': return 'The previous key is still kept for seven days after a switch. Wait for it to be wiped, or revoke the keys.'
    case 'sp_key_missing': return 'This connection has no SP key yet. Prepare it first.'
    case 'secrets_master_key_required': return UNAVAILABLE_TEXT
    default: return null
  }
}
