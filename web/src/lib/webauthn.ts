/**
 * Shared WebAuthn utilities for passkey login, MFA, and auto-enrollment.
 * Used by UniversalLogin.
 */

// ── Base64url ↔ ArrayBuffer ─────────────────────────────────────────

export function bufToBase64url(buf: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '')
}

export function base64urlToBuf(b64: string): ArrayBuffer {
  const base64 = b64.replace(/-/g, '+').replace(/_/g, '/')
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes.buffer
}

// ── Parse server challenge ──────────────────────────────────────────

export function parsePublicKeyOptions(options: any): PublicKeyCredentialRequestOptions {
  // The server sends webauthn-rs's `{ publicKey: {...} }` wrapper; accept the bare options too.
  const parsed = { ...(options?.publicKey ?? options) }
  if (typeof parsed.challenge === 'string') {
    parsed.challenge = base64urlToBuf(parsed.challenge)
  }
  if (parsed.allowCredentials) {
    parsed.allowCredentials = parsed.allowCredentials.map((c: any) => ({
      ...c,
      id: typeof c.id === 'string' ? base64urlToBuf(c.id) : c.id,
    }))
  }
  return parsed
}

export function parsePublicKeyCreationOptions(options: any): PublicKeyCredentialCreationOptions {
  // The server sends webauthn-rs's `{ publicKey: {...} }` wrapper; accept the bare options too.
  const parsed = { ...(options?.publicKey ?? options) }
  parsed.challenge = typeof parsed.challenge === 'string'
    ? base64urlToBuf(parsed.challenge) : parsed.challenge
  parsed.user.id = typeof parsed.user.id === 'string'
    ? base64urlToBuf(parsed.user.id) : parsed.user.id
  if (parsed.excludeCredentials) {
    parsed.excludeCredentials = parsed.excludeCredentials.map((c: any) => ({
      ...c,
      id: typeof c.id === 'string' ? base64urlToBuf(c.id) : c.id,
    }))
  }
  return parsed
}

// ── Format credential for server ────────────────────────────────────

export function formatAssertionForServer(credential: PublicKeyCredential) {
  const response = credential.response as AuthenticatorAssertionResponse
  return {
    id: credential.id,
    rawId: bufToBase64url(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: bufToBase64url(response.authenticatorData),
      clientDataJSON: bufToBase64url(response.clientDataJSON),
      signature: bufToBase64url(response.signature),
      userHandle: response.userHandle ? bufToBase64url(response.userHandle) : undefined,
    },
  }
}

export function formatAttestationForServer(credential: PublicKeyCredential) {
  const response = credential.response as AuthenticatorAttestationResponse
  return {
    id: credential.id,
    rawId: bufToBase64url(credential.rawId),
    type: credential.type,
    response: {
      attestationObject: bufToBase64url(response.attestationObject),
      clientDataJSON: bufToBase64url(response.clientDataJSON),
    },
  }
}

// ── Conditional Mediation (passkey autofill) ────────────────────────

/** Browser JSON helpers (newer Chromium, Safari, Firefox). Not in every TS lib typing. */
type PublicKeyJsonStatics = {
  parseRequestOptionsFromJSON?: (json: unknown) => PublicKeyCredentialRequestOptions
}
type PublicKeyJsonInstance = { toJSON?: () => unknown }

/** What the page can answer after a passkey: the authenticator-code step an adaptive rule may ask for. */
export const PASSKEY_SIGN_IN_SUPPORTS = ['mfa']

/**
 * Starts passkey autofill for the identifier field. Posts `{}` (no identifier:
 * discoverable credentials only) and resolves silently when unsupported or failed.
 *
 * Pass `abort` to own the controller: the caller can cancel while the start call
 * is still in flight. Without it, a controller is created here and returned
 * (returned only after the credential attempt ends).
 */
export async function startConditionalMediation(
  apiPost: <T>(path: string, body: unknown) => Promise<T>,
  onSuccess: (sessionId: string, credential: PublicKeyCredential) => Promise<void>,
  abort: AbortController = new AbortController(),
): Promise<AbortController | undefined> {
  try {
    if (typeof window === 'undefined' || !window.PublicKeyCredential) return
    const available = await PublicKeyCredential.isConditionalMediationAvailable?.()
    if (!available || abort.signal.aborted) return

    // Discoverable-credential challenge: body is empty, allowCredentials is empty.
    const beginRes = await apiPost<{ challenge: any; session_id: string }>(
      '/login/passkey/start', { supports: PASSKEY_SIGN_IN_SUPPORTS }
    ).catch(() => null)
    if (!beginRes || abort.signal.aborted) return

    const statics = PublicKeyCredential as unknown as PublicKeyJsonStatics
    const publicKeyOptions = statics.parseRequestOptionsFromJSON
      ? statics.parseRequestOptionsFromJSON(beginRes.challenge)
      : parsePublicKeyOptions(beginRes.challenge)

    const credential = await navigator.credentials.get({
      mediation: 'conditional' as CredentialMediationRequirement,
      signal: abort.signal,
      publicKey: { ...publicKeyOptions, userVerification: 'required', timeout: 300000 },
    }) as PublicKeyCredential | null

    if (credential) {
      await onSuccess(beginRes.session_id, credential)
    }

    return abort
  } catch {
    // User dismissed, aborted (switched to OTP/password) or no passkeys — continue with normal flow
    return undefined
  }
}

/**
 * Serializes an assertion for /login/passkey/finish: the browser's toJSON when
 * present, otherwise the manual encoder.
 */
export function serializeAssertionForServer(credential: PublicKeyCredential) {
  const json = credential as PublicKeyCredential & PublicKeyJsonInstance
  return typeof json.toJSON === 'function' ? json.toJSON() : formatAssertionForServer(credential)
}

// ── Silent Passkey Auto-Enrollment ──────────────────────────────────

export async function silentPasskeyEnrollment(
  accessToken: string,
  loginMethod: 'password' | 'otp',
): Promise<void> {
  try {
    if (!window.PublicKeyCredential) return
    const available = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
    if (!available) return

    // Check if user already has passkeys
    const checkRes = await fetch('/2fa/passkeys', {
      headers: { Authorization: `Bearer ${accessToken}` },
    })
    if (!checkRes.ok) return
    const { passkeys } = await checkRes.json()
    if (passkeys && passkeys.length > 0) return

    // Get registration challenge
    const startRes = await fetch('/2fa/passkey/register/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${accessToken}` },
    })
    if (!startRes.ok) return
    const { challenge, session_id } = await startRes.json()

    const publicKey = parsePublicKeyCreationOptions(challenge)

    // Tier 1 (password): Try conditional create (truly silent)
    // Tier 2 (OTP): Modal create (shows biometric dialog)
    let credential: PublicKeyCredential | null = null

    if (loginMethod === 'password') {
      const capabilities = await (PublicKeyCredential as any).getClientCapabilities?.()
      if (capabilities?.conditionalCreate) {
        credential = await navigator.credentials.create({
          publicKey,
          mediation: 'conditional' as CredentialMediationRequirement,
        } as any) as PublicKeyCredential | null
      } else {
        credential = await navigator.credentials.create({ publicKey }) as PublicKeyCredential | null
      }
    } else {
      credential = await navigator.credentials.create({ publicKey }) as PublicKeyCredential | null
    }

    if (!credential) return

    // Complete registration
    await fetch('/2fa/passkey/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${accessToken}` },
      body: JSON.stringify({
        session_id,
        name: `${navigator.platform} — ${new Date().toLocaleDateString()}`,
        credential: formatAttestationForServer(credential),
      }),
    })
  } catch {
    // Silently fail — best-effort enrollment
  }
}
