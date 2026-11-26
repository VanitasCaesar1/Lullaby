/**
 * The browser half of passkeys: a thin wrapper over `navigator.credentials` that speaks to the app's own BFF routes
 * (`createPasskeyLoginRoutes`, `createSecurityRoutes`), which in turn call Lullaby's WebAuthn begin and finish
 * routes. Tokens never pass through here: sign-in ends with the server writing the session cookie.
 *
 * Browser-only code in a module that is safe to import on the server (nothing runs until a method is called).
 */
import { base64urlToBuffer, bytesToBase64url } from './base64url';

export type PasskeyErrorCode =
  /** This browser or context has no WebAuthn. */
  | 'unsupported'
  /** The person closed the prompt, or the browser gave nothing back. */
  | 'cancelled'
  /** This device already holds a passkey for the account. */
  | 'already_registered'
  /** The app's server refused (see `status`, `serverCode`, `message`). */
  | 'server'
  | 'failed';

export class PasskeyError extends Error {
  readonly code: PasskeyErrorCode;
  readonly status: number | undefined;
  /** The `code` of the server's `{ error, code }` answer, e.g. `step_up_required`. */
  readonly serverCode: string | undefined;
  /** With `step_up_required`: the purpose the server wants the proof minted for. */
  readonly purpose: string | undefined;

  constructor(code: PasskeyErrorCode, message: string, extra: { status?: number; serverCode?: string; purpose?: string } = {}) {
    super(message);
    this.name = 'PasskeyError';
    this.code = code;
    this.status = extra.status;
    this.serverCode = extra.serverCode;
    this.purpose = extra.purpose;
  }
}

export interface PasskeyClientOptions {
  /** Replaces `globalThis.fetch`. */
  fetch?: typeof globalThis.fetch;
  /** Where `createPasskeyLoginRoutes` is mounted (default `/api/auth/passkey`). */
  loginPath?: string;
  /** Where `createSecurityRoutes` is mounted (default `/api/auth/security`). */
  securityPath?: string;
}

type Obj = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const decodeId = (value: unknown): unknown => (typeof value === 'string' ? base64urlToBuffer(value) : value);

/** The server sends webauthn-rs's `{ publicKey: {...} }` wrapper with base64url fields; the browser wants buffers. */
export function decodeRequestOptions(challenge: unknown): PublicKeyCredentialRequestOptions {
  const source = challenge as Obj;
  const options: Obj = { ...(source?.publicKey ?? source) };
  options.challenge = decodeId(options.challenge);
  if (Array.isArray(options.allowCredentials)) {
    options.allowCredentials = options.allowCredentials.map((c: Obj) => ({ ...c, id: decodeId(c.id) }));
  }
  return options as PublicKeyCredentialRequestOptions;
}

export function decodeCreationOptions(challenge: unknown): PublicKeyCredentialCreationOptions {
  const source = challenge as Obj;
  const options: Obj = { ...(source?.publicKey ?? source) };
  options.challenge = decodeId(options.challenge);
  if (options.user) options.user = { ...options.user, id: decodeId(options.user.id) };
  if (Array.isArray(options.excludeCredentials)) {
    options.excludeCredentials = options.excludeCredentials.map((c: Obj) => ({ ...c, id: decodeId(c.id) }));
  }
  return options as PublicKeyCredentialCreationOptions;
}

/** A credential as the server wants it: the browser's own `toJSON` when there is one, else encoded by hand. */
export function serializeCredential(credential: PublicKeyCredential): unknown {
  const withJson = credential as PublicKeyCredential & { toJSON?: () => unknown };
  if (typeof withJson.toJSON === 'function') return withJson.toJSON();
  const response = credential.response as AuthenticatorAssertionResponse & AuthenticatorAttestationResponse;
  const common = { id: credential.id, rawId: bytesToBase64url(credential.rawId), type: credential.type };
  if ('authenticatorData' in response && response.authenticatorData) {
    return {
      ...common,
      response: {
        authenticatorData: bytesToBase64url(response.authenticatorData),
        clientDataJSON: bytesToBase64url(response.clientDataJSON),
        signature: bytesToBase64url(response.signature),
        ...(response.userHandle ? { userHandle: bytesToBase64url(response.userHandle) } : {}),
      },
    };
  }
  return {
    ...common,
    response: {
      attestationObject: bytesToBase64url(response.attestationObject),
      clientDataJSON: bytesToBase64url(response.clientDataJSON),
    },
  };
}

export interface PasskeyClient {
  isSupported: () => boolean;
  /**
   * Sign in with a passkey. Resolves with the server's answer: `{ ok: true }` (the cookie is set) or the next step:
   * `requires_mfa` (then `completeMfa`) or `password_change_required` (then `completePasswordChange`). The tokens of
   * those steps stay on the server, in an httpOnly cookie; the page never holds them.
   */
  signIn: (options?: { identifier?: string }) => Promise<Record<string, unknown>>;
  /** The authenticator or backup code a sign-in asked for (`POST <loginPath>/mfa`). Resolves like `signIn`. */
  completeMfa: (options: { code: string; method?: 'totp' | 'backup'; trustDevice?: boolean }) => Promise<Record<string, unknown>>;
  /** The new password a sign-in asked for (`POST <loginPath>/password-change`). Resolves `{ ok: true, requires_sign_in: true }`: sign in again. */
  completePasswordChange: (options: { newPassword: string }) => Promise<Record<string, unknown>>;
  /** Add a passkey to the signed-in account. Pass the step-up proof when the account already has a factor. */
  register: (options: { name: string; stepUpProof?: string }) => Promise<Record<string, unknown>>;
  /** Prove it is you with a passkey, for one purpose; resolves with the proof to send as `X-Lullaby-Step-Up`. */
  stepUp: (options: { purpose: string }) => Promise<{ proof: string; expires_in: number; purpose: string }>;
}

export function createPasskeyClient(options: PasskeyClientOptions = {}): PasskeyClient {
  const loginPath = (options.loginPath ?? '/api/auth/passkey').replace(/\/+$/, '');
  const securityPath = (options.securityPath ?? '/api/auth/security').replace(/\/+$/, '');
  const send: typeof globalThis.fetch = (input, init) => (options.fetch ?? globalThis.fetch)(input, init);

  async function post<T>(url: string, body: unknown, headers: Record<string, string> = {}): Promise<T> {
    let response: Response;
    try {
      response = await send(url, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json', ...headers },
        body: JSON.stringify(body),
      });
    } catch {
      throw new PasskeyError('failed', 'We could not reach the server. Check your connection and try again.');
    }
    const data = (await response.json().catch(() => ({}))) as Obj;
    if (!response.ok) {
      throw new PasskeyError('server', typeof data.error === 'string' ? data.error : 'That did not work. Please try again.', {
        status: response.status,
        serverCode: typeof data.code === 'string' ? data.code : undefined,
        purpose: typeof data.purpose === 'string' ? data.purpose : undefined,
      });
    }
    return data as T;
  }

  const isSupported = (): boolean => typeof PublicKeyCredential !== 'undefined' && typeof navigator !== 'undefined' && !!navigator.credentials;
  const requireSupport = (): void => {
    if (!isSupported()) throw new PasskeyError('unsupported', 'This browser does not support passkeys.');
  };

  /** Runs a `navigator.credentials` call and turns the browser's refusals into a `PasskeyError`. */
  async function browserCall(run: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
    let credential: Credential | null;
    try {
      credential = await run();
    } catch (error) {
      const name = (error as { name?: string })?.name;
      if (name === 'NotAllowedError' || name === 'AbortError') throw new PasskeyError('cancelled', 'The passkey prompt was closed.');
      if (name === 'InvalidStateError') throw new PasskeyError('already_registered', 'This device already has a passkey for your account.');
      throw new PasskeyError('failed', 'The passkey could not be used on this device.');
    }
    if (!credential) throw new PasskeyError('cancelled', 'The passkey prompt was closed.');
    return credential as PublicKeyCredential;
  }

  const get = (challenge: unknown): Promise<PublicKeyCredential> =>
    browserCall(() => navigator.credentials.get({ publicKey: decodeRequestOptions(challenge) }));

  return {
    isSupported,
    async signIn(opts = {}) {
      requireSupport();
      const start = await post<{ session_id: string; challenge: unknown }>(`${loginPath}/start`, opts.identifier ? { identifier: opts.identifier } : {});
      const credential = await get(start.challenge);
      return post<Record<string, unknown>>(`${loginPath}/finish`, { session_id: start.session_id, credential: serializeCredential(credential) });
    },
    completeMfa: ({ code, method, trustDevice }) =>
      post<Record<string, unknown>>(`${loginPath}/mfa`, { code, ...(method ? { method } : {}), ...(trustDevice ? { trust_device: true } : {}) }),
    completePasswordChange: ({ newPassword }) => post<Record<string, unknown>>(`${loginPath}/password-change`, { new_password: newPassword }),
    async register({ name, stepUpProof }) {
      requireSupport();
      const start = await post<{ session_id: string; challenge: unknown }>(
        `${securityPath}/passkeys/register/start`,
        {},
        stepUpProof ? { 'x-lullaby-step-up': stepUpProof } : {},
      );
      const credential = await browserCall(() => navigator.credentials.create({ publicKey: decodeCreationOptions(start.challenge) }));
      return post<Record<string, unknown>>(`${securityPath}/passkeys/register/finish`, {
        session_id: start.session_id,
        name,
        credential: serializeCredential(credential),
      });
    },
    async stepUp({ purpose }) {
      requireSupport();
      const start = await post<{ challenge_id: string; challenge: unknown }>(`${securityPath}/step-up/passkey/start`, {});
      const credential = await get(start.challenge);
      return post(`${securityPath}/step-up`, {
        purpose,
        method: 'passkey',
        challenge_id: start.challenge_id,
        credential: serializeCredential(credential),
      });
    },
  };
}
