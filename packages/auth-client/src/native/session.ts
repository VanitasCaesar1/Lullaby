import { createClient, createConfig } from '../generated/client';
import type { Client } from '../generated/client';
import { oauthRevoke, oauthToken, refresh as refreshCall, revoke as revokeCall, token as tokenCall } from '../generated/sdk.gen';
import { typeErrors } from '../client';
import { AuthApiError, errorFromResponse } from '../errors';
import { singleFlight } from '../refresh';
import { CLIENT_HEADER, CLIENT_VERSION } from '../version';
import type { NativeTokens, TokenStore } from './storage';

/**
 * A refresh that did not happen and proves nothing about the session: an outage, a rate limit, a proxy page, a
 * network failure, a timeout. The stored session is kept; try again later, do not sign the person out.
 */
export class SessionRefreshUnavailableError extends Error {
  readonly code = 'session_refresh_unavailable';
  /** The refresh answer's status; 0 for a network failure or timeout. */
  readonly status: number;
  /** Whether trying again soon could work. */
  readonly retryable: boolean;
  readonly retryAfterSeconds: number | undefined;

  constructor(init: { status: number; retryable?: boolean; retryAfterSeconds?: number; message?: string; cause?: unknown }) {
    super(init.message ?? 'Treato could not be reached to renew the session.', init.cause === undefined ? undefined : { cause: init.cause });
    this.name = 'SessionRefreshUnavailableError';
    this.status = init.status;
    this.retryable = init.retryable ?? true;
    this.retryAfterSeconds = init.retryAfterSeconds;
  }
}

export interface NativeAuthOptions {
  /** Where Treato ID is, with no trailing slash. */
  baseUrl: string;
  /** Where the session lives: `createSecureTokenStore({ secureStore: SecureStore })`, or your own over the app's storage. */
  store: TokenStore;
  /** The app's OAuth client (`treato-mobile`, `treato-health`): sent with the public-client revoke. */
  clientId?: string;
  /** Called after a refresh Treato ID refused (the session is over, the tokens are already cleared). */
  onSessionExpired?: (error: AuthApiError) => void;
  /** Extra headers on every request this client sends to Treato ID, e.g. `X-Device-ID` and `X-Device-Name`. */
  headers?: () => Record<string, string> | Promise<Record<string, string>>;
  /** Send `X-Treato-Client: <version>` (default `true`). */
  clientHeader?: boolean;
  /** Replaces `globalThis.fetch` (the apps' native transport). */
  fetch?: typeof globalThis.fetch;
  /** Refresh before using an access token that ends within this many ms (default 120 000). Needs `expiresAt`. */
  refreshSkewMs?: number;
  /** Give up on a refresh after this many ms and treat it as unavailable (default 15 000). */
  refreshTimeoutMs?: number;
  /** Give up on the revoke at sign-out after this many ms (default 4 000). */
  revokeTimeoutMs?: number;
  /** `'token'` (default): `POST /token/revoke` (RFC 7009). `'oauth'`: `POST /oauth/revoke`, treato-health's public-client one. Needs `clientId`. */
  revokeEndpoint?: 'token' | 'oauth';
  /**
   * Which refresh the app's client uses.
   * - `'refresh'` (default): `POST /refresh` with a JSON body (no `client_id`).
   * - `'token'`: `POST /token` as a form (`grant_type=refresh_token`, `client_id`, `refresh_token`), no `Idempotency-Key`.
   *   **treato-m-new's** (`treato-mobile`), exactly what the app sends today. Treato ID decides from the request's
   *   `client_id` whether to rotate: for `treato-mobile` it keeps the refresh token (an Extended session) and the answer
   *   has no `refresh_token`, so the one held is kept; an answer that carries one has it stored. A repeated refresh is
   *   harmless. Needs `clientId`.
   * - `'oauth'`: `POST /oauth/token` as a form (`grant_type=refresh_token`, `client_id`) with an `Idempotency-Key`.
   *   treato-health (`treato-health`): every refresh rotates the token once; the key is written to the store before the
   *   request and reused for one retry after a network error and for the next refresh if that fails too, so Treato ID
   *   gives back the successor it already minted instead of revoking the family as a replay. The answer's
   *   `refresh_absolute_expires_at` and `refresh_family_id` are stored. Needs `clientId`.
   */
  refreshEndpoint?: 'refresh' | 'token' | 'oauth';
  /**
   * Whether a response from the app's own backend (`authFetch`, any origin but `baseUrl`) refuses the access token, so
   * that the request is refreshed and replayed once. Called for 401 responses, with a clone you may read. Default: every
   * 401. Treato ID's own origin always uses `AuthApiError.isTokenRefusal` instead: its other 401s (a wrong code, a wrong
   * password) are answers.
   */
  isRefusal?: (response: Response) => boolean | Promise<boolean>;
  /**
   * After a refresh that could not be told (outage, 429), no new refresh is tried for this long (default 30 000 ms, or the
   * answer's `Retry-After`): an access token that is still valid is used meanwhile, and an ended one (or none) rejects with
   * `SessionRefreshUnavailableError` without a request. Capped at 60 s after a `refreshEndpoint: 'oauth'` attempt whose key
   * was sent, because Treato ID keeps the answer for that key only 120 s. `auth.refresh()` always tries.
   */
  refreshCooldownMs?: number;
  /** A fresh unguessable id of 22 to 200 printable ASCII characters (checked), for the `Idempotency-Key` (default `crypto.randomUUID()`; pass `Crypto.randomUUID` where Web Crypto is missing). */
  randomId?: () => string | Promise<string>;
  /** The clock, in epoch ms. */
  now?: () => number;
}

/** What a sign-in or refresh answer holds, as the generated types spell it. */
export interface TokenAnswer {
  access_token?: string | null;
  refresh_token?: string | null;
  expires_in?: number | null;
  session_id?: string | null;
  /** treato-health's token answers only. */
  refresh_absolute_expires_at?: string | null;
  refresh_family_id?: string | null;
}

export interface NativeAuth {
  /** For the generated calls: bearer attached, refused tokens refreshed once, errors typed (`AuthApiError`). */
  client: Client;
  /**
   * `fetch` for the app's own backend: bearer attached, one refresh and one replay after a token refusal (see
   * `isRefusal`; by default every 401 from another origin). The replay's answer is the last word, whatever it is.
   *
   * It resolves with the response (including a 401 that stays after the replay, and any other status). It rejects with
   * - `AuthApiError` (status 401, `onSessionExpired` has run, the tokens are cleared) when the refresh it needed was
   *   refused: the session is over;
   * - `SessionRefreshUnavailableError` when that refresh could not be told (the session is kept; the request was not
   *   replayed). Before a request is sent, an outage near expiry is not an error: a still-valid token is used;
   * - whatever `fetch` throws (a `TypeError` for no network, an abort), for the request or its replay, unchanged.
   * A request that carried no bearer, and has none to attach because nobody is signed in, is sent as it is and never replayed.
   */
  authFetch: typeof globalThis.fetch;
  /** The session now held (or `null`). */
  store: TokenStore;
  /**
   * Treato ID's origin through the adapter's transport and nothing else: the app's `headers`, `X-Treato-Client` and the
   * `refreshTimeoutMs` limit, with no bearer and no refresh on a refusal. For the calls that carry their own proof (the
   * hosted flow's code exchange).
   */
  rawFetch: typeof globalThis.fetch;
  /** An access token good for a call now, refreshing first when it is near its end or missing. `null` when signed out. */
  getAccessToken: () => Promise<string | null>;
  /**
   * Refreshes the session now; concurrent calls share one `/refresh`. Rejects with `AuthApiError` when Treato ID refuses
   * it (the session is cleared and `onSessionExpired` has run) and with `SessionRefreshUnavailableError` when it cannot
   * tell (the session is kept).
   */
  refresh: () => Promise<NativeTokens>;
  /** Stores the tokens of a sign-in answer. Rejects, storing nothing, when either token is missing. */
  acceptTokens: (answer: TokenAnswer, extra?: { userId?: string; authenticatedAt?: string; assuranceLevel?: 'baseline' | 'strong' }) => Promise<NativeTokens>;
  /**
   * Ends the session here and at Treato ID: waits for a refresh in flight, clears the tokens, then revokes the refresh
   * token (`token_type_hint: refresh_token`), best effort and time-boxed. The tokens are cleared whatever the revoke does.
   */
  signOut: (options?: { revoke?: boolean }) => Promise<{ revoked: boolean }>;
  /** The options this was built with, for the adapters that sit on it. */
  readonly options: Readonly<NativeAuthOptions>;
}

type Send = typeof globalThis.fetch;

/** What Treato ID's refresh answers when the session is over (error codes, and the plain messages `/refresh` sends). */
const ENDED_CODES = new Set(['invalid_grant', 'session_ended', 'session_revoked', 'session_expired', 'account_suspended', 'account_deleted']);
const ENDED_MESSAGES = new Set(['invalid refresh token', 'session has been revoked', 'session expired', 'user not found', 'account is unavailable']);

/**
 * Whether a failed refresh is Treato ID saying the session is over, as opposed to something that proves nothing: a bare
 * `{"error":"Forbidden"}` or `{"error":"Unauthorized"}` from a middleware layer, a WAF page, an `invalid_request`
 * (a bug in the request, not a verdict on the session), a 5xx.
 */
function isDefinite(error: AuthApiError): boolean {
  if (error.status !== 400 && error.status !== 401 && error.status !== 403) return false;
  const body = error.body;
  const named = typeof body === 'object' && body !== null && !Array.isArray(body) ? (body as Record<string, unknown>).error : undefined;
  const code = (error.code ?? (typeof named === 'string' ? named : undefined))?.toLowerCase();
  if (code !== undefined && ENDED_CODES.has(code)) return true;
  return typeof named === 'string' && ENDED_MESSAGES.has(named.toLowerCase());
}

/** The cooldown never outlasts this, whatever `Retry-After` says. */
const MAX_COOLDOWN_MS = 5 * 60_000;
/** Treato ID keeps a rotated answer for its `Idempotency-Key` for 120 s (`HEALTH_RECOVERY_WINDOW_SECS`); retry well inside it. */
const MAX_PENDING_COOLDOWN_MS = 60_000;

/** The server's `valid_idempotency_key`: 22 to 200 printable ASCII characters. */
const isValidIdempotencyKey = (value: unknown): value is string => typeof value === 'string' && value.length >= 22 && value.length <= 200 && /^[\x21-\x7e]+$/.test(value);

/** A refresh that found the session replaced (a new sign-in) before it could write: the newer session stands. */
class Superseded {
  constructor(readonly current: NativeTokens | null) {}
}

function defaultRandomId(): string {
  const web = globalThis.crypto;
  if (web?.randomUUID) return web.randomUUID();
  if (web?.getRandomValues) return Array.from(web.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
  throw new Error('No source of randomness: pass `randomId` (for example `Crypto.randomUUID` from expo-crypto).');
}

async function withTimeout(task: (signal: AbortSignal) => Promise<Response>, ms: number): Promise<Response> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error('The request timed out.'));
    }, ms);
  });
  const running = task(controller.signal);
  running.catch(() => undefined); // the timeout can win; the late rejection is expected
  try {
    return await Promise.race([running, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** A `Request` with the app's headers, `X-Treato-Client` and a bearer set on it (a bearer only where `bearer` is given). */
async function prepare(options: NativeAuthOptions, input: RequestInfo | URL, init?: RequestInit, bearer?: string): Promise<Request> {
  const request = input instanceof Request && init === undefined ? input : new Request(input, init);
  const extra = (await options.headers?.()) ?? {};
  for (const [name, value] of Object.entries(extra)) request.headers.set(name, value);
  if (options.clientHeader !== false) request.headers.set(CLIENT_HEADER, CLIENT_VERSION);
  if (bearer) request.headers.set('Authorization', `Bearer ${bearer}`);
  return request;
}

export function createNativeAuth(options: NativeAuthOptions): NativeAuth {
  if (options.revokeEndpoint === 'oauth' && !options.clientId) throw new Error("createNativeAuth: revokeEndpoint 'oauth' needs a clientId (it is sent as client_id).");
  if ((options.refreshEndpoint === 'oauth' || options.refreshEndpoint === 'token') && !options.clientId) {
    throw new Error(`createNativeAuth: refreshEndpoint '${options.refreshEndpoint}' needs a clientId (it is sent as client_id).`);
  }
  const store = options.store;
  const origin = new URL(options.baseUrl).origin;
  /** An `Idempotency-Key`, checked: a key the server would refuse (400) must not be stored, and nothing is sent with it. */
  const newId = async (): Promise<string> => {
    const id = await (options.randomId ?? defaultRandomId)();
    if (!isValidIdempotencyKey(id)) {
      throw new Error(
        `createNativeAuth: randomId must return 22 to 200 printable ASCII characters for the Idempotency-Key (it returned ${typeof id === 'string' ? `${(id as string).length} characters` : typeof id}).`,
      );
    }
    return id;
  };
  const now = options.now ?? Date.now;
  const skew = options.refreshSkewMs ?? 120_000;
  const base: Send = options.fetch ?? ((input, init) => globalThis.fetch(input, init));

  /** What goes to the network: the app's headers and `X-Treato-Client` on every request, the bearer already set. */
  const send: Send = async (input, init) => base(await prepare(options, input, init));

  // Treato ID calls that must not retry on a refusal (a refused refresh must not start another one) go through a
  // client of their own.
  const bare = (ms: number) =>
    createClient(createConfig({ baseUrl: options.baseUrl, throwOnError: true, fetch: (input, init) => withTimeout((signal) => send(new Request(input as Request, { ...init, signal })), ms) }));
  const refreshTimeout = options.refreshTimeoutMs ?? 15_000;
  const refreshClient = bare(refreshTimeout);
  typeErrors(refreshClient);
  const rawFetch: Send = (input, init) => {
    const request = input instanceof Request && init === undefined ? input : new Request(input, init);
    return withTimeout((signal) => send(new Request(request, { signal })), refreshTimeout);
  };
  let cooldownUntil = 0;
  let cooldownStatus = 0;
  /** Whether the last rotating attempt put its `Idempotency-Key` on the wire. */
  let keySent = false;

  /** A refresh is not tried before `cooldownUntil`: the error to give instead, with what is left of the wait. */
  const cooldownError = (): SessionRefreshUnavailableError =>
    new SessionRefreshUnavailableError({
      status: cooldownStatus,
      retryable: true,
      retryAfterSeconds: Math.max(1, Math.ceil((cooldownUntil - now()) / 1000)),
      message: 'Treato could not be reached to renew the session a moment ago; not trying again yet.',
    });

  let inflight: Promise<NativeTokens> | undefined;

  /** The rotating refresh (`refreshEndpoint: 'oauth'`): the attempt id is stored first and a lost answer is asked again once. */
  const oauthRefresh = async (held: NativeTokens): Promise<TokenAnswer> => {
    let attemptId = held.pendingRefreshAttemptId;
    if (!isValidIdempotencyKey(attemptId)) {
      // No attempt owed (or a stored one the server would refuse, which never reached it): make one, and store it first.
      const fresh = await newId();
      // The key took a moment: only the session that holds this refresh token may be written to.
      const current = await store.read();
      if (!current || current.refreshToken !== held.refreshToken) throw new Superseded(current);
      await store.write({ ...current, pendingRefreshAttemptId: fresh });
      attemptId = fresh;
    }
    const key = attemptId;
    const call = () =>
      oauthToken({
        client: refreshClient,
        body: { grant_type: 'refresh_token', client_id: options.clientId, refresh_token: held.refreshToken },
        headers: { 'Idempotency-Key': key },
        throwOnError: true,
      });
    keySent = true;
    try {
      return (await call()).data;
    } catch (first) {
      // An answer from Treato ID is final. No answer (a timeout, a dropped connection): the server may have rotated
      // already and keeps the successor for this key for a short time, so ask once more now, with the same token and key.
      if (first instanceof AuthApiError) throw first;
      return (await call()).data;
    }
  };

  const run = singleFlight(async (): Promise<NativeTokens> => {
    keySent = false;
    const held = await store.read();
    if (!held?.refreshToken) throw new AuthApiError({ status: 401, body: { error: 'Not signed in' } });
    const via = options.refreshEndpoint ?? 'refresh';
    const rotating = via === 'oauth';
    let data: TokenAnswer;
    try {
      if (via === 'oauth') {
        data = await oauthRefresh(held);
      } else if (via === 'token') {
        data = (
          await tokenCall({
            client: refreshClient,
            body: { grant_type: 'refresh_token', client_id: options.clientId, refresh_token: held.refreshToken },
            throwOnError: true,
          })
        ).data;
      } else {
        data = (await refreshCall({ client: refreshClient, body: { refresh_token: held.refreshToken }, throwOnError: true })).data;
      }
    } catch (error) {
      if (error instanceof Superseded) {
        if (!error.current) throw new AuthApiError({ status: 401, body: { error: 'Not signed in' } });
        return error.current;
      }
      if (error instanceof AuthApiError && isDefinite(error)) {
        // The call took a while: a sign-in or sign-out may have replaced the session. Only the session that sent
        // this refresh token may be ended by its refusal.
        const current = await store.read();
        if (current && current.refreshToken !== held.refreshToken) return current;
        await store.clear().catch(() => undefined);
        options.onSessionExpired?.(error);
        throw error;
      }
      if (error instanceof AuthApiError) {
        throw new SessionRefreshUnavailableError({
          status: error.status,
          retryable: true,
          retryAfterSeconds: error.retryAfterSeconds,
          cause: error,
        });
      }
      // The key of this attempt (a bad `randomId`) is a bug in the app, not an outage: it reaches the caller as it is.
      if (error instanceof Error && error.message.startsWith('createNativeAuth:')) throw error;
      throw new SessionRefreshUnavailableError({ status: 0, retryable: true, cause: error });
    }
    // The key of the next attempt, made before the session is read: nothing may sit between the read that checks the
    // session is still this one and the write. A key that cannot be made now must not lose the answer (Treato ID has
    // already rotated); the next refresh makes its own, before anything is sent.
    const nextAttempt = rotating ? await newId().catch(() => undefined) : undefined;
    const current = await store.read();
    if (!current) throw new AuthApiError({ status: 401, body: { error: 'Not signed in' } });
    if (current.refreshToken !== held.refreshToken) return current; // superseded; its tokens are newer than these
    if (!data.access_token) throw new SessionRefreshUnavailableError({ status: 200, retryable: true, message: 'The refresh answer held no access token.' });
    if (rotating && !data.refresh_token?.trim()) {
      throw new SessionRefreshUnavailableError({ status: 200, retryable: true, message: 'The refresh answer held no refresh token.' });
    }
    const next: NativeTokens = {
      ...current,
      accessToken: data.access_token,
      // `/refresh` and `/token` for a first-party client keep the refresh token; an answer without a new one leaves it valid
      refreshToken: data.refresh_token?.trim() ? data.refresh_token : current.refreshToken,
      expiresAt: now() + (data.expires_in ?? 3600) * 1000,
      ...(data.session_id ? { sessionId: data.session_id } : {}),
      ...(rotating
        ? {
            ...(data.refresh_absolute_expires_at ? { refreshAbsoluteExpiresAt: data.refresh_absolute_expires_at } : {}),
            ...(data.refresh_family_id ? { refreshFamilyId: data.refresh_family_id } : {}),
          }
        : {}),
    };
    if (rotating) {
      // this attempt is over: the next refresh has a key of its own (none stored if one could not be made)
      if (nextAttempt) next.pendingRefreshAttemptId = nextAttempt;
      else delete next.pendingRefreshAttemptId;
    }
    await store.write(next);
    return next;
  });

  const refresh = (): Promise<NativeTokens> => {
    const pending = run();
    inflight = pending;
    pending.then(
      () => {
        cooldownUntil = 0;
      },
      (error: unknown) => {
        if (error instanceof SessionRefreshUnavailableError) {
          const wait = error.retryAfterSeconds !== undefined ? error.retryAfterSeconds * 1000 : (options.refreshCooldownMs ?? 30_000);
          // A key that reached the server is only good for its recovery window: come back inside it.
          cooldownUntil = now() + Math.min(wait, keySent ? MAX_PENDING_COOLDOWN_MS : MAX_COOLDOWN_MS);
          cooldownStatus = error.status;
        }
      },
    ).finally(() => {
      if (inflight === pending) inflight = undefined;
    });
    return pending;
  };

  const getAccessToken = async (): Promise<string | null> => {
    const held = await store.read();
    if (!held) return null;
    const hasToken = held.accessToken !== '';
    const usable = hasToken && (held.expiresAt === undefined || held.expiresAt - now() > skew);
    if (usable) return held.accessToken;
    // Inside the skew but not over: the token still works, so an outage need not stop the call.
    const stillValid = hasToken && held.expiresAt !== undefined && held.expiresAt > now();
    if (now() < cooldownUntil) {
      if (stillValid) return held.accessToken;
      throw cooldownError(); // ended, or never held: no token to offer, and no request until the wait is over
    }
    try {
      return (await refresh()).accessToken;
    } catch (error) {
      // A refused refresh ended the session: there is no token. An outage rejects (the session is kept), unless the
      // token in hand has not ended yet.
      if (error instanceof AuthApiError) return null;
      if (error instanceof SessionRefreshUnavailableError && stillValid) return held.accessToken;
      throw error;
    }
  };

  /** After a refusal of `sentToken`: the tokens another caller already refreshed to, else a refresh. */
  const refreshAfterRefusal = async (sentToken: string): Promise<NativeTokens> => {
    const held = await store.read();
    if (held && held.accessToken !== '' && held.accessToken !== sentToken) return held;
    if (now() < cooldownUntil) throw cooldownError();
    return refresh();
  };

  /** Treato ID's own 401s: only a refused token. The app's backend: `isRefusal`, by default any 401. */
  const refused = async (response: Response, url: string): Promise<boolean> => {
    if (response.status !== 401) return false;
    let own = false;
    try {
      own = new URL(url).origin !== origin;
    } catch {
      own = false;
    }
    if (!own) return (await errorFromResponse(response.clone())).isTokenRefusal;
    return options.isRefusal ? options.isRefusal(response.clone()) : true;
  };

  /**
   * A request with a bearer, answered with one refresh and one replay when the token is refused. The replay is the last
   * word. Requests that carried no bearer are not touched: nothing was refused.
   */
  const guarded = (setBearer: boolean): Send => async (input, init) => {
    const first = input instanceof Request && init === undefined ? input : new Request(input, init);
    let sent = first.headers.get('authorization')?.replace(/^Bearer /i, '') ?? '';
    if (setBearer) {
      const token = await getAccessToken();
      if (token) {
        first.headers.set('Authorization', `Bearer ${token}`);
        sent = token;
      }
    }
    const spare = sent ? first.clone() : undefined;
    const response = await send(first);
    if (!spare || !(await refused(response, first.url))) return response;
    const tokens = await refreshAfterRefusal(sent);
    spare.headers.set('Authorization', `Bearer ${tokens.accessToken}`);
    return send(spare);
  };

  const client = createClient(
    createConfig({
      baseUrl: options.baseUrl,
      fetch: guarded(false),
      auth: async () => (await getAccessToken()) ?? undefined,
    }),
  );
  typeErrors(client);

  const acceptTokens: NativeAuth['acceptTokens'] = async (answer, extra) => {
    if (!answer.access_token || !answer.refresh_token) throw new Error('The sign-in answer was incomplete: it held no tokens.');
    const tokens: NativeTokens = {
      accessToken: answer.access_token,
      refreshToken: answer.refresh_token,
      expiresAt: now() + (answer.expires_in ?? 3600) * 1000,
      ...(answer.session_id ? { sessionId: answer.session_id } : {}),
      ...(extra?.userId ? { userId: extra.userId } : {}),
      ...(extra?.authenticatedAt ? { authenticatedAt: extra.authenticatedAt } : {}),
      ...(extra?.assuranceLevel ? { assuranceLevel: extra.assuranceLevel } : {}),
      ...(answer.refresh_absolute_expires_at ? { refreshAbsoluteExpiresAt: answer.refresh_absolute_expires_at } : {}),
      ...(answer.refresh_family_id ? { refreshFamilyId: answer.refresh_family_id } : {}),
    };
    await store.write(tokens);
    cooldownUntil = 0;
    return tokens;
  };

  const signOut: NativeAuth['signOut'] = async (opts) => {
    // A refresh in flight rotates the token: revoking the spent one would leave the new one alive.
    await inflight?.catch(() => undefined);
    const held = await store.read();
    await store.clear();
    if (opts?.revoke === false || !held?.refreshToken) return { revoked: false };
    try {
      const revokeClient = bare(options.revokeTimeoutMs ?? 4_000);
      typeErrors(revokeClient);
      const body = { token: held.refreshToken, token_type_hint: 'refresh_token' as const };
      if (options.revokeEndpoint === 'oauth') {
        await oauthRevoke({ client: revokeClient, body: { ...body, client_id: options.clientId }, throwOnError: true });
      } else {
        await revokeCall({ client: revokeClient, body: options.clientId ? { ...body, client_id: options.clientId } : body, throwOnError: true });
      }
      return { revoked: true };
    } catch {
      return { revoked: false };
    }
  };

  return { client, authFetch: guarded(true), rawFetch, store, getAccessToken, refresh, acceptTokens, signOut, options };
}
