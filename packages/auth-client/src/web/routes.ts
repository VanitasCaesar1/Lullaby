/**
 * Server-side handlers for the BFF contract the `ui` screens speak (see the README, "BFF route contract").
 *
 * `createSecurityRoutes({ session })` answers, under one base path (default `/api/auth/security`):
 *
 *   GET    session                         who is signed in (200 either way; never a token)
 *   POST   sign-out                        revoke the refresh token, clear the cookie
 *   GET    sessions                        the person's signed-in devices
 *   DELETE sessions/:id                    sign one out
 *   POST   sessions/revoke-others          sign out every other device                  (X-Treato-Step-Up when Treato ID asks)
 *   POST   password                        { current_password, new_password }          (X-Treato-Step-Up when Treato ID asks)
 *   GET    totp                            authenticator app status
 *   POST   totp/setup                      { code? } → { qr_code, qr_uri, secret }   (X-Treato-Step-Up if the account has a factor)
 *   POST   totp/enable                     { code } → { enabled, backup_codes }
 *   POST   totp/disable                    { code } → { disabled }                     (X-Treato-Step-Up when Treato ID asks)
 *   GET    backup-codes                    { count }
 *   POST   backup-codes/regenerate         { codes, count }                            (X-Treato-Step-Up when Treato ID asks)
 *   GET    passkeys                        the person's passkeys
 *   DELETE passkeys/:id                    remove one                                  (X-Treato-Step-Up when Treato ID asks)
 *   POST   passkeys/register/start         → { challenge, session_id }                (X-Treato-Step-Up if the account has a factor)
 *   POST   passkeys/register/finish        { session_id, name, credential } → the passkey
 *   GET    activity?limit&before           recent security activity, newest first
 *   POST   step-up/otp                     send a code to the phone or email on the account
 *   POST   step-up/passkey/start           → { challenge, challenge_id }
 *   POST   step-up                         { purpose, method, code | otp+request_id | challenge_id+credential } → { proof, expires_in, purpose }
 *
 * A route that Treato ID can ask a step-up proof for forwards `X-Treato-Step-Up` (when well-formed). Its `403 step_up_required`
 * reaches the page as `{ error, code: 'step_up_required', purpose? }`: `purpose` is what to mint the proof for.
 *
 * Every route: same-origin guard on state changes, JSON bodies only, `Cache-Control: no-store`, the access token
 * attached here and never sent to the browser, answers whitelisted field by field (a field Treato ID adds tomorrow
 * does not reach the page until this file says so), and one error shape: `{ error: string, code? }`.
 */
import type { Client } from '../generated/client';
import {
  backupCount,
  backupRegenerate,
  completePasswordChange,
  completeStepUp,
  changePassword,
  getAccountActivity,
  getSessions,
  loginMfa,
  passkeyDelete,
  passkeyList,
  passkeyLoginFinish,
  passkeyLoginStart,
  passkeyRegisterFinish,
  passkeyRegisterStart,
  revokeAllSessions,
  revokeSession,
  sendStepUpCode,
  startStepUpPasskey,
  totpDisable,
  totpEnable,
  totpSetup,
  totpStatus,
} from '../generated';
import type { AuthApiError } from '../errors';
import { ask, codeOf, decodeClaims, refusal } from './answers';
import type { Answer, Settled } from './answers';
import { readCookieValues, serializeCookie, withCookies } from './cookies';
import { createRouter } from './router';
import type { RouteContext, RouteDef, Router } from './router';
import type { Resolved, ResolvedOk, WebSession } from './session';

const NO_STORE = { 'Cache-Control': 'no-store' };
type Json = Record<string, unknown>;

const json = (body: unknown, status = 200, setCookies: string[] = []): Response =>
  withCookies(Response.json(body, { status, headers: NO_STORE }), setCookies);

const failure = (error: string, code: string, status: number, setCookies: string[] = []): Response => json({ error, code }, status, setCookies);

const UNREACHABLE_TEXT = 'We could not reach sign-in just now. Please try again in a moment.';

/** The fields of `source` named in `keys`, nothing else. */
function pick(source: unknown, keys: readonly string[]): Json {
  const out: Json = {};
  if (typeof source !== 'object' || source === null) return out;
  for (const key of keys) {
    const value = (source as Json)[key];
    if (value !== undefined) out[key] = value;
  }
  return out;
}
const pickAll = (list: unknown, keys: readonly string[]): Json[] => (Array.isArray(list) ? list.map((item) => pick(item, keys)) : []);

const SESSION_FIELDS = ['id', 'is_current', 'device_name', 'device_type', 'browser', 'os', 'city', 'country', 'location', 'ip_address', 'created_at', 'last_used_at', 'last_used', 'app_source'] as const;
const PASSKEY_FIELDS = ['id', 'name', 'created_at', 'last_used_at', 'platform', 'aaguid'] as const;
const EVENT_FIELDS = ['id', 'event_type', 'description', 'details', 'severity', 'timestamp', 'icon', 'device', 'location', 'ip_address', 'user_agent'] as const;

const ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const PROOF_PATTERN = /^spt_[A-Za-z0-9_-]{8,190}$/;

/** A refusal of the session itself (an empty 401, or `token_stale`), as opposed to a refusal of what was asked. */
const isSessionRefusal = (error: AuthApiError): boolean => error.isTokenRefusal;

type Body = Json;

async function readBody(request: Request): Promise<Body | Response> {
  const text = await request.text();
  if (text.trim() === '') return {};
  try {
    const parsed: unknown = JSON.parse(text);
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) return parsed as Body;
  } catch {
    // falls through
  }
  return failure('The request could not be read.', 'bad_request', 400);
}

const bad = (message: string): Response => failure(message, 'bad_request', 400);
const isString = (value: unknown): value is string => typeof value === 'string';
const stringField = (raw: Body, key: string): string | undefined => (isString(raw[key]) && raw[key] !== '' ? (raw[key] as string) : undefined);

/** What `ask` runs: the generated call with this session's bearer (and the proof when the route forwards one). */
interface CallInput {
  client: Client;
  headers: Record<string, string>;
  params: Record<string, string>;
  url: URL;
  body: Body;
}

interface Spec<T> {
  /** Checks the body; a string is the sentence for a 400. Returns what `run` reads as `body`. */
  parse?: (raw: Body, ctx: RouteContext) => Body | string;
  run: (input: CallInput) => Promise<Settled<T>>;
  /** The JSON the page gets, built field by field. */
  ok: (data: T) => unknown;
  /** The sentence when Treato ID refused for a reason of its own. */
  fallback: string;
  /** Say Treato ID's own sentence where it wrote one for people (coded, health and OAuth bodies). */
  upstream?: boolean;
  /** A code per upstream status (checked before the refusal's own code). */
  codes?: Record<number, string>;
  /** Forward the step-up proof header. */
  proof?: boolean;
  /** Answer a 401 that carries a body (a wrong code, a wrong password) as a 400 with this code: the person is still signed in. */
  wrong?: string;
}

const PURPOSE_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;

/** The purpose a `403 step_up_required` names (Treato ID puts it in the body), if it is a plain snake_case word. */
function stepUpPurpose(error: AuthApiError): string | undefined {
  if (error.status !== 403 || error.code !== 'step_up_required') return undefined;
  const raw = typeof error.body === 'object' && error.body !== null ? (error.body as Json).purpose : undefined;
  return isString(raw) && PURPOSE_PATTERN.test(raw) ? raw : undefined;
}

function failureResponse(error: AuthApiError, spec: { fallback: string; upstream?: boolean; codes?: Record<number, string>; wrong?: string }, setCookies: string[]): Response {
  if (isSessionRefusal(error)) return failure('Please sign in again.', 'unauthenticated', 401, setCookies);
  // Step-up with no session behind it (`401 session_required`): the person is signed out, not mistyping a code.
  if (error.status === 401 && error.code === 'session_required') return failure('Please sign in again.', 'unauthenticated', 401, setCookies);
  const wrong = error.status === 401 && spec.wrong !== undefined;
  const code = spec.codes?.[error.status] ?? (wrong ? spec.wrong : undefined) ?? codeOf(error);
  const response = refusal(error, {
    fallback: spec.fallback,
    upstream: spec.upstream && error.kind !== 'plain',
    byStatus: { 502: UNREACHABLE_TEXT, 503: UNREACHABLE_TEXT },
    code,
    extra: stepUpPurpose(error) ? { purpose: stepUpPurpose(error) } : undefined,
    status: wrong ? 400 : undefined,
  });
  return withCookies(response, setCookies);
}

/** The response for a request that has no usable session. */
function noSession(resolved: Exclude<Resolved, ResolvedOk>): Response {
  switch (resolved.status) {
    case 'anonymous':
      return failure('Please sign in.', 'unauthenticated', 401, resolved.setCookies ?? []);
    case 'ended':
      return failure('Your session has ended. Please sign in again.', 'session_ended', 401, resolved.setCookies);
    case 'unavailable':
      return failure(UNREACHABLE_TEXT, 'unavailable', 503);
  }
}

export interface SecurityRoutesOptions {
  session: WebSession;
  /** The typed client (default: the session's own). */
  client?: Client;
  /** Where the routes are mounted (default `/api/auth/security`). */
  basePath?: string;
  /** The purposes the page may ask a step-up proof for. */
  stepUpPurposes?: readonly string[];
}

export interface SecurityRoutes extends Router {
  session: WebSession;
}

export const DEFAULT_SECURITY_PATH = '/api/auth/security';
const DEFAULT_PURPOSES = ['factor_enrol', 'mfa_change', 'passkey_change', 'password_change', 'revoke_other_sessions'] as const;
const STEP_UP_METHODS = ['otp', 'passkey', 'totp'] as const;

export function createSecurityRoutes(options: SecurityRoutesOptions): SecurityRoutes {
  const { session } = options;
  const client = options.client ?? session.client;
  const purposes = options.stepUpPurposes ?? DEFAULT_PURPOSES;

  /** Wraps one Treato ID call in everything a signed-in route needs. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- each route's Spec has its own data type
  const secured = (spec: Spec<any>): RouteDef['handler'] => async (ctx) => {
    const resolved = await session.resolve(ctx.request);
    if (resolved.status !== 'ok') return noSession(resolved);

    let body: Body = {};
    if (spec.parse) {
      const raw = await readBody(ctx.request);
      if (raw instanceof Response) return withCookies(raw, []);
      const parsed = spec.parse(raw, ctx);
      if (typeof parsed === 'string') return bad(parsed);
      body = parsed;
    }

    const proofHeader = ctx.request.headers.get('x-treato-step-up');
    const proof = spec.proof && proofHeader && PROOF_PATTERN.test(proofHeader) ? proofHeader : undefined;
    const run = (): Promise<Answer<unknown>> =>
      ask(() =>
        spec.run({
          client,
          headers: { Authorization: `Bearer ${resolved.accessToken}`, ...(proof ? { 'X-Treato-Step-Up': proof } : {}) },
          params: ctx.params,
          url: ctx.url,
          body,
        }),
      );

    let answer = await run();
    // The API refused the access token itself: renew it once and ask again. Never for a refusal of what was asked
    // (a wrong password is a 401 WITH a body, and asking again would spend another attempt).
    if (!answer.ok && isSessionRefusal(answer.error)) {
      const renewed = await resolved.forceRefresh();
      // Treato ID refused the refresh token: the session is over, and the cookie holding it is dead weight.
      if (renewed === 'expired') return failure('Your session has ended. Please sign in again.', 'session_ended', 401, session.clear());
      // Treato ID did not answer: not a sign-out. Keep the cookie (and write any tokens already renewed).
      if (renewed === 'unavailable') return resolved.commit(failure(UNREACHABLE_TEXT, 'unavailable', 503));
      answer = await run();
    }

    const response = answer.ok ? json(spec.ok(answer.data)) : failureResponse(answer.error, spec, []);
    return resolved.commit(response);
  };

  const routes: RouteDef[] = [
    {
      method: 'GET',
      path: 'session',
      async handler({ request }) {
        const resolved = await session.resolve(request);
        if (resolved.status === 'ok') {
          return resolved.commit(json({ authenticated: true, user: resolved.session.user ?? null }));
        }
        if (resolved.status === 'unavailable') return noSession(resolved);
        const cookies = resolved.setCookies ?? [];
        return json(resolved.status === 'ended' ? { authenticated: false, reason: resolved.reason } : { authenticated: false }, 200, cookies);
      },
    },
    {
      method: 'POST',
      path: 'sign-out',
      async handler({ request }) {
        // Not `resolve`: signing out must not refresh, and must clear the cookie whatever state it is in.
        await session.revoke((await session.read(request)) ?? undefined);
        return json({ ok: true }, 200, session.clear());
      },
    },
    {
      method: 'GET',
      path: 'sessions',
      handler: secured({
        run: ({ client, headers }) => getSessions({ client, headers }),
        ok: (data) => ({ sessions: pickAll(data?.sessions, SESSION_FIELDS) }),
        fallback: 'We could not load your devices.',
      }),
    },
    {
      method: 'DELETE',
      path: 'sessions/:id',
      handler: secured({
        parse: (_raw, ctx) => (ID_PATTERN.test(ctx.params.id ?? '') ? {} : 'That device could not be found.'),
        run: ({ client, headers, params }) => revokeSession({ client, headers, path: { id: params.id! } }),
        ok: () => ({ ok: true }),
        fallback: 'We could not sign that device out.',
        codes: { 404: 'not_found' },
      }),
    },
    {
      method: 'POST',
      path: 'sessions/revoke-others',
      handler: secured({
        run: ({ client, headers }) => revokeAllSessions({ client, headers }),
        ok: (data) => ({ revoked_count: data?.revoked_count ?? 0 }),
        fallback: 'We could not sign the other devices out.',
        proof: true,
      }),
    },
    {
      method: 'POST',
      path: 'password',
      handler: secured({
        parse: (raw) =>
          isString(raw.current_password) && raw.current_password !== '' && isString(raw.new_password) && raw.new_password !== ''
            ? { current_password: raw.current_password, new_password: raw.new_password }
            : 'Enter your current password and a new one.',
        run: ({ client, headers, body }) => changePassword({ client, headers, body: body as { current_password: string; new_password: string } }),
        ok: (data) => ({ ok: true, warnings: Array.isArray(data?.warnings) ? data.warnings : [] }),
        fallback: 'We could not change your password.',
        upstream: true,
        proof: true,
        wrong: 'wrong_password',
      }),
    },
    {
      method: 'GET',
      path: 'totp',
      handler: secured({
        run: ({ client, headers }) => totpStatus({ client, headers }),
        ok: (data) => pick(data, ['enabled', 'has_backup_codes', 'backup_codes_remaining']),
        fallback: 'We could not load your authenticator app status.',
      }),
    },
    {
      method: 'POST',
      path: 'totp/setup',
      handler: secured({
        parse: (raw) => (raw.code === undefined || isString(raw.code) ? (raw.code ? { code: raw.code } : {}) : 'The code must be text.'),
        run: ({ client, headers, body }) => totpSetup({ client, headers, ...(body.code ? { body: { code: body.code as string } } : {}) }),
        ok: (data) => pick(data, ['qr_code', 'qr_uri', 'secret']),
        fallback: 'We could not start setting up your authenticator app.',
        upstream: true,
        proof: true,
        codes: { 409: 'code_required' },
        wrong: 'wrong_code',
      }),
    },
    {
      method: 'POST',
      path: 'totp/enable',
      handler: secured({
        parse: (raw) => (stringField(raw, 'code') ? { code: raw.code } : 'Enter the 6-digit code from your app.'),
        run: ({ client, headers, body }) => totpEnable({ client, headers, body: { code: body.code as string } }),
        ok: (data) => pick(data, ['enabled', 'backup_codes']),
        fallback: 'We could not turn on your authenticator app.',
        upstream: true,
        codes: { 400: 'wrong_code' },
        wrong: 'wrong_code',
      }),
    },
    {
      method: 'POST',
      path: 'totp/disable',
      handler: secured({
        parse: (raw) => (stringField(raw, 'code') ? { code: raw.code } : 'Enter a code from your app, or a backup code.'),
        run: ({ client, headers, body }) => totpDisable({ client, headers, body: { code: body.code as string } }),
        ok: (data) => pick(data, ['disabled']),
        fallback: 'We could not turn off your authenticator app.',
        upstream: true,
        proof: true,
        codes: { 400: 'wrong_code' },
        wrong: 'wrong_code',
      }),
    },
    {
      method: 'GET',
      path: 'backup-codes',
      handler: secured({
        run: ({ client, headers }) => backupCount({ client, headers }),
        ok: (data) => pick(data, ['count']),
        fallback: 'We could not load your backup codes.',
      }),
    },
    {
      method: 'POST',
      path: 'backup-codes/regenerate',
      handler: secured({
        run: ({ client, headers }) => backupRegenerate({ client, headers }),
        ok: (data) => pick(data, ['codes', 'count']),
        fallback: 'We could not make new backup codes.',
        proof: true,
      }),
    },
    {
      method: 'GET',
      path: 'passkeys',
      handler: secured({
        run: ({ client, headers }) => passkeyList({ client, headers }),
        ok: (data) => ({ passkeys: pickAll(data?.passkeys, PASSKEY_FIELDS) }),
        fallback: 'We could not load your passkeys.',
      }),
    },
    {
      method: 'DELETE',
      path: 'passkeys/:id',
      handler: secured({
        parse: (_raw, ctx) => (ID_PATTERN.test(ctx.params.id ?? '') ? {} : 'That passkey could not be found.'),
        run: ({ client, headers, params }) => passkeyDelete({ client, headers, path: { id: params.id! } }),
        ok: () => ({ ok: true }),
        fallback: 'We could not remove that passkey.',
        proof: true,
        codes: { 404: 'not_found' },
      }),
    },
    {
      method: 'POST',
      path: 'passkeys/register/start',
      handler: secured({
        parse: () => ({}),
        run: ({ client, headers }) => passkeyRegisterStart({ client, headers }),
        ok: (data) => pick(data, ['challenge', 'session_id']),
        fallback: 'We could not start adding a passkey.',
        upstream: true,
        proof: true,
      }),
    },
    {
      method: 'POST',
      path: 'passkeys/register/finish',
      handler: secured({
        parse: (raw) => {
          const name = stringField(raw, 'name')?.trim().slice(0, 100);
          const sessionId = stringField(raw, 'session_id');
          const credential = raw.credential;
          if (!name || !sessionId || typeof credential !== 'object' || credential === null) return 'The passkey could not be saved.';
          return { session_id: sessionId, name, credential };
        },
        run: ({ client, headers, body }) =>
          passkeyRegisterFinish({ client, headers, body: body as { session_id: string; name: string; credential: unknown } }),
        ok: (data) => pick(data, PASSKEY_FIELDS),
        fallback: 'We could not save that passkey.',
        upstream: true,
      }),
    },
    {
      method: 'GET',
      path: 'activity',
      handler: secured({
        parse: (_raw, ctx) => {
          const query: Body = {};
          const limit = Number(ctx.url.searchParams.get('limit'));
          if (Number.isInteger(limit) && limit > 0) query.limit = Math.min(limit, 100);
          const before = ctx.url.searchParams.get('before');
          if (before && before.length <= 200) query.before = before;
          return query;
        },
        run: ({ client, headers, body }) =>
          getAccountActivity({ client, headers, query: body as { limit?: number; before?: string } }),
        ok: (data) => ({ events: pickAll(data?.events, EVENT_FIELDS), next_cursor: data?.next_cursor ?? null, total: data?.total ?? 0 }),
        fallback: 'We could not load your recent activity.',
      }),
    },
    {
      method: 'POST',
      path: 'step-up/otp',
      handler: secured({
        parse: () => ({}),
        run: ({ client, headers }) => sendStepUpCode({ client, headers }),
        ok: (data) => pick(data, ['channel', 'destination_hint', 'request_id']),
        fallback: 'We could not send you a code.',
      }),
    },
    {
      method: 'POST',
      path: 'step-up/passkey/start',
      handler: secured({
        parse: () => ({}),
        run: ({ client, headers }) => startStepUpPasskey({ client, headers }),
        ok: (data) => pick(data, ['challenge', 'challenge_id']),
        fallback: 'We could not start the passkey check.',
      }),
    },
    {
      method: 'POST',
      path: 'step-up',
      handler: secured({
        parse: (raw) => {
          if (!isString(raw.purpose) || !purposes.includes(raw.purpose)) return 'That check is not available here.';
          if (!isString(raw.method) || !(STEP_UP_METHODS as readonly string[]).includes(raw.method)) return 'Choose how to confirm it is you.';
          const body: Body = { purpose: raw.purpose, method: raw.method };
          for (const key of ['code', 'otp', 'request_id', 'challenge_id']) {
            if (raw[key] !== undefined) {
              if (!isString(raw[key])) return 'The confirmation could not be read.';
              body[key] = raw[key];
            }
          }
          if (raw.credential !== undefined) body.credential = raw.credential;
          return body;
        },
        run: ({ client, headers, body }) => completeStepUp({ client, headers, body: body as never }),
        ok: (data) => ({ proof: data?.proof_token, expires_in: data?.expires_in, purpose: data?.purpose }),
        fallback: 'We could not confirm it is you.',
        upstream: true,
        codes: { 400: 'wrong_code' },
        wrong: 'wrong_code',
      }),
    },
  ];

  const router = createRouter(options.basePath ?? DEFAULT_SECURITY_PATH, routes);
  return { ...router, session };
}

// ── passkey sign-in ──────────────────────────────────────────────────────────────────────────────────────────

export interface PasskeyLoginOptions {
  session: WebSession;
  client?: Client;
  /** Where the routes are mounted (default `/api/auth/passkey`). */
  basePath?: string;
  /** This app's `client_id` at Treato ID (default: the session's). */
  clientId?: string;
  /** Headers that name the visitor to Treato ID (forwarder key and address, user agent), computed per request. */
  requestHeaders?: (request: Request) => Record<string, string>;
  /**
   * The app's last word on a sign-in Treato ID accepted (a seat check). Refuse it and the session is revoked at
   * Treato ID, no cookie is written, and the person gets `error` with `status`.
   */
  accept?: (tokens: PasskeyTokens) => Promise<{ ok: true } | { ok: false; status: number; error: string; code?: string }>;
  /** The small stub of the person the cookie holds (default `{ id, name?, phone? }` from the token's claims). */
  user?: (tokens: PasskeyTokens) => Record<string, unknown> | Promise<Record<string, unknown>>;
  /** The base name of the cookie that holds a pending second step (default `treato_passkey_mfa`; `__Host-` prefixed where Secure). */
  mfaCookieName?: string;
}

export interface PasskeyTokens {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  /** ISO time Treato ID ends the refresh token whatever the activity, when it says (it goes into the cookie). */
  refresh_absolute_expires_at?: string | null;
}

/** What waits server-side between the passkey and the second step: sealed into an httpOnly cookie, never shown to the page. */
interface Challenge {
  mfa_token?: string;
  password_change_token?: string;
  /** When it ends (ms, the session's clock). */
  exp: number;
}

const CHALLENGE_PURPOSE = 'passkey-mfa';
const CHALLENGE_SECONDS = 300;
const MFA_METHODS = ['totp', 'backup'] as const;
export const DEFAULT_PASSKEY_PATH = '/api/auth/passkey';

/** The refusal for a challenge that is gone, too old, or not ours. */
const challengeGone = (cookies: string[]): Response => failure('Your sign-in took too long. Please start again.', 'mfa_expired', 401, cookies);
/** Treato ID's 429 when the challenge itself is spent (too many wrong codes): the sign-in must start again. */
const BURNED_MFA = /too many mfa attempts|log in again/i;
const SIGN_IN_FAILED = 'We could not finish signing you in. Please try again.';

export function createPasskeyLoginRoutes(options: PasskeyLoginOptions): Router {
  const { session } = options;
  const client = options.client ?? session.client;
  const clientId = options.clientId ?? session.clientId;
  const extra = (request: Request): Record<string, string> => options.requestHeaders?.(request) ?? {};
  const basePath = (options.basePath ?? DEFAULT_PASSKEY_PATH).replace(/\/+$/, '') || '/';

  // The challenge cookie: `__Host-` where Secure (Path=/, no Domain, so a sibling subdomain cannot plant one), the
  // route's own path in dev. Sealed for its own purpose, so a session cookie renamed into it is refused.
  const challengeSealer = session.sealerFor(CHALLENGE_PURPOSE);
  const challengeBase = options.mfaCookieName ?? 'treato_passkey_mfa';
  const challengeName = session.secure && !challengeBase.startsWith('__Host-') ? `__Host-${challengeBase}` : challengeBase;
  const challengeCookie = (value: string, maxAge: number): string =>
    serializeCookie(challengeName, value, { maxAge, secure: session.secure, path: session.secure ? '/' : basePath });
  const clearChallenge = (): string => challengeCookie('', 0);
  /** Clears the challenge cookie when the request brought one (a spent or dead challenge), and only then. */
  const spent = (request: Request): string[] => (readCookieValues(request, challengeName).length > 0 ? [clearChallenge()] : []);

  async function readChallenge(request: Request): Promise<Challenge | undefined> {
    const values = readCookieValues(request, challengeName);
    if (values.length !== 1) return undefined;
    try {
      const challenge = await challengeSealer.unseal<Challenge>(values[0]!);
      if (typeof challenge?.exp !== 'number' || session.now() > challenge.exp) return undefined;
      return challenge;
    } catch {
      return undefined;
    }
  }

  /** Treato ID's answer to a passkey or code step: tokens (sign in), or another step (kept server-side, flagged to the page). */
  async function conclude(request: Request, data: Record<string, unknown>): Promise<Response> {
    if (data.requires_mfa === true || data.password_change_required === true || !isString(data.access_token) || !isString(data.refresh_token)) {
      const challenge: Partial<Challenge> = {};
      const out: Json = { ok: false };
      if (data.requires_mfa === true) {
        out.requires_mfa = true;
        if (isString(data.mfa_token)) challenge.mfa_token = data.mfa_token;
        if (Array.isArray(data.mfa_methods)) out.mfa_methods = data.mfa_methods.filter(isString);
        if (isString(data.mfa_prompt)) out.mfa_prompt = data.mfa_prompt;
        if (isString(data.reason)) out.reason = data.reason;
      }
      if (data.password_change_required === true) {
        out.password_change_required = true;
        if (isString(data.password_change_token)) challenge.password_change_token = data.password_change_token;
      }
      if (data.enrollment_required === true) out.enrollment_required = true;
      if (!challenge.mfa_token && !challenge.password_change_token) return json(out, 200, spent(request));
      const sealed = await challengeSealer.seal({ ...challenge, exp: session.now() + CHALLENGE_SECONDS * 1000 } satisfies Challenge);
      return json(out, 200, [challengeCookie(sealed, CHALLENGE_SECONDS)]);
    }

    const tokens: PasskeyTokens = {
      access_token: data.access_token,
      refresh_token: data.refresh_token,
      expires_in: typeof data.expires_in === 'number' ? data.expires_in : 900,
      ...(isString(data.refresh_absolute_expires_at) ? { refresh_absolute_expires_at: data.refresh_absolute_expires_at } : {}),
    };
    // From here Treato ID holds a live session this app has not written down: whatever goes wrong, end it there.
    try {
      const verdict = (await options.accept?.(tokens)) ?? { ok: true as const };
      if (!verdict.ok) {
        await session.revoke(tokens.refresh_token);
        return failure(verdict.error, verdict.code ?? 'sign_in_refused', verdict.status, spent(request));
      }
      const claims = decodeClaims(tokens.access_token);
      const user = options.user
        ? await options.user(tokens)
        : {
            id: isString(claims.sub) ? claims.sub : '',
            ...(isString(claims.name) && claims.name ? { name: claims.name } : {}),
            ...(isString(claims.phone) && claims.phone ? { phone: claims.phone } : {}),
          };
      const setCookies = await session.create(tokens, user);
      return json({ ok: true, user }, 200, [...setCookies, ...spent(request)]);
    } catch (error) {
      console.error('[treato-auth] sign-in could not be finished:', error);
      await session.revoke(tokens.refresh_token);
      return failure(SIGN_IN_FAILED, 'sign_in_failed', 500, spent(request));
    }
  }

  const routes: RouteDef[] = [
    {
      method: 'POST',
      path: 'start',
      async handler({ request }) {
        const raw = await readBody(request);
        if (raw instanceof Response) return raw;
        if (raw.identifier !== undefined && !isString(raw.identifier)) return bad('Enter your email or phone.');
        const answer = await ask(() =>
          passkeyLoginStart({ client, headers: extra(request), body: { ...(raw.identifier ? { identifier: raw.identifier as string } : {}), supports: ['mfa'] } }),
        );
        if (!answer.ok) return failureResponse(answer.error, { fallback: 'We could not start the passkey sign-in.', upstream: true }, []);
        return json(pick(answer.data, ['challenge', 'session_id']));
      },
    },
    {
      method: 'POST',
      path: 'finish',
      async handler({ request }) {
        const raw = await readBody(request);
        if (raw instanceof Response) return raw;
        const sessionId = stringField(raw, 'session_id');
        if (!sessionId || typeof raw.credential !== 'object' || raw.credential === null) return bad('The passkey could not be read.');
        const answer = await ask(() =>
          passkeyLoginFinish({ client, headers: extra(request), body: { client_id: clientId, session_id: sessionId, credential: raw.credential } }),
        );
        if (!answer.ok) return failureResponse(answer.error, { fallback: 'That passkey did not work. Please try again.', upstream: true }, []);
        return conclude(request, answer.data as Record<string, unknown>);
      },
    },
    {
      // The authenticator-code step after a passkey that owed one. The token never reached the page: it is read from the
      // sealed challenge cookie, and the answer goes through the same accept → user → create path as `finish`.
      method: 'POST',
      path: 'mfa',
      async handler({ request }) {
        const raw = await readBody(request);
        if (raw instanceof Response) return raw;
        const code = stringField(raw, 'code');
        if (!code) return bad('Enter the 6-digit code from your app.');
        if (raw.method !== undefined && !(MFA_METHODS as readonly unknown[]).includes(raw.method)) return bad('Choose how to confirm it is you.');
        if (raw.trust_device !== undefined && typeof raw.trust_device !== 'boolean') return bad('The request could not be read.');
        const challenge = await readChallenge(request);
        if (!challenge?.mfa_token) return challengeGone(spent(request));

        const answer = await ask(() =>
          loginMfa({
            client,
            headers: extra(request),
            body: {
              mfa_token: challenge.mfa_token!,
              code,
              client_id: clientId,
              ...(raw.method ? { method: raw.method as string } : {}),
              ...(raw.trust_device === true ? { trust_device: true } : {}),
            },
          }),
        );
        if (!answer.ok) {
          const { error } = answer;
          // A wrong code leaves the challenge alone (Treato ID allows a few tries, then burns it): a typo should not cost another passkey tap.
          if ((error.status === 400 || error.status === 401) && /invalid (totp|backup) code/i.test(error.message)) {
            return refusal(error, { fallback: 'That code is not right. Please try again.', code: 'wrong_code', status: 400 });
          }
          // Treato ID trouble, not a verdict: keep the challenge.
          if (error.status === 408 || error.status >= 500) return failureResponse(error, { fallback: 'We could not check that code.' }, []);
          // A rate limiter in front of Treato ID (a 429 with no word about the token) did not look at the challenge: keep it.
          if (error.status === 429 && !BURNED_MFA.test(error.message)) {
            return refusal(error, { fallback: 'We could not check that code.' });
          }
          // The token is gone or burned, or Treato ID refused for good: the challenge is over.
          if (error.status === 401) return challengeGone([clearChallenge()]);
          return withCookies(refusal(error, { fallback: 'We could not check that code.', upstream: true }), [clearChallenge()]);
        }
        return conclude(request, answer.data as Record<string, unknown>);
      },
    },
    {
      // A password change owed before sign-in (an account an administrator made, or a breached password). Treato ID ends
      // every session and issues no tokens, so the person signs in again afterwards.
      method: 'POST',
      path: 'password-change',
      async handler({ request }) {
        const raw = await readBody(request);
        if (raw instanceof Response) return raw;
        const newPassword = stringField(raw, 'new_password');
        if (!newPassword) return bad('Enter a new password.');
        const challenge = await readChallenge(request);
        if (!challenge?.password_change_token) return challengeGone(spent(request));
        const answer = await ask(() =>
          completePasswordChange({ client, headers: extra(request), body: { password_change_token: challenge.password_change_token!, new_password: newPassword } }),
        );
        if (answer.ok) return json({ ok: true, requires_sign_in: true }, 200, [clearChallenge()]);
        const { error } = answer;
        // A refused password (policy, breach, same as before) is checked before the token is spent: try another.
        if (error.status === 400 || error.status === 422 || error.status === 408 || error.status === 429 || error.status >= 500) {
          return failureResponse(error, { fallback: 'We could not set that password.', upstream: true }, []);
        }
        return challengeGone([clearChallenge()]);
      },
    },
  ];
  return createRouter(basePath, routes);
}
