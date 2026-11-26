/**
 * The BFF cookie session: the browser holds one sealed, httpOnly cookie; the tokens live inside it and never reach
 * page scripts. Framework-neutral (Web `Request` and `Response`), so one implementation serves TanStack Start server
 * routes and Next.js route handlers.
 *
 * Lifted from treato-clinic's `clinic-session.ts` (identity programme W3.4) with its tests. The rules:
 *
 * - Two caps (programme D5, `web` class): one hour without a request (idle), 24 hours from sign-in however busy
 *   (absolute). Treato ID applies the same two to the refresh token behind it; the cookie must not outlast either, or a
 *   stolen cookie would keep a desk open that Treato ID already closed. Activity is written to the cookie at most every
 *   five minutes (each write seals it again).
 * - Refresh tokens rotate. One refresh per refresh token, never one for the whole server (a shared promise handed one
 *   user's session to whoever else refreshed at that moment). Requests that already hold the old cookie are answered
 *   with the new tokens for a while (`recentRefreshMs`), following chains A→B→C, and a write never puts a replaced
 *   token back (the next refresh would be rejected as reuse and sign the person out).
 * - Both maps live in THIS process's memory. Behind one replica that is complete; with several, a request carrying a
 *   replaced token can reach an instance that never saw the rotation. Keep the app on one replica, or move the maps
 *   to a shared store, before scaling out.
 */
import { token as tokenCall, revoke as revokeCall } from '../generated';
import type { Client } from '../generated/client';
import { createAuthClient } from '../client';
import { ask } from './answers';
import { inProduction, readCookieValues, serializeCookie, withCookies } from './cookies';
import { createSealer, SealError } from './seal';
import type { Sealer } from './seal';

export interface WebSessionData<User = Record<string, unknown>> {
  access_token: string;
  refresh_token: string;
  /** When the access token ends (ms). */
  expires_at: number;
  /** When this sign-in began (ms). Never moves: the absolute cap counts from here. Missing on cookies made before the caps. */
  started_at?: number;
  /** The last request the cookie was written for (ms), at most `activityStepMs` behind the real one. */
  active_at?: number;
  /** When Treato ID ends the refresh token whatever the activity (`refresh_absolute_expires_at` of its /token answer, ms). */
  refresh_expires_at?: number;
  /** A small stub of the person. Keep it small: browsers drop a Set-Cookie above ~4096 bytes. */
  user?: User;
}

export interface IssuedTokens {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  /** ISO time from Treato ID's `/token` answer. */
  refresh_absolute_expires_at?: string | null;
}

export interface WebSessionOptions {
  /** The app's secret for sealing the cookie, at least 32 characters. */
  secret: string;
  /**
   * Cookie name (default `treato_session`). Where the cookie is `Secure` (production) the name is `__Host-` prefixed
   * unless `hostPrefix` is false: a browser then refuses to let a sibling subdomain set or replace it. The unprefixed
   * name is cleared on every write, and read only for a while (`hostPrefixSince`, `legacyNameFallback`).
   */
  cookieName?: string;
  /** `__Host-` prefix the name where cookies are `Secure` (default true). Set false only if the cookie must carry a `Domain`. */
  hostPrefix?: boolean;
  /**
   * The moment the `__Host-` name went live (ms), or a function that gives it: the time of the build that introduced
   * it (the bundler's `define`, as for `legacyStartedAt`), never a time computed at startup. REQUIRED where the name is
   * prefixed and `legacyNameFallback` is not false; no default, because a process-start default would let every restart
   * reopen the window.
   *
   * A session cookie under the OLD (unprefixed) name is accepted only if its sealed `started_at` is before this moment
   * and the clock is within 24 hours after it. Anything minted later is refused under the old name, and so is
   * everything after the 24 hours (the absolute cap: no older session can still be alive). Without this, a sibling
   * `*.treatoapp.com` page could set its own valid session as the old name with `Domain=.treatoapp.com`, which the
   * `__Host-` name exists to stop and which `clear()` could not remove. A refused value answers as signed out.
   */
  hostPrefixSince?: number | (() => number);
  /**
   * Read the old unprefixed name at all (default true, within the `hostPrefixSince` window). `false` drops it: every
   * old-name value is refused and cleared. Use it once the 24 hours have passed everywhere.
   */
  legacyNameFallback?: boolean;
  /**
   * The parent domain (`.treatoapp.com`) a sibling page could have set the OLD name on. When given, every clearing of the
   * old name is written twice, host-only and with `Domain=<this>`, so a planted cookie is removed too. A browser
   * honours a `Domain` clear only on a host inside that domain.
   */
  cookieParentDomain?: string;
  /** Sealing salt (default `treato-web-session`; the clinic app's is `treato-clinic-session`). */
  salt?: string;
  /** Where Treato ID is and who this app is, for refresh and revoke. */
  auth: { baseUrl: string; clientId: string; clientSecret?: string; fetch?: typeof globalThis.fetch };
  /** Idle cap in seconds (default 3600). */
  idleSeconds?: number;
  /** Absolute cap in seconds (default 86 400). */
  absoluteSeconds?: number;
  /** Write activity at most this often (default 5 minutes). */
  activityStepMs?: number;
  /** Refresh when the access token has less than this left (default 60 s). */
  refreshSkewMs?: number;
  /** How long a replaced refresh token still maps to its successor (default 300 s: longer than the slowest request). */
  recentRefreshMs?: number;
  /** `Secure` cookies (default: `NODE_ENV === 'production'`). */
  secure?: boolean;
  /**
   * When a cookie made before the caps (no `started_at`) is taken to have begun: a moment, or a function that gives it
   * (default: when this process started). It is fixed, so replaying an unstamped copy never restarts its clock.
   * Pass the time of the build that introduced the caps (the bundler's `define`, e.g. Vite's
   * `define: { __BUILD_TIME__: Date.now() }` read as `legacyStartedAt: __BUILD_TIME__`), not a time computed at
   * startup: with the default, every restart gives unstamped cookies a fresh 24 hours.
   */
  legacyStartedAt?: number | (() => number);
  /** The clock, in ms (default `Date.now`). */
  now?: () => number;
}

export type RefreshOutcome =
  | { kind: 'refreshed'; session: WebSessionData }
  | { kind: 'expired' }
  | { kind: 'unavailable' };

/** What `resolve` found. */
export type Resolved =
  | ResolvedOk
  | { status: 'anonymous'; setCookies?: string[] }
  | { status: 'ended'; reason: 'idle' | 'absolute' | 'expired'; setCookies: string[] }
  | { status: 'unavailable' };

export interface ResolvedOk {
  status: 'ok';
  session: WebSessionData;
  /** A bearer token Treato ID's API takes now. */
  accessToken: string;
  /**
   * Renew the tokens now (the API refused this one). `expired`: Treato ID refused the refresh token, so the session is
   * over (clear the cookie). `unavailable`: Treato ID did not answer (keep the cookie, say try again).
   */
  forceRefresh: () => Promise<RefreshOutcome['kind']>;
  /**
   * Adds the cookie write this request owes to `response`: activity, new tokens, and never a token a parallel request
   * has already replaced. Call it when the response is built, not when the request began.
   */
  commit: (response: Response) => Promise<Response>;
}

export interface WebSession {
  readonly cookieName: string;
  readonly recentRefreshMs: number;
  readonly clientId: string;
  /** Whether cookies are `Secure` (production): other cookies the app's routes write follow it. */
  readonly secure: boolean;
  /** The session's clock (ms), so cookies written beside it age by the same one. */
  readonly now: () => number;
  /** A sealer for another named use of the session secret (a value for one purpose is refused by every other). */
  sealerFor: (purpose: string) => Sealer;
  /** The typed client for Treato ID (no stored tokens: pass `bearer(accessToken)` as `headers`). */
  readonly client: Client;
  seal: (data: WebSessionData) => Promise<string>;
  /** Opens a sealed session value; throws `SealError` unless it is a session (as `read` refuses one that is not). */
  unseal: (value: string) => Promise<WebSessionData>;
  /** The `Set-Cookie` headers for a new sign-in (the cookie, and the clearing of the old unprefixed name where there is one). */
  create: (tokens: IssuedTokens, user?: Record<string, unknown>) => Promise<string[]>;
  /** The `Set-Cookie` headers that end the cookie (both names, where the name is prefixed). */
  clear: () => string[];
  /** The session in the request's cookie, or null (none, unreadable, another secret, or the name twice). */
  read: (request: Request) => Promise<WebSessionData | null>;
  lapse: (session: WebSessionData, now?: number) => 'absolute' | 'idle' | null;
  needsStamp: (session: WebSessionData, now?: number) => boolean;
  needsRefresh: (session: WebSessionData) => boolean;
  maxAge: (session: WebSessionData, now?: number) => number;
  /** The `Set-Cookie` headers for a session being written now. */
  cookieFor: (session: WebSessionData, now?: number) => Promise<string[]>;
  refresh: (session: WebSessionData, options?: { fresh?: boolean }) => Promise<RefreshOutcome>;
  resolve: (request: Request) => Promise<Resolved>;
  /** End the session at Treato ID by its refresh token (RFC 7009), best effort: it never throws. */
  revoke: (target: string | WebSessionData | undefined) => Promise<void>;
}

const PROCESS_STARTED_AT = Date.now();
/** How long after `hostPrefixSince` the old cookie name is still read at most. */
const OLD_NAME_WINDOW_MS = 86_400_000;
/** How far past now a cutoff may sit before it is taken for a mistake (wrong units, a typo). */
const FUTURE_SLACK_MS = 86_400_000;

const isSessionData = (data: unknown): data is WebSessionData =>
  typeof data === 'object' && data !== null && typeof (data as WebSessionData).access_token === 'string' && typeof (data as WebSessionData).refresh_token === 'string';

interface RefreshedTokens {
  access_token: string;
  refresh_token: string;
  expires_at: number;
  refresh_expires_at?: number;
}

type TokenOutcome = { kind: 'refreshed'; tokens: RefreshedTokens } | { kind: 'expired' } | { kind: 'unavailable' };

/** Treato ID trouble, not a refusal: try again later and keep the session. */
const isTransientFailure = (status: number): boolean => status === 408 || status === 429 || status >= 500;

export function createWebSession(options: WebSessionOptions): WebSession {
  const secure = options.secure ?? inProduction();
  const baseName = options.cookieName ?? 'treato_session';
  const prefixed = secure && options.hostPrefix !== false && !baseName.startsWith('__Host-');
  const cookieName = prefixed ? `__Host-${baseName}` : baseName;
  /** The name before the prefix: cleared on every write, and read inside its window only. */
  const oldName = prefixed ? baseName : undefined;
  const fallback = oldName !== undefined && options.legacyNameFallback !== false;
  const sinceOption = options.hostPrefixSince;
  if (fallback && !(typeof sinceOption === 'function' || (typeof sinceOption === 'number' && Number.isFinite(sinceOption)))) {
    throw new Error(
      'hostPrefixSince is required: the time (ms) the __Host- cookie name went live, so the old name is read only for the sessions that predate it. Pass legacyNameFallback: false to stop reading the old name.',
    );
  }
  // A cutoff later than now is a mistake (microseconds, a typo, a date in the future): it would keep the
  // old name readable for every session begun before it. Refuse it here; a function is checked per read.
  if (fallback && typeof sinceOption === 'number' && sinceOption > (options.now ?? Date.now)() + FUTURE_SLACK_MS) {
    throw new Error('hostPrefixSince is in the future: pass the time (ms since the epoch) the __Host- cookie name went live.');
  }
  const parentDomain = options.cookieParentDomain;
  const idleSeconds = options.idleSeconds ?? 3600;
  const absoluteSeconds = options.absoluteSeconds ?? 86_400;
  const activityStepMs = options.activityStepMs ?? 5 * 60_000;
  const refreshSkewMs = options.refreshSkewMs ?? 60_000;
  const recentRefreshMs = options.recentRefreshMs ?? 300_000;
  const now = options.now ?? Date.now;
  const sealer = createSealer({ secret: options.secret, salt: options.salt });
  const { client } = createAuthClient({
    baseUrl: options.auth.baseUrl,
    getTokens: () => null,
    setTokens: () => {},
    clientHeader: false,
    fetch: options.auth.fetch,
  });

  const legacy = (): number => {
    const value = options.legacyStartedAt;
    return typeof value === 'function' ? value() : (value ?? PROCESS_STARTED_AT);
  };
  const startedAt = (s: WebSessionData): number => (typeof s.started_at === 'number' ? s.started_at : legacy());

  /** Clears the old name: host-only, and with `Domain` where a sibling page could have set it. */
  const clearOld = (): string[] =>
    oldName
      ? [serializeCookie(oldName, '', { maxAge: 0, secure }), ...(parentDomain ? [serializeCookie(oldName, '', { maxAge: 0, secure, domain: parentDomain })] : [])]
      : [];
  const cookie = (value: string, maxAge: number): string[] => [serializeCookie(cookieName, value, { maxAge, secure }), ...clearOld()];
  const clear = (): string[] => cookie('', 0);

  const lapse: WebSession['lapse'] = (s, at = now()) => {
    if (at - startedAt(s) > absoluteSeconds * 1000) return 'absolute';
    if (typeof s.refresh_expires_at === 'number' && at > s.refresh_expires_at) return 'absolute';
    if (typeof s.active_at === 'number' && at - s.active_at > idleSeconds * 1000) return 'idle';
    return null;
  };
  const needsStamp: WebSession['needsStamp'] = (s, at = now()) =>
    typeof s.started_at !== 'number' || typeof s.active_at !== 'number' || at - s.active_at >= activityStepMs;
  const needsRefresh: WebSession['needsRefresh'] = (s) => !s.expires_at || now() >= s.expires_at - refreshSkewMs;
  const maxAge: WebSession['maxAge'] = (s, at = now()) => {
    let left = Math.floor((startedAt(s) + absoluteSeconds * 1000 - at) / 1000);
    if (typeof s.refresh_expires_at === 'number') left = Math.min(left, Math.floor((s.refresh_expires_at - at) / 1000));
    return Math.max(0, Math.min(idleSeconds, left));
  };

  // ── refresh with rotation ─────────────────────────────────────────────────────────────────────────────────────
  const refreshInFlight = new Map<string, Promise<TokenOutcome>>();
  const recentRefreshes = new Map<string, { tokens: RefreshedTokens; until: number }>();

  const pruneRecent = (at: number): void => {
    for (const [key, entry] of recentRefreshes) if (entry.until <= at) recentRefreshes.delete(key);
  };

  /**
   * The newest tokens a refresh of `refreshToken` (or of the token it was replaced by, and so on: A→B→C) produced
   * inside the window, and the refresh token at the head of that chain. `tokens` is undefined when nothing is recent.
   */
  const newestRefresh = (refreshToken: string, at: number): { head: string; tokens?: RefreshedTokens } => {
    let head = refreshToken;
    let tokens: RefreshedTokens | undefined;
    const seen = new Set([head]);
    for (;;) {
      const entry = recentRefreshes.get(head);
      if (!entry || entry.until <= at) break;
      tokens = entry.tokens;
      const next = tokens.refresh_token;
      if (seen.has(next)) break; // the server kept the same token: the chain ends here
      seen.add(next);
      head = next;
    }
    return { head, tokens };
  };

  const requestTokens = async (refreshToken: string): Promise<TokenOutcome> => {
    const answer = await ask(() =>
      tokenCall({
        client,
        body: {
          grant_type: 'refresh_token',
          refresh_token: refreshToken,
          client_id: options.auth.clientId,
          ...(options.auth.clientSecret ? { client_secret: options.auth.clientSecret } : {}),
        },
      }),
    );
    if (!answer.ok) {
      console.error('[treato-auth] refresh failed:', answer.error.status);
      // An unreachable Treato ID is a 502 here: try again later, do not sign the person out.
      return isTransientFailure(answer.error.status) ? { kind: 'unavailable' } : { kind: 'expired' };
    }
    const data = answer.data;
    if (typeof data?.access_token !== 'string' || !data.access_token) return { kind: 'unavailable' };
    const tokens: RefreshedTokens = {
      access_token: data.access_token,
      refresh_token: data.refresh_token || refreshToken,
      expires_at: now() + (data.expires_in || 900) * 1000,
    };
    const absolute = data.refresh_absolute_expires_at ? Date.parse(data.refresh_absolute_expires_at) : NaN;
    if (Number.isFinite(absolute)) tokens.refresh_expires_at = absolute;
    recentRefreshes.set(refreshToken, { tokens, until: now() + recentRefreshMs });
    return { kind: 'refreshed', tokens };
  };

  const refresh: WebSession['refresh'] = async (session, opts = {}) => {
    if (!session.refresh_token) return { kind: 'expired' };
    const at = now();
    pruneRecent(at);
    // A request holding a replaced token (A, replaced by B, replaced by C) spends the head of the chain, never a dead one.
    const { head: key, tokens: recentTokens } = newestRefresh(session.refresh_token, at);
    // `fresh`: the account just changed and the claims must be rebuilt now, so tokens cached a moment ago will not do.
    if (opts.fresh) recentRefreshes.delete(key);

    let outcome: TokenOutcome;
    if (recentTokens && !opts.fresh) {
      outcome = { kind: 'refreshed', tokens: recentTokens };
    } else {
      let pending = refreshInFlight.get(key);
      if (!pending) {
        pending = requestTokens(key).finally(() => refreshInFlight.delete(key));
        refreshInFlight.set(key, pending);
      }
      outcome = await pending;
    }
    if (outcome.kind !== 'refreshed') return outcome;
    return { kind: 'refreshed', session: { ...session, ...outcome.tokens } };
  };

  /** The session with the newest tokens a refresh of its refresh token produced in the window, if one did. */
  const withNewestTokens = (s: WebSessionData, at: number): WebSessionData => {
    const { tokens } = newestRefresh(s.refresh_token, at);
    return tokens ? { ...s, ...tokens } : s;
  };

  const cookieFor: WebSession['cookieFor'] = async (s, at = now()) => {
    const stamped: WebSessionData = { ...withNewestTokens(s, at), started_at: startedAt(s), active_at: at };
    return cookie(await sealer.seal(stamped), maxAge(stamped, at));
  };

  /** Whether a session sealed under the old name may still be used: begun before the switch, and the window is open. */
  const oldNameAllowed = (data: WebSessionData): boolean => {
    if (!fallback || typeof data.started_at !== 'number') return false;
    const since = typeof sinceOption === 'function' ? sinceOption() : sinceOption!;
    const at = now();
    if (!Number.isFinite(since) || since > at + FUTURE_SLACK_MS) return false;
    return data.started_at < since && at < since + Math.min(OLD_NAME_WINDOW_MS, absoluteSeconds * 1000);
  };

  /** The cookie's values: under the current name, or (none there) under the old unprefixed name. */
  const cookieValues = (request: Request): { values: string[]; old: boolean } => {
    const values = readCookieValues(request, cookieName);
    if (values.length > 0 || !oldName) return { values, old: false };
    return { values: readCookieValues(request, oldName), old: true };
  };

  const readSource = async (request: Request): Promise<{ data: WebSessionData; old: boolean } | null> => {
    const { values, old } = cookieValues(request);
    if (values.length !== 1) return null;
    try {
      const data = await sealer.unseal<WebSessionData>(values[0]!);
      if (!isSessionData(data)) return null;
      // A value under the old name is only a migration of a session that predates the switch (see `hostPrefixSince`).
      if (old && !oldNameAllowed(data)) return null;
      return { data, old };
    } catch {
      return null;
    }
  };
  const read: WebSession['read'] = async (request) => (await readSource(request))?.data ?? null;

  const resolve: WebSession['resolve'] = async (request) => {
    if (cookieValues(request).values.length === 0) return { status: 'anonymous' };
    const found = await readSource(request);
    if (!found) return { status: 'anonymous', setCookies: clear() };
    const data = found.data;
    const lapsed = lapse(data);
    if (lapsed) return { status: 'ended', reason: lapsed, setCookies: clear() };

    let current = data;
    // A cookie read under the old name is rewritten under the new one (and the old one cleared) on this response.
    let dirty = found.old;
    if (needsRefresh(current)) {
      const out = await refresh(current);
      if (out.kind === 'expired') return { status: 'ended', reason: 'expired', setCookies: clear() };
      if (out.kind === 'unavailable') return { status: 'unavailable' };
      current = out.session;
      dirty = true;
    }

    const resolved: ResolvedOk = {
      status: 'ok',
      session: current,
      accessToken: current.access_token,
      async forceRefresh() {
        const out = await refresh(resolved.session, { fresh: true });
        if (out.kind !== 'refreshed') return out.kind;
        resolved.session = out.session;
        resolved.accessToken = out.session.access_token;
        dirty = true;
        return 'refreshed';
      },
      async commit(response) {
        const at = now();
        const owed = dirty || needsStamp(resolved.session, at) || newestRefresh(resolved.session.refresh_token, at).tokens !== undefined;
        if (!owed) return response;
        return withCookies(response, await cookieFor(resolved.session, at));
      },
    };
    return resolved;
  };

  const revoke: WebSession['revoke'] = async (target) => {
    const given = typeof target === 'string' ? target : target?.refresh_token;
    if (!given) return;
    // The newest token of the chain: an older one may already be dead, and the newest is the live one.
    const refreshToken = newestRefresh(given, now()).head;
    const answer = await ask(() =>
      revokeCall({ client, body: { token: refreshToken, token_type_hint: 'refresh_token', client_id: options.auth.clientId } }),
    );
    if (!answer.ok) console.error('[treato-auth] revoke failed:', answer.error.status);
  };

  return {
    cookieName,
    recentRefreshMs,
    clientId: options.auth.clientId,
    secure,
    now,
    sealerFor: (purpose) => sealer.for(purpose),
    client,
    seal: (data) => sealer.seal(data),
    async unseal(value) {
      const data = await sealer.unseal<WebSessionData>(value);
      if (!isSessionData(data)) throw new SealError('The sealed value is not a session.');
      return data;
    },
    async create(tokens, user) {
      const at = now();
      const session: WebSessionData = {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        expires_at: at + tokens.expires_in * 1000,
        started_at: at,
        active_at: at,
        ...(user ? { user } : {}),
      };
      const absolute = tokens.refresh_absolute_expires_at ? Date.parse(tokens.refresh_absolute_expires_at) : NaN;
      if (Number.isFinite(absolute)) session.refresh_expires_at = absolute;
      const sealed = await sealer.seal(session);
      if (sealed.length > 3800) {
        console.error(`[treato-auth] Cookie value too large (${sealed.length} chars). Browsers drop Set-Cookie above ~4096.`);
      }
      return cookie(sealed, maxAge(session, at));
    },
    clear,
    read,
    lapse,
    needsStamp,
    needsRefresh,
    maxAge,
    cookieFor,
    refresh,
    resolve,
    revoke,
  };
}
