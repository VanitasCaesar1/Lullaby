import type { Tokens } from '../refresh';

/** What the native adapter holds for a session. `Tokens` plus what the apps keep beside them. */
export interface NativeTokens extends Tokens {
  /** When the access token ends, in epoch milliseconds. Unknown (`undefined`) means "use it until a 401 refuses it". */
  expiresAt?: number;
  sessionId?: string;
  userId?: string;
  /** example-health's refresh (`refreshEndpoint: 'oauth'`): when the refresh token's session ends for good (ISO time). */
  refreshAbsoluteExpiresAt?: string;
  /** example-health's refresh: the rotation family, for support and for telling a replayed token apart. */
  refreshFamilyId?: string;
  /**
   * example-health's refresh: the `Idempotency-Key` of the refresh now owed. Written before the request, so a refresh
   * whose answer was lost is asked again with the same key (Lullaby then returns the successor it already minted
   * instead of treating the retry as a stolen token); replaced after every success.
   */
  pendingRefreshAttemptId?: string;
  /** example-health's record (`healthV1Codec`): when the person signed in (ISO time with an offset). Kept as it is; the app sets it. */
  authenticatedAt?: string;
  /** example-health's record: how strongly the sign-in was proven. Kept as it is; the app sets it. */
  assuranceLevel?: 'baseline' | 'strong';
}

/** Where the session lives. The adapter reads and writes only through this. */
export interface TokenStore {
  /** The session now held, or `null` when signed out. */
  read(): Promise<NativeTokens | null>;
  write(tokens: NativeTokens): Promise<void>;
  clear(): Promise<void>;
}

/** The part of `expo-secure-store` this package uses: pass `import * as SecureStore from 'expo-secure-store'`. */
export interface SecureStoreLike {
  getItemAsync(key: string, options?: unknown): Promise<string | null>;
  setItemAsync(key: string, value: string, options?: unknown): Promise<void>;
  deleteItemAsync(key: string, options?: unknown): Promise<void>;
}

/** How a session becomes the string kept in the keychain, and back. `decode` answers `null` for anything it cannot use. */
export interface TokenCodec {
  encode(tokens: NativeTokens, options: { persistAccessToken: boolean }): string;
  decode(raw: string): NativeTokens | null;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const str = (value: unknown): string | undefined => (typeof value === 'string' && value !== '' ? value : undefined);
const num = (value: unknown): number | undefined => (typeof value === 'number' && Number.isFinite(value) ? value : undefined);

function parseJson(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** The default format: `{ v: 1, accessToken?, refreshToken, expiresAt?, sessionId?, userId? }`. */
export const defaultTokenCodec: TokenCodec = {
  encode(tokens, { persistAccessToken }) {
    return JSON.stringify({
      v: 1,
      ...(persistAccessToken ? { accessToken: tokens.accessToken, expiresAt: tokens.expiresAt } : {}),
      refreshToken: tokens.refreshToken,
      sessionId: tokens.sessionId,
      userId: tokens.userId,
      refreshAbsoluteExpiresAt: tokens.refreshAbsoluteExpiresAt,
      refreshFamilyId: tokens.refreshFamilyId,
      pendingRefreshAttemptId: tokens.pendingRefreshAttemptId,
    });
  },
  decode(raw) {
    const body = parseJson(raw);
    const refreshToken = str(body?.refreshToken);
    if (!body || !refreshToken) return null;
    return {
      accessToken: str(body.accessToken) ?? '',
      refreshToken,
      ...(num(body.expiresAt) !== undefined ? { expiresAt: num(body.expiresAt) } : {}),
      ...(str(body.sessionId) ? { sessionId: str(body.sessionId) } : {}),
      ...(str(body.userId) ? { userId: str(body.userId) } : {}),
      ...(str(body.refreshAbsoluteExpiresAt) ? { refreshAbsoluteExpiresAt: str(body.refreshAbsoluteExpiresAt) } : {}),
      ...(str(body.refreshFamilyId) ? { refreshFamilyId: str(body.refreshFamilyId) } : {}),
      ...(str(body.pendingRefreshAttemptId) ? { pendingRefreshAttemptId: str(body.pendingRefreshAttemptId) } : {}),
    };
  },
};

const HEALTH_FIELDS = ['schemaVersion', 'refreshToken', 'sessionId', 'refreshFamilyId', 'refreshAbsoluteExpiresAt', 'authenticatedAt', 'assuranceLevel', 'pendingRefreshAttemptId'];
/** What zod's `datetime({ offset: true })` accepts in Health's schema: ISO 8601 with a `Z` or a numeric offset. */
const isoWithOffset = (value: unknown): value is string =>
  typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$/.test(value) && !Number.isNaN(Date.parse(value));

/**
 * example-health's `SecureSessionRecordV1` (`auth.session.v1`): `{ schemaVersion: 1, refreshToken, sessionId,
 * refreshFamilyId, refreshAbsoluteExpiresAt, authenticatedAt, assuranceLevel, pendingRefreshAttemptId | null }`, written
 * in that key order, exactly the fields Health's strict schema allows. A record Health wrote decodes and re-encodes to the
 * same string. The access token and expiry are not part of it (Health keeps them in memory), so a decoded session has no
 * access token and the first call refreshes.
 *
 * `decode` answers `null` for whatever Health's own schema would call malformed (another `schemaVersion`, an extra key, a
 * missing field, an attempt id under 32 characters). `encode` throws, naming the field, for a session that lacks one of the
 * five facts the record needs (the sign-in sets `authenticatedAt` and `assuranceLevel`: write them through your `TokenStore`
 * or the `extra` of `acceptTokens`); an attempt id under 32 characters is written as `null` rather than as a record Health
 * would reject, so use a `randomId` of at least 32 characters (the default is 36).
 *
 * It maps the record only. Health's installation-epoch item (`auth.installation-epoch.v1`, the reinstall check) is
 * `SecureCredentialStore`'s: keep that store, and use this codec inside a `TokenStore` over it (see the README).
 */
export const healthV1Codec: TokenCodec = {
  encode(tokens) {
    const need = (field: 'sessionId' | 'refreshFamilyId' | 'refreshAbsoluteExpiresAt' | 'authenticatedAt' | 'assuranceLevel'): string => {
      const value = tokens[field];
      if (!value) throw new Error(`healthV1Codec: the session has no ${field}, which example-health's record requires.`);
      return value;
    };
    const attempt = tokens.pendingRefreshAttemptId;
    return JSON.stringify({
      schemaVersion: 1,
      refreshToken: tokens.refreshToken,
      sessionId: need('sessionId'),
      refreshFamilyId: need('refreshFamilyId'),
      refreshAbsoluteExpiresAt: need('refreshAbsoluteExpiresAt'),
      authenticatedAt: need('authenticatedAt'),
      assuranceLevel: need('assuranceLevel'),
      pendingRefreshAttemptId: attempt && attempt.length >= 32 ? attempt : null,
    });
  },
  decode(raw) {
    const body = parseJson(raw);
    if (!body || body.schemaVersion !== 1) return null;
    if (Object.keys(body).some((key) => !HEALTH_FIELDS.includes(key))) return null;
    const refreshToken = str(body.refreshToken);
    const sessionId = str(body.sessionId);
    const refreshFamilyId = str(body.refreshFamilyId);
    const pending = body.pendingRefreshAttemptId;
    if (!refreshToken || !sessionId || !refreshFamilyId) return null;
    if (!isoWithOffset(body.refreshAbsoluteExpiresAt) || !isoWithOffset(body.authenticatedAt)) return null;
    if (body.assuranceLevel !== 'baseline' && body.assuranceLevel !== 'strong') return null;
    if (pending !== null && !(typeof pending === 'string' && pending.length >= 32)) return null;
    return {
      accessToken: '',
      refreshToken,
      sessionId,
      refreshFamilyId,
      refreshAbsoluteExpiresAt: body.refreshAbsoluteExpiresAt,
      authenticatedAt: body.authenticatedAt,
      assuranceLevel: body.assuranceLevel,
      ...(pending ? { pendingRefreshAttemptId: pending } : {}),
    };
  },
};

/**
 * What the legacy format holds for "no access token yet". example-mobile-legacy's own schema wants a non-empty `access_token`
 * and a numeric `expires_at`; the placeholder, with `expires_at: 0`, makes that app refresh before using it, and
 * `decode` turns the pair back into "none".
 */
const LEGACY_NO_ACCESS_TOKEN = 'lullaby-refresh-needed';

/**
 * example-mobile-legacy's stored session (`access_token`, `refresh_token`, `expires_at` in ms, `user_id`, `token_type`), so that
 * adopting the package does not sign doctors out. Reads and writes those field names; `session_id` is not stored here
 * (the doctor app keeps it in MMKV), so it is not written. Every record written parses with m-new's own schema (a
 * non-empty `access_token`, a numeric `expires_at`), so rolling back to a build without this package keeps people signed
 * in: a session with no access token or no known expiry is written as already expired, and the old app refreshes it.
 */
export const legacySnakeCaseCodec: TokenCodec = {
  encode(tokens) {
    const hasAccessToken = tokens.accessToken !== '';
    return JSON.stringify({
      access_token: hasAccessToken ? tokens.accessToken : LEGACY_NO_ACCESS_TOKEN,
      refresh_token: tokens.refreshToken,
      expires_at: hasAccessToken && tokens.expiresAt !== undefined ? tokens.expiresAt : 0,
      token_type: 'Bearer',
      user_id: tokens.userId,
      stored_at: Date.now(),
    });
  },
  decode(raw) {
    const body = parseJson(raw);
    const refreshToken = str(body?.refresh_token);
    if (!body || !refreshToken) return null;
    const placeholder = body.access_token === LEGACY_NO_ACCESS_TOKEN;
    return {
      accessToken: placeholder ? '' : (str(body.access_token) ?? ''),
      refreshToken,
      ...(num(body.expires_at) !== undefined && !(placeholder && body.expires_at === 0) ? { expiresAt: num(body.expires_at) } : {}),
      ...(str(body.session_id) ? { sessionId: str(body.session_id) } : {}),
      ...(str(body.user_id) ? { userId: str(body.user_id) } : {}),
    };
  },
};

/** A session in memory only: tests, and apps that keep nothing across launches. */
export function createMemoryTokenStore(initial?: NativeTokens): TokenStore {
  let held: NativeTokens | null = initial ? { ...initial } : null;
  return {
    read: async () => (held ? { ...held } : null),
    write: async (tokens) => {
      held = { ...tokens };
    },
    clear: async () => {
      held = null;
    },
  };
}

export interface SecureTokenStoreOptions {
  /** `import * as SecureStore from 'expo-secure-store'`. */
  secureStore: SecureStoreLike;
  /** The keychain key (default `lullaby_tokens`). */
  key?: string;
  /**
   * Passed to every `getItemAsync`, `setItemAsync` and `deleteItemAsync`: `{ keychainService, keychainAccessible }`. An
   * item stored under a `keychainService` is found only with the same one.
   */
  options?: unknown;
  /** The stored format (default `defaultTokenCodec`). */
  codec?: TokenCodec;
  /**
   * Keep the access token out of the keychain (default `true`: keep it). With `false` only the refresh token survives a
   * restart; the first call after a cold start refreshes. The access token is still held in memory for the process.
   */
  persistAccessToken?: boolean;
}

/**
 * The session in the keychain through `expo-secure-store`, with one in-memory copy so that the several requests a cold
 * start fans out make one keychain read. Only this store touches its key, so the copy stays right for the life of the
 * JS process. A read that began before a write or clear cannot put its older value into the copy; a write or clear
 * that fails forgets the copy so that storage decides on the next read.
 */
export function createSecureTokenStore(config: SecureTokenStoreOptions): TokenStore {
  const { secureStore } = config;
  const key = config.key ?? 'lullaby_tokens';
  const codec = config.codec ?? defaultTokenCodec;
  const persistAccessToken = config.persistAccessToken ?? true;
  const storageOptions = config.options;

  /** `undefined`: not read yet. `null`: read, and signed out. */
  let cache: NativeTokens | null | undefined;
  let generation = 0;
  let reading: Promise<NativeTokens | null> | undefined;

  const readFromStorage = async (): Promise<NativeTokens | null> => {
    const raw = await secureStore.getItemAsync(key, storageOptions);
    return raw ? codec.decode(raw) : null;
  };

  return {
    async read() {
      for (;;) {
        if (cache !== undefined) return cache ? { ...cache } : null;
        const startedAt = generation;
        reading ??= readFromStorage().finally(() => {
          reading = undefined;
        });
        const value = await reading;
        if (startedAt === generation) {
          cache = value;
          return value ? { ...value } : null;
        }
        // A write or clear landed while we waited; what we read may be older than it, so look again.
      }
    },
    async write(tokens) {
      generation += 1; // reads already in flight predate this write
      const copy = { ...tokens };
      try {
        await secureStore.setItemAsync(key, codec.encode(copy, { persistAccessToken }), storageOptions);
      } catch (error) {
        generation += 1;
        cache = undefined;
        throw error;
      }
      generation += 1;
      cache = copy;
    },
    async clear() {
      generation += 1;
      cache = null; // synchronously, so no read serves the old session while the delete runs
      try {
        await secureStore.deleteItemAsync(key, storageOptions);
      } catch (error) {
        generation += 1;
        cache = undefined;
        throw error;
      }
    },
  };
}
