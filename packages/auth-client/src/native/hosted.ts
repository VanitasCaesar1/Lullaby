import { oauthToken } from '../generated/sdk.gen';
import { AuthApiError } from '../errors';
import { createClient, createConfig } from '../generated/client';
import { typeErrors } from '../client';
import type { NativeAuth } from './session';
import type { NativeTokens, SecureStoreLike } from './storage';

/** Randomness and SHA-256, for PKCE. `webCrypto()` where `crypto.subtle` exists; `expoCrypto(Crypto)` in an Expo app. */
export interface CryptoProvider {
  randomBytes(length: number): Promise<Uint8Array>;
  /** base64url (no padding) of the SHA-256 of the string's UTF-8 bytes. */
  sha256Base64Url(input: string): Promise<string>;
}

export function bytesToBase64url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

/** The platform's Web Crypto (Node, browsers, Hermes with `crypto.subtle`). */
export function webCrypto(source: Crypto = globalThis.crypto): CryptoProvider {
  return {
    randomBytes: async (length) => source.getRandomValues(new Uint8Array(length)),
    sha256Base64Url: async (input) => bytesToBase64url(new Uint8Array(await source.subtle.digest('SHA-256', new TextEncoder().encode(input)))),
  };
}

/** `import * as Crypto from 'expo-crypto'`: the part this uses. */
export interface ExpoCryptoLike {
  getRandomBytesAsync(length: number): Promise<Uint8Array>;
  digestStringAsync(algorithm: never, data: string, options: { encoding: never }): Promise<string>;
  CryptoDigestAlgorithm: { SHA256: unknown };
  CryptoEncoding: { BASE64: unknown };
}

export function expoCrypto(Crypto: ExpoCryptoLike): CryptoProvider {
  return {
    randomBytes: (length) => Crypto.getRandomBytesAsync(length),
    sha256Base64Url: async (input) =>
      (await Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256 as never, input, { encoding: Crypto.CryptoEncoding.BASE64 as never }))
        .replaceAll('+', '-')
        .replaceAll('/', '_')
        .replaceAll('=', ''),
  };
}

/** Where the sign-in in progress is kept: memory, or the keychain so that it survives the app being killed behind the browser. */
export interface KeyValue {
  get(): Promise<string | null>;
  set(value: string): Promise<void>;
  delete(): Promise<void>;
}

export function createMemoryKeyValue(): KeyValue {
  let held: string | null = null;
  return {
    get: async () => held,
    set: async (value) => {
      held = value;
    },
    delete: async () => {
      held = null;
    },
  };
}

/** `options` (`{ keychainService, keychainAccessible }`) goes to every get, set and delete. */
export function createSecureKeyValue(config: { secureStore: SecureStoreLike; key?: string; options?: unknown }): KeyValue {
  const key = config.key ?? 'treato_oauth_transaction';
  return {
    get: () => config.secureStore.getItemAsync(key, config.options),
    set: (value) => config.secureStore.setItemAsync(key, value, config.options),
    delete: () => config.secureStore.deleteItemAsync(key, config.options),
  };
}

export type HostedFlowErrorCode =
  | 'no_transaction'
  | 'expired'
  | 'state_mismatch'
  | 'issuer_mismatch'
  | 'wrong_redirect'
  | 'missing_code'
  /** The person said no at Treato ID's page (`access_denied`). */
  | 'cancelled'
  /** Treato ID's own `error` parameter, carried through (`server_error`, `login_required`…). */
  | (string & {});

/** The browser came back with something that cannot be trusted or did not succeed. Nothing was exchanged or stored. */
export class HostedFlowError extends Error {
  readonly code: HostedFlowErrorCode;
  readonly description: string | undefined;

  constructor(code: HostedFlowErrorCode, message: string, description?: string) {
    super(message);
    this.name = 'HostedFlowError';
    this.code = code;
    this.description = description;
  }
}

/** Where the app goes after the flow, as plain data: a route name and ids, never a URL that came from outside. */
export type ReturnTo = Record<string, string | number | boolean | null>;

export interface HostedBegin {
  scope?: string;
  returnTo?: ReturnTo;
  /** More authorize parameters (`login_hint`, `prompt`). `state`, `code_challenge` and the like cannot be overridden. */
  params?: Record<string, string>;
}

export interface HostedResult {
  code: string;
  verifier: string;
  redirectUri: string;
  returnTo: ReturnTo | null;
  /**
   * This sign-in's `Idempotency-Key` for the code exchange, made by `begin`. treato-health's token endpoint requires one
   * and, given the same key again, returns the tokens it already minted (a lost answer is recoverable). Pass the same
   * result to `exchange` again to retry.
   */
  attemptId?: string;
}

interface Transaction {
  v: 1;
  verifier: string;
  state: string;
  attemptId?: string;
  redirectUri: string;
  issuer: string;
  expiresAt: number;
  returnTo: ReturnTo | null;
}

export interface HostedFlowOptions {
  auth: NativeAuth;
  /** Treato ID's origin (also the `iss` Treato ID sends back). */
  baseUrl: string;
  clientId: string;
  /** The deep link Treato ID returns to (`treatohealth://auth/callback`, or the app's universal link). */
  redirectUri: string;
  /** `createMemoryKeyValue()` or `createSecureKeyValue({ secureStore })`. */
  store: KeyValue;
  crypto: CryptoProvider;
  /** Refuse a return that carries no `iss` (RFC 9207). A return that names another issuer is always refused. */
  requireIssuer?: boolean;
  /** How long a sign-in may take before the return is refused (default 5 minutes). */
  ttlMs?: number;
  now?: () => number;
}

export type BrowserOutcome = { type: string; url?: string };

export interface HostedFlow {
  /** Starts a sign-in: keeps a new verifier and state, and gives the URL to open in the system browser. Replaces any one before. */
  begin(options?: HostedBegin): Promise<{ url: string; state: string }>;
  /**
   * Checks the deep link that came back and spends the transaction (whatever the outcome). Refuses, with a
   * `HostedFlowError`, a return whose `state` is not the one kept, that names another issuer, that has expired, or that
   * carries an `error`. Never talks to the network. The same link delivered twice at once (Android can) gets the same
   * result, not a second one; a link after the first has settled finds no transaction.
   */
  complete(url: string): Promise<HostedResult>;
  /**
   * Trades the code and verifier for tokens at `/oauth/token`, with the transaction's `Idempotency-Key`, and stores them.
   * A dropped connection is retried once with the same key. The same result is exchanged once: asking again while it runs,
   * or after it succeeded, gives the same tokens, and after a failure asks again with the same key.
   */
  exchange(result: HostedResult): Promise<NativeTokens>;
  /**
   * `begin`, the browser (`expo-web-browser`'s `openAuthSessionAsync`), `complete`, `exchange`. A dismissed browser is
   * `{ status: 'cancel' }` and leaves nothing kept.
   */
  signIn(options: HostedBegin & { openAuthSession: (url: string, redirectUri: string) => Promise<BrowserOutcome> }): Promise<
    { status: 'signed_in'; tokens: NativeTokens; returnTo: ReturnTo | null } | { status: 'cancel' }
  >;
  /**
   * The transaction kept, if any and not expired (for resuming after the app was killed behind the browser). The PKCE
   * verifier is not part of it: it leaves the store only inside `complete`'s result.
   */
  peek(): Promise<{ state: string; returnTo: ReturnTo | null } | null>;
  /** Drops the transaction. */
  clear(): Promise<void>;
}

/** Whether `url` is the app's redirect (same scheme, host and path), whatever its query. Use it in a `Linking` listener. */
export function isRedirectTo(url: string, redirectUri: string): boolean {
  try {
    const a = new URL(url);
    const b = new URL(redirectUri);
    return a.protocol === b.protocol && a.host === b.host && a.pathname.replace(/\/+$/, '') === b.pathname.replace(/\/+$/, '');
  } catch {
    return false;
  }
}

/** Constant-time on the common length; the lengths of the two states are not secret. */
function sameString(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function createHostedFlow(config: HostedFlowOptions): HostedFlow {
  const now = config.now ?? Date.now;
  const ttl = config.ttlMs ?? 5 * 60_000;
  const issuer = config.baseUrl.replace(/\/+$/, '');
  // through the adapter's transport: `X-Treato-Client`, the app's device headers, the timeout
  const tokenClient = createClient(createConfig({ baseUrl: issuer, throwOnError: true, fetch: config.auth.rawFetch }));
  typeErrors(tokenClient);

  const load = async (): Promise<Transaction | null> => {
    const raw = await config.store.get();
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as Partial<Transaction>;
      if (parsed?.v === 1 && typeof parsed.verifier === 'string' && typeof parsed.state === 'string' && typeof parsed.expiresAt === 'number') {
        return parsed as Transaction;
      }
    } catch {
      // unreadable: treated as none
    }
    return null;
  };
  const random = async (bytes: number) => bytesToBase64url(await config.crypto.randomBytes(bytes));

  const begin: HostedFlow['begin'] = async (options = {}) => {
    const verifier = await random(32); // 43 characters
    const state = await random(32);
    const transaction: Transaction = {
      v: 1,
      verifier,
      state,
      attemptId: await random(24), // 32 characters
      redirectUri: config.redirectUri,
      issuer,
      expiresAt: now() + ttl,
      returnTo: options.returnTo ?? null,
    };
    await config.store.set(JSON.stringify(transaction));
    const url = new URL(`${issuer}/oauth/authorize`);
    for (const [name, value] of Object.entries(options.params ?? {})) url.searchParams.set(name, value);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', config.clientId);
    url.searchParams.set('redirect_uri', config.redirectUri);
    url.searchParams.set('code_challenge', await config.crypto.sha256Base64Url(verifier));
    url.searchParams.set('code_challenge_method', 'S256');
    url.searchParams.set('state', state);
    if (options.scope) url.searchParams.set('scope', options.scope);
    return { url: url.toString(), state };
  };

  const completeOnce = async (link: string): Promise<HostedResult> => {
    if (!isRedirectTo(link, config.redirectUri)) throw new HostedFlowError('wrong_redirect', 'That link is not this sign-in\'s return.');
    const transaction = await load();
    if (!transaction) throw new HostedFlowError('no_transaction', 'There is no sign-in in progress.');
    // From here the transaction is spent, whatever happens: a state that does not match gets no second guess.
    await config.store.delete();
    const params = new URL(link).searchParams;
    const returned = params.get('state') ?? '';
    if (!returned || !sameString(returned, transaction.state)) {
      throw new HostedFlowError('state_mismatch', 'The sign-in did not come back from Treato.');
    }
    if (transaction.expiresAt <= now()) throw new HostedFlowError('expired', 'The sign-in took too long. Start it again.');
    const iss = params.get('iss');
    if ((iss === null && config.requireIssuer) || (iss !== null && iss.replace(/\/+$/, '') !== transaction.issuer)) {
      throw new HostedFlowError('issuer_mismatch', 'The sign-in did not come from Treato.');
    }
    const error = params.get('error');
    if (error) {
      const description = params.get('error_description') ?? undefined;
      throw new HostedFlowError(error === 'access_denied' ? 'cancelled' : error, description ?? 'The sign-in did not finish.', description);
    }
    const code = params.get('code');
    if (!code) throw new HostedFlowError('missing_code', 'The sign-in came back without a code.');
    return {
      code,
      verifier: transaction.verifier,
      redirectUri: transaction.redirectUri,
      returnTo: transaction.returnTo,
      ...(transaction.attemptId ? { attemptId: transaction.attemptId } : {}),
    };
  };

  /** Returns being completed now, by the `state` they carry: a doubled deep link joins the first instead of racing it. */
  const completing = new Map<string, Promise<HostedResult>>();
  const complete: HostedFlow['complete'] = (link) => {
    let state = '';
    try {
      state = new URL(link).searchParams.get('state') ?? '';
    } catch {
      // completeOnce refuses it
    }
    const running = state ? completing.get(state) : undefined;
    if (running) return running;
    const started = completeOnce(link);
    if (state) {
      completing.set(state, started);
      const done = () => {
        if (completing.get(state) === started) completing.delete(state);
      };
      started.then(done, done);
    }
    return started;
  };

  /** Exchanges in flight or done, by result: one result is one exchange. */
  const exchanges = new WeakMap<HostedResult, Promise<NativeTokens>>();
  /** A result that came without an attempt id (built by hand) gets one, kept for as long as the object lives. */
  const attempts = new WeakMap<HostedResult, string>();

  const exchangeOnce = async (result: HostedResult): Promise<NativeTokens> => {
    let attemptId = result.attemptId ?? attempts.get(result);
    if (!attemptId) {
      attemptId = await random(24);
      attempts.set(result, attemptId);
    }
    const call = () =>
      oauthToken({
        client: tokenClient,
        body: {
          grant_type: 'authorization_code',
          code: result.code,
          code_verifier: result.verifier,
          client_id: config.clientId,
          redirect_uri: result.redirectUri,
        },
        headers: { 'Idempotency-Key': attemptId },
        throwOnError: true,
      });
    let data;
    try {
      ({ data } = await call());
    } catch (first) {
      // No answer from Treato ID: the code may be spent already. The same key gets the tokens it minted back.
      if (first instanceof AuthApiError) throw first;
      ({ data } = await call());
    }
    return config.auth.acceptTokens(data);
  };

  const exchange: HostedFlow['exchange'] = (result) => {
    const known = exchanges.get(result);
    if (known) return known;
    const started = exchangeOnce(result);
    exchanges.set(result, started);
    started.catch(() => {
      if (exchanges.get(result) === started) exchanges.delete(result); // a failure may be asked again
    });
    return started;
  };

  const signIn: HostedFlow['signIn'] = async ({ openAuthSession, ...options }) => {
    const started = await begin(options);
    let outcome: BrowserOutcome;
    try {
      outcome = await openAuthSession(started.url, config.redirectUri);
    } catch (error) {
      await config.store.delete();
      throw error;
    }
    if (outcome.type !== 'success' || !outcome.url) {
      await config.store.delete();
      return { status: 'cancel' };
    }
    const result = await complete(outcome.url);
    const tokens = await exchange(result);
    return { status: 'signed_in', tokens, returnTo: result.returnTo };
  };

  const peek: HostedFlow['peek'] = async () => {
    const transaction = await load();
    if (!transaction || transaction.expiresAt <= now()) return null;
    return { state: transaction.state, returnTo: transaction.returnTo };
  };

  return { begin, complete, exchange, signIn, peek, clear: () => config.store.delete() };
}
