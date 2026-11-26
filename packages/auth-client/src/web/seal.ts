import { base64urlToBytes, bytesToBase64url } from './base64url';

export const MIN_SECRET_LENGTH = 32;

/** The cookie could not be opened: wrong secret or salt, altered, truncated, or not a sealed value at all. */
export class SealError extends Error {
  constructor(message = 'The sealed value could not be opened.') {
    super(message);
    this.name = 'SealError';
  }
}

export interface SealerOptions {
  /** The app's secret, at least 32 characters. Rotating it signs everyone out. */
  secret: string;
  /**
   * Keeps one app's cookies unreadable by another that shares the secret. Default `lullaby-web-session`.
   * An app that sealed with its own salt before (`example-portal-session`, say) passes it to keep people signed in on adoption.
   */
  salt?: string;
}

export interface Sealer {
  seal: (payload: object) => Promise<string>;
  unseal: <T = unknown>(value: string) => Promise<T>;
  /**
   * A sealer for one named use of the same secret (`passkey-mfa`, `oauth-state`…). Its values are bound to that name
   * (AES-GCM additional data), so a value sealed for one use is refused by every other, and it never opens the
   * unversioned legacy format. The key is shared, not derived again. Throws for an empty name and for `session`
   * (the session cookie's own purpose).
   */
  for: (purpose: string) => Sealer;
}

const ITERATIONS = 100_000;
const IV_BYTES = 12;
const TAG_BYTES = 16;
/** The first byte of every value sealed now. Legacy (example-portal) values start with their random IV instead. */
const FORMAT_VERSION = 1;
/** The purpose of the session cookie itself. */
const SESSION_PURPOSE = 'session';

const aad = (purpose: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(`lullaby-seal:v${FORMAT_VERSION}:${purpose}`);

/**
 * Seals a JSON payload with AES-256-GCM under a key derived from the app's secret (PBKDF2, SHA-256,
 * 100 000 rounds), a fresh IV each time: `base64url(0x01 || iv || ciphertext || tag)`, with the purpose of the value
 * as additional authenticated data. The key is derived once per sealer, not per request.
 *
 * Migration: the session sealer (the one `createSealer` returns, purpose `session`) still opens the unversioned
 * `base64url(iv || ciphertext || tag)` format example-portal's session cookie was sealed in, so adopting the package does
 * not sign desks out; it never writes it. A value whose first byte is the version is tried as versioned first and as
 * legacy second (a legacy IV can begin with any byte). Sealers made with `for(purpose)` open versioned values only.
 */
export function createSealer(options: SealerOptions): Sealer {
  if (typeof options.secret !== 'string' || options.secret.length < MIN_SECRET_LENGTH) {
    throw new Error(`The session secret must be at least ${MIN_SECRET_LENGTH} characters.`);
  }
  const salt = new TextEncoder().encode(options.salt ?? 'lullaby-web-session');
  let key: Promise<CryptoKey> | undefined;
  const getKey = (): Promise<CryptoKey> => {
    key ??= crypto.subtle
      .importKey('raw', new TextEncoder().encode(options.secret), { name: 'PBKDF2' }, false, ['deriveKey'])
      .then((material) =>
        crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
          material,
          { name: 'AES-GCM', length: 256 },
          false,
          ['encrypt', 'decrypt'],
        ),
      );
    return key;
  };

  const make = (purpose: string, acceptLegacy: boolean): Sealer => {
    const additionalData = aad(purpose);
    const open = async <T>(iv: Uint8Array, body: Uint8Array, additional?: Uint8Array): Promise<T> => {
      const decrypted = await crypto.subtle.decrypt(
        additional ? { name: 'AES-GCM', iv: iv as Uint8Array<ArrayBuffer>, additionalData: additional as Uint8Array<ArrayBuffer> } : { name: 'AES-GCM', iv: iv as Uint8Array<ArrayBuffer> },
        await getKey(),
        body as Uint8Array<ArrayBuffer>,
      );
      return JSON.parse(new TextDecoder().decode(decrypted)) as T;
    };
    return {
      async seal(payload) {
        const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
        const encrypted = new Uint8Array(
          await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: additionalData }, await getKey(), new TextEncoder().encode(JSON.stringify(payload))),
        );
        const combined = new Uint8Array(1 + IV_BYTES + encrypted.length);
        combined[0] = FORMAT_VERSION;
        combined.set(iv, 1);
        combined.set(encrypted, 1 + IV_BYTES);
        return bytesToBase64url(combined);
      },
      async unseal<T>(value: string): Promise<T> {
        let bytes: Uint8Array;
        try {
          bytes = base64urlToBytes(value);
        } catch {
          throw new SealError();
        }
        if (bytes.length >= 1 + IV_BYTES + TAG_BYTES && bytes[0] === FORMAT_VERSION) {
          try {
            return await open<T>(bytes.slice(1, 1 + IV_BYTES), bytes.slice(1 + IV_BYTES), additionalData);
          } catch {
            // A legacy value can begin with the version byte too: fall through to it when this sealer reads legacy.
            if (!acceptLegacy) throw new SealError();
          }
        }
        if (!acceptLegacy || bytes.length < IV_BYTES + TAG_BYTES) throw new SealError();
        try {
          return await open<T>(bytes.slice(0, IV_BYTES), bytes.slice(IV_BYTES));
        } catch {
          throw new SealError();
        }
      },
      for: (name) => {
        // The session sealer is `make('session', true)`: a purpose sealer under that name would open (and mint) session cookies.
        if (typeof name !== 'string' || name === '' || name === SESSION_PURPOSE) {
          throw new Error(`A sealer purpose must be a non-empty name other than '${SESSION_PURPOSE}'.`);
        }
        return make(name, false);
      },
    };
  };

  return make(SESSION_PURPOSE, true);
}
