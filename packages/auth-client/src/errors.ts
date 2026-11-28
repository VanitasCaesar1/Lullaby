/**
 * The service sends four error body shapes and, from the authentication and rate-limit layers,
 * sometimes no body at all. `AuthApiError` tells them apart by shape:
 *
 * - `nested`: `{"error": {"code", "message", "retry_after_seconds"?}}` (the `/v1/security/*` routes)
 * - `coded`: `{"error": "<code>", "message": "<text>", ...more}` (clients branch on `code`)
 * - `oauth`: `{"error": "<code>", "error_description": "<text>"}` (RFC 6749; `/token`, `/authorize`)
 * - `plain`: `{"error": "<message>"}` (older routes; `message` is the text, there is no code)
 * - `empty`: no JSON body (a 401, 403 or 429 from a middleware layer; `retryAfterSeconds` comes
 *   from `Retry-After`)
 * - `unknown`: a body that is none of the above
 *
 * An OAuth error with no `error_description` has the plain shape and is reported as `plain`.
 */
export type AuthErrorKind = 'nested' | 'coded' | 'oauth' | 'plain' | 'empty' | 'unknown';

export interface AuthErrorInit {
  status: number;
  /** The parsed JSON body, the raw text of a body that is not JSON, or undefined. */
  body?: unknown;
  /** The `Retry-After` header, in seconds, when the response had one. */
  retryAfterSeconds?: number;
}

export class AuthApiError extends Error {
  readonly kind: AuthErrorKind;
  readonly status: number;
  /** Machine-readable code: `nested`, `coded` and `oauth` bodies have one. */
  readonly code: string | undefined;
  /** `oauth` only: `error_description`. */
  readonly description: string | undefined;
  readonly retryAfterSeconds: number | undefined;
  /** The fields of a `coded` body besides `error` and `message` (a count, `oldest_available`). */
  readonly fields: Readonly<Record<string, unknown>>;
  /** The body as it arrived. */
  readonly body: unknown;

  constructor(init: AuthErrorInit) {
    const parsed = classify(init.body);
    super(parsed.message ?? `Request failed with status ${init.status}`);
    this.name = 'AuthApiError';
    this.status = init.status;
    this.kind = parsed.kind;
    this.code = parsed.code;
    this.description = parsed.description;
    this.fields = parsed.fields;
    this.body = init.body;
    this.retryAfterSeconds = parsed.retryAfterSeconds ?? init.retryAfterSeconds;
  }

  /**
   * Whether a 401 refuses the access token itself (refresh once and retry), rather than answering
   * the request (a wrong password or code). Lullaby's middleware sends a bare 401, which its
   * outermost layer (`json_for_bare_errors`) fills with exactly
   * `{"error":"unauthorized","message":"Unauthorized"}` (before the one error shape, exactly
   * `{"error":"Unauthorized"}`, still accepted until 0.6.0); an empty body (a proxy) and
   * `token_stale` count too. Any other body, such as a 401 with another code, is an answer.
   */
  get isTokenRefusal(): boolean {
    if (this.status !== 401) return false;
    if (this.kind === 'empty' || this.isTokenStale) return true;
    const body = this.body;
    if (typeof body !== 'object' || body === null || Array.isArray(body)) return false;
    const record = body as Record<string, unknown>;
    const keys = Object.keys(record).sort().join(',');
    // The one error shape (Lullaby 0.x with the error contract).
    if (keys === 'error,message' && record.error === 'unauthorized') return true;
    // The older filler. Removed in 0.6.0.
    return keys === 'error' && record.error === 'Unauthorized';
  }

  /** Whether this is the `token_stale` refusal (in any of the shapes that can carry it). */
  get isTokenStale(): boolean {
    return this.status === 401 && this.code === 'token_stale';
  }
}

interface Classified {
  kind: AuthErrorKind;
  code?: string;
  message?: string;
  description?: string;
  retryAfterSeconds?: number;
  fields: Record<string, unknown>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function classify(body: unknown): Classified {
  if (body === undefined || body === null || body === '') return { kind: 'empty', fields: {} };
  if (!isRecord(body)) return { kind: 'unknown', fields: {} };
  const error = body.error;
  if (isRecord(error) && typeof error.code === 'string') {
    return {
      kind: 'nested',
      code: error.code,
      message: typeof error.message === 'string' ? error.message : undefined,
      retryAfterSeconds:
        typeof error.retry_after_seconds === 'number' ? error.retry_after_seconds : undefined,
      fields: {},
    };
  }
  if (typeof error === 'string') {
    if (typeof body.error_description === 'string') {
      return {
        kind: 'oauth',
        code: error,
        message: body.error_description,
        description: body.error_description,
        fields: {},
      };
    }
    if (typeof body.message === 'string') {
      const { error: _code, message: _message, ...fields } = body;
      return { kind: 'coded', code: error, message: body.message, fields };
    }
    return { kind: 'plain', message: error, fields: {} };
  }
  return { kind: 'unknown', fields: {} };
}

/** Reads a failed response into an `AuthApiError`. The body is consumed. */
export async function errorFromResponse(response: Response): Promise<AuthApiError> {
  const text = await response.text().catch(() => '');
  let body: unknown = text === '' ? undefined : text;
  if (text !== '') {
    try {
      body = JSON.parse(text);
    } catch {
      // not JSON: keep the text
    }
  }
  const retryAfter = Number(response.headers.get('retry-after'));
  return new AuthApiError({
    status: response.status,
    body,
    retryAfterSeconds: Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : undefined,
  });
}
