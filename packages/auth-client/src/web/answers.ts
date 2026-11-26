/**
 * One way to ask Treato ID and one way to answer the browser. A route asks with `ask(...)`, which settles to
 * `{ ok, data }` or `{ ok: false, error }` (an `AuthApiError` whatever shape Treato ID's refusal had: health, coded,
 * OAuth, plain, or no body at all), and answers the browser with `refusal(...)`: `{ error: string, code? }`, the status
 * Treato ID gave, and `Retry-After` when it sent one.
 */
import { AuthApiError } from '../errors';

export type Answer<T> = { ok: true; data: T; status: number } | { ok: false; error: AuthApiError };

export interface Settled<T> {
  data?: T;
  error?: unknown;
  response?: Response;
}

const UNREACHABLE = new AuthApiError({
  status: 502,
  body: { error: 'auth_unreachable', message: 'Treato ID did not answer.' },
});

function asApiError(error: unknown, status: number): AuthApiError {
  return error instanceof AuthApiError ? error : new AuthApiError({ status, body: error });
}

/**
 * Run one generated call and settle it: a success with its data, or an `AuthApiError`. A network failure is a 502
 * `auth_unreachable`, so a route has one failure path.
 */
export async function ask<T>(run: () => Promise<Settled<T>>): Promise<Answer<T>> {
  try {
    const out = await run();
    // The generated client does not throw when fetch fails: it settles `{ error: TypeError, response: undefined }`.
    if (!out.response) return { ok: false, error: UNREACHABLE };
    const status = out.response.status;
    if (out.error !== undefined || !out.response.ok) return { ok: false, error: asApiError(out.error, status) };
    return { ok: true, data: out.data as T, status };
  } catch (error) {
    if (error instanceof AuthApiError) return { ok: false, error };
    return { ok: false, error: UNREACHABLE };
  }
}

/** The text of a refusal that has one (`health`, `coded`, `oauth`, `plain`); `undefined` for an empty or unknown body. */
export function upstreamText(error: AuthApiError): string | undefined {
  if (error.kind === 'empty' || error.kind === 'unknown') return undefined;
  return error.message || undefined;
}

/** Whether Treato ID refused with this code (`code` of a coded, health or OAuth body, or the text of a plain one). */
export function refusedWith(error: AuthApiError, code: string): boolean {
  return error.code === code || (error.kind === 'plain' && error.message === code);
}

/** The machine-readable code of a refusal: its own `code`, or a plain body that is itself a snake_case code. */
export function codeOf(error: AuthApiError): string | undefined {
  if (error.code) return error.code;
  if (error.kind === 'plain' && /^[a-z][a-z0-9_]*$/.test(error.message)) return error.message;
  return undefined;
}

export const TOO_MANY = 'Too many attempts. Please wait a moment and try again.';

export interface RefusalOptions {
  /** What to say when nothing more specific applies. */
  fallback: string;
  /** Say this for a 429 (default: `TOO_MANY`). */
  tooMany?: string;
  /** Use Treato ID's own sentence when it sent one (default: no, say `fallback`). */
  upstream?: boolean;
  /** Replace the sentence for a status. */
  byStatus?: Record<number, string>;
  /** A code the page branches on. */
  code?: string;
  /** More fields the page for this route reads. */
  extra?: Record<string, unknown>;
  /** Answer with this status instead of Treato ID's. */
  status?: number;
}

/** The sentence for this refusal. */
export function sentence(error: AuthApiError, options: RefusalOptions): string {
  if (options.byStatus?.[error.status]) return options.byStatus[error.status]!;
  if (error.status === 429) return options.tooMany ?? TOO_MANY;
  if (options.upstream) {
    const text = upstreamText(error);
    if (text) return text;
  }
  return options.fallback;
}

/** `Retry-After` for a response built from a failed answer, when Treato ID sent one (and only then). */
export function retryAfterHeaders(answer: Answer<unknown>): Record<string, string> {
  if (answer.ok || !answer.error.retryAfterSeconds) return {};
  return { 'Retry-After': String(answer.error.retryAfterSeconds) };
}

/** The one answer a route gives the browser when Treato ID refuses. */
export function refusal(error: AuthApiError, options: RefusalOptions): Response {
  const headers = new Headers({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  if (error.retryAfterSeconds) headers.set('Retry-After', String(error.retryAfterSeconds));
  const body: Record<string, unknown> = { error: sentence(error, options), ...options.extra };
  if (options.code) body.code = options.code;
  const wanted = options.status ?? error.status;
  const status = wanted >= 400 && wanted < 600 ? wanted : 502;
  return new Response(JSON.stringify(body), { status, headers });
}

/** A route's last line of defence: anything it did not expect is a 500 with this sentence, never a stack trace. */
export async function guarded(fallback: string, run: () => Promise<Response>): Promise<Response> {
  try {
    return await run();
  } catch (error) {
    console.error('[treato-auth] route failed:', error);
    return Response.json({ error: fallback }, { status: 500, headers: { 'Cache-Control': 'no-store' } });
  }
}

/** The claims of a JWT, read without checking the signature (the value came from Treato ID over TLS). `{}` if unreadable. */
export function decodeClaims(token: string): Record<string, unknown> {
  try {
    const part = token.split('.')[1];
    if (!part) return {};
    const base64 = part.replace(/-/g, '+').replace(/_/g, '/');
    const parsed: unknown = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4)), (c) => c.charCodeAt(0))));
    return typeof parsed === 'object' && parsed !== null ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}
