import { CLIENT_HEADER } from './version';

export interface Tokens {
  accessToken: string;
  refreshToken: string;
}

/**
 * Runs `task` at most once at a time: callers that arrive while it runs get the same promise, and
 * the next call after it settles starts a new run. This is what keeps ten requests that all meet
 * `token_stale` at once from sending ten `/refresh` calls (a rotated refresh token is spent by
 * the first).
 */
export function singleFlight<T>(task: () => Promise<T>): () => Promise<T> {
  let inFlight: Promise<T> | undefined;
  return () => {
    if (!inFlight) {
      inFlight = task().finally(() => {
        inFlight = undefined;
      });
    }
    return inFlight;
  };
}

type FetchLike = typeof globalThis.fetch;

export interface StaleRetryOptions {
  /** The fetch that sends a request, `globalThis.fetch` by default. */
  fetch?: FetchLike;
  /** Refreshes the session and gives the new tokens; wrap it in [`singleFlight`]. */
  refresh: () => Promise<Tokens>;
}

/** Whether a 401 response is the `token_stale` refusal. Reads a clone; the response stays usable. */
export async function isTokenStale(response: Response): Promise<boolean> {
  if (response.status !== 401) return false;
  try {
    const body: unknown = await response.clone().json();
    if (typeof body !== 'object' || body === null) return false;
    const error = (body as { error?: unknown }).error;
    if (error === 'token_stale') return true;
    return (
      typeof error === 'object' &&
      error !== null &&
      (error as { code?: unknown }).code === 'token_stale'
    );
  } catch {
    return false;
  }
}

/**
 * A `fetch` that answers a `401 token_stale` with one refresh and one retry.
 *
 * The server sends `token_stale` only to requests that carry `X-Lullaby-Client`, and this retries
 * only such requests: a request without the header gets whatever the server answers, untouched.
 * The retry is the last word: its response, whatever it is, goes back to the caller (so a second
 * refusal cannot loop). If the refresh fails, its error is thrown.
 */
export function withStaleRetry(options: StaleRetryOptions): FetchLike {
  const send: FetchLike = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
  return async (input, init) => {
    const request = input instanceof Request && init === undefined ? input : new Request(input, init);
    const spare = request.headers.has(CLIENT_HEADER) ? request.clone() : undefined;
    const response = await send(request);
    if (!spare || !(await isTokenStale(response))) return response;

    const tokens = await options.refresh();
    spare.headers.set('Authorization', `Bearer ${tokens.accessToken}`);
    return send(spare);
  };
}
