import { createClient, createConfig } from './generated/client';
import type { Client } from './generated/client';
import { refresh as refreshCall } from './generated/sdk.gen';
import { AuthApiError, errorFromResponse } from './errors';
import { singleFlight, withStaleRetry } from './refresh';
import type { Tokens } from './refresh';
import { CLIENT_HEADER, CLIENT_VERSION } from './version';

export interface AuthClientOptions {
  /** Where treato-auth is, with no trailing slash (`https://auth.treatoapp.com`). */
  baseUrl: string;
  /** The tokens now held, or `null` when signed out. */
  getTokens: () => Tokens | null | Promise<Tokens | null>;
  /** Called with the new tokens after a refresh: store both (the refresh token rotates). */
  setTokens: (tokens: Tokens) => void | Promise<void>;
  /** Called when a refresh is refused (the session is over); sign the person out. */
  onSessionExpired?: (error: AuthApiError) => void;
  /**
   * Send `X-Treato-Client: <version>` on every request (default `true`). The backend answers
   * `401 token_stale` only to requests that carry it, and this client retries such an answer once
   * after a refresh. With `false` neither happens and every answer is passed through. A browser
   * calling treato-auth directly must leave it off until treato-auth's CORS list allows the
   * header (the server-side clients of the BFF apps are not affected).
   */
  clientHeader?: boolean;
  /** Replaces `globalThis.fetch`. */
  fetch?: typeof globalThis.fetch;
}

export interface AuthClient {
  /** Pass it to any generated call: `identify({ client: auth.client, body: { identifier } })`. */
  client: Client;
  /**
   * Refreshes the session now. Concurrent calls (and the retries after `token_stale`) share one
   * `/refresh` request. Resolves with the new tokens, which `setTokens` has already stored.
   */
  refresh: () => Promise<Tokens>;
}

/**
 * Makes a client's failed calls carry an `AuthApiError` (`throwOnError: true` rejects with it, otherwise it is the
 * `{ error }`). Shared with the native adapter, which builds its own client; not part of the package's public API.
 */
export function typeErrors(target: Client): void {
  target.interceptors.error.use(async (error, response) => {
    if (error instanceof AuthApiError) return error;
    // The generated client already read the body of a failed response into `error`.
    if (response) {
      const retry = Number(response.headers.get('retry-after'));
      return new AuthApiError({
        status: response.status,
        body: error,
        retryAfterSeconds: Number.isFinite(retry) && retry > 0 ? retry : undefined,
      });
    }
    return error;
  });
}

/**
 * A client for the generated calls with the bearer token, the typed error and the
 * `token_stale` retry wired in.
 *
 * Calls made with `throwOnError: true` reject with an `AuthApiError`; without it they resolve with
 * `{ error }` holding the same object.
 */
export function createAuthClient(options: AuthClientOptions): AuthClient {
  const send: typeof globalThis.fetch =
    options.fetch ?? ((input, init) => globalThis.fetch(input, init));
  const headers: Record<string, string> =
    options.clientHeader === false ? {} : { [CLIENT_HEADER]: CLIENT_VERSION };

  // The refresh call goes through a client of its own, with no retry: a refused refresh must
  // not start another one.
  const bare = createClient(
    createConfig({ baseUrl: options.baseUrl, fetch: send, throwOnError: true }),
  );
  typeErrors(bare);

  const refresh = singleFlight(async (): Promise<Tokens> => {
    const held = await options.getTokens();
    if (!held) {
      throw new AuthApiError({ status: 401, body: { error: 'Not signed in' } });
    }
    try {
      const { data } = await refreshCall({
        client: bare,
        body: { refresh_token: held.refreshToken },
        throwOnError: true,
      });
      const next: Tokens = { accessToken: data.access_token, refreshToken: data.refresh_token };
      await options.setTokens(next);
      return next;
    } catch (error) {
      if (error instanceof AuthApiError && error.status >= 400 && error.status < 500) {
        options.onSessionExpired?.(error);
      }
      throw error;
    }
  });

  const client = createClient(
    createConfig({
      baseUrl: options.baseUrl,
      headers,
      fetch: withStaleRetry({ fetch: send, refresh }),
      auth: async () => (await options.getTokens())?.accessToken,
    }),
  );
  typeErrors(client);

  return { client, refresh };
}

export { errorFromResponse };
