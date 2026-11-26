import { createServer } from 'node:http';
import type { IncomingMessage, Server } from 'node:http';
import type { AddressInfo } from 'node:net';

export interface Seen {
  method: string;
  path: string;
  authorization: string | undefined;
  clientHeader: string | undefined;
  body: string;
}

export interface Stub {
  url: string;
  seen: Seen[];
  close: () => Promise<void>;
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * A stand-in for the backend gateway and for treato-auth's `/refresh`.
 *
 * `PUT /password` and `GET /profile` accept `Bearer fresh`. With any other token they answer
 * `401 token_stale` (the gateway's envelope) to a request that carries `X-Treato-Client`, and a
 * plain `401 {"error": "Invalid or expired token"}` to one that does not: the same split the
 * program design gives the real gateway. `POST /refresh` hands out `fresh` / `refresh-2` after
 * `refreshDelayMs`, or refuses with 401 when `refuseRefresh` is set. With `alwaysStale` even the
 * fresh token is called stale.
 */
export async function startStub(
  options: {
    refreshDelayMs?: number;
    refuseRefresh?: boolean;
    alwaysStale?: boolean;
    /** Answer `token_stale` even to a request without `X-Treato-Client` (a misbehaving server). */
    staleToAll?: boolean;
  } = {},
): Promise<Stub> {
  const seen: Seen[] = [];
  const server: Server = createServer(async (req, res) => {
    const body = await readBody(req);
    const path = req.url ?? '';
    const authorization = req.headers.authorization;
    const clientHeader = req.headers['x-treato-client'] as string | undefined;
    seen.push({ method: req.method ?? '', path, authorization, clientHeader, body });
    const json = (status: number, value: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers });
      res.end(JSON.stringify(value));
    };

    if (path === '/refresh') {
      await new Promise((r) => setTimeout(r, options.refreshDelayMs ?? 0));
      if (options.refuseRefresh) return json(401, { error: 'Invalid refresh token' });
      return json(200, {
        access_token: 'fresh',
        refresh_token: 'refresh-2',
        token_type: 'Bearer',
        expires_in: 900,
        session_id: 'sid',
      });
    }
    const fresh = authorization === 'Bearer fresh' && !options.alwaysStale;
    if (fresh) {
      return path === '/password'
        ? json(200, { message: 'Password changed successfully', echoed: JSON.parse(body) })
        : json(200, { id: 'u1' });
    }
    if (clientHeader || options.staleToAll) {
      return json(401, { error: { code: 'token_stale', message: 'Refresh your session' } });
    }
    return json(401, { error: 'Invalid or expired token' });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    seen,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
