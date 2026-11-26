import type {
  ActivityPage,
  DeviceSession,
  PasskeySummary,
  SessionInfo,
  StepUpOtp,
  StepUpProof,
  StepUpRequest,
  TotpSetup,
  TotpStatus,
} from './types';

export const DEFAULT_BASE_PATH = '/api/auth/security';

/** A refusal from the app's BFF. `code` is the machine-readable part (`wrong_password`, `step_up_required`, `session_ended`…). */
export class SecurityApiError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  readonly retryAfterSeconds: number | undefined;
  /** With `step_up_required`: the purpose Treato ID wants the proof minted for. */
  readonly purpose: string | undefined;

  constructor(init: { status: number; message: string; code?: string; retryAfterSeconds?: number; purpose?: string }) {
    super(init.message);
    this.name = 'SecurityApiError';
    this.status = init.status;
    this.code = init.code;
    this.retryAfterSeconds = init.retryAfterSeconds;
    this.purpose = init.purpose;
  }

  /** The person is no longer signed in: send them to sign-in. */
  get sessionEnded(): boolean {
    return this.status === 401 && (this.code === 'session_ended' || this.code === 'unauthenticated');
  }
}

export interface SecurityApiOptions {
  /** Where the app mounted `createSecurityRoutes` (default `/api/auth/security`). */
  basePath?: string;
  /** Replaces `globalThis.fetch`. */
  fetch?: typeof globalThis.fetch;
}

interface Request {
  body?: unknown;
  headers?: Record<string, string>;
  query?: Record<string, string | number | undefined>;
}

/** The step-up proof an action that Treato ID may gate takes (sent as `X-Treato-Step-Up`). */
export interface ProofOptions {
  stepUpProof?: string;
}

const withProof = (options?: ProofOptions): Record<string, string> | undefined =>
  options?.stepUpProof ? { 'x-treato-step-up': options.stepUpProof } : undefined;

export interface SecurityApi {
  basePath: string;
  session: () => Promise<SessionInfo>;
  signOut: () => Promise<void>;
  sessions: () => Promise<DeviceSession[]>;
  revokeSession: (id: string) => Promise<void>;
  revokeOthers: (options?: ProofOptions) => Promise<number>;
  changePassword: (input: { current_password: string; new_password: string; stepUpProof?: string }) => Promise<{ warnings: string[] }>;
  totp: () => Promise<TotpStatus>;
  totpSetup: (input?: { code?: string; stepUpProof?: string }) => Promise<TotpSetup>;
  totpEnable: (code: string) => Promise<string[]>;
  totpDisable: (code: string, options?: ProofOptions) => Promise<void>;
  backupCodeCount: () => Promise<number>;
  regenerateBackupCodes: (options?: ProofOptions) => Promise<string[]>;
  passkeys: () => Promise<PasskeySummary[]>;
  removePasskey: (id: string, options?: ProofOptions) => Promise<void>;
  activity: (input?: { limit?: number; before?: string }) => Promise<ActivityPage>;
  stepUpOtp: () => Promise<StepUpOtp>;
  stepUp: (input: StepUpRequest) => Promise<StepUpProof>;
}

const NETWORK_TEXT = 'We could not reach the server. Check your connection and try again.';
const GENERIC_TEXT = 'Something went wrong. Please try again.';

/** The client the hooks and screens use. It talks to the app's own routes; it never sees a token. */
export function createSecurityApi(options: SecurityApiOptions = {}): SecurityApi {
  const basePath = (options.basePath ?? DEFAULT_BASE_PATH).replace(/\/+$/, '');
  const send: typeof globalThis.fetch = (input, init) => (options.fetch ?? globalThis.fetch)(input, init);

  async function request<T>(method: string, path: string, req: Request = {}): Promise<T> {
    const query = Object.entries(req.query ?? {})
      .filter((entry): entry is [string, string | number] => entry[1] !== undefined)
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
      .join('&');
    const url = `${basePath}/${path}${query ? `?${query}` : ''}`;
    const headers: Record<string, string> = { ...req.headers };
    if (req.body !== undefined) headers['content-type'] = 'application/json';
    let response: Response;
    try {
      response = await send(url, {
        method,
        credentials: 'same-origin',
        headers,
        body: req.body === undefined ? undefined : JSON.stringify(req.body),
      });
    } catch {
      throw new SecurityApiError({ status: 0, code: 'network', message: NETWORK_TEXT });
    }
    const data: unknown = await response.json().catch(() => undefined);
    if (!response.ok) {
      const body = typeof data === 'object' && data !== null ? (data as Record<string, unknown>) : {};
      const retry = Number(response.headers.get('retry-after'));
      throw new SecurityApiError({
        status: response.status,
        code: typeof body.code === 'string' ? body.code : undefined,
        message: typeof body.error === 'string' && body.error ? body.error : GENERIC_TEXT,
        retryAfterSeconds: Number.isFinite(retry) && retry > 0 ? retry : undefined,
        purpose: typeof body.purpose === 'string' ? body.purpose : undefined,
      });
    }
    return data as T;
  }

  const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []);

  return {
    basePath,
    session: () => request<SessionInfo>('GET', 'session'),
    async signOut() {
      await request('POST', 'sign-out');
    },
    async sessions() {
      return (await request<{ sessions: DeviceSession[] }>('GET', 'sessions')).sessions ?? [];
    },
    async revokeSession(id) {
      await request('DELETE', `sessions/${encodeURIComponent(id)}`);
    },
    async revokeOthers(options) {
      return (await request<{ revoked_count?: number }>('POST', 'sessions/revoke-others', { headers: withProof(options) })).revoked_count ?? 0;
    },
    async changePassword({ stepUpProof, ...input }) {
      const out = await request<{ warnings?: unknown }>('POST', 'password', { body: input, headers: withProof({ stepUpProof }) });
      return { warnings: strings(out.warnings) };
    },
    totp: () => request<TotpStatus>('GET', 'totp'),
    totpSetup: (input = {}) =>
      request<TotpSetup>('POST', 'totp/setup', {
        body: input.code ? { code: input.code } : {},
        headers: input.stepUpProof ? { 'x-treato-step-up': input.stepUpProof } : undefined,
      }),
    async totpEnable(code) {
      return strings((await request<{ backup_codes?: unknown }>('POST', 'totp/enable', { body: { code } })).backup_codes);
    },
    async totpDisable(code, options) {
      await request('POST', 'totp/disable', { body: { code }, headers: withProof(options) });
    },
    async backupCodeCount() {
      return (await request<{ count?: number }>('GET', 'backup-codes')).count ?? 0;
    },
    async regenerateBackupCodes(options) {
      return strings((await request<{ codes?: unknown }>('POST', 'backup-codes/regenerate', { headers: withProof(options) })).codes);
    },
    async passkeys() {
      return (await request<{ passkeys: PasskeySummary[] }>('GET', 'passkeys')).passkeys ?? [];
    },
    async removePasskey(id, options) {
      await request('DELETE', `passkeys/${encodeURIComponent(id)}`, { headers: withProof(options) });
    },
    activity: (input = {}) => request<ActivityPage>('GET', 'activity', { query: { limit: input.limit, before: input.before } }),
    stepUpOtp: () => request<StepUpOtp>('POST', 'step-up/otp', { body: {} }),
    stepUp: (input) => request<StepUpProof>('POST', 'step-up', { body: input }),
  };
}
