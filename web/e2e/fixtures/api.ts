/**
 * Direct calls to the server, for what a test needs before it opens the page: accounts, factors, the console.
 * The page itself is always driven through the browser.
 */
import { execFileSync } from 'node:child_process'
import path from 'node:path'
import { MAIN_ORIGIN, REPO_ROOT, TEST_CODE } from '../env'
import { Authenticator } from './totp'

export const PASSWORD = 'E2e-Password-1!'

export class ApiFailure extends Error {
  constructor(readonly status: number, readonly body: unknown, what: string) {
    super(`${what} answered ${status}: ${JSON.stringify(body)}`)
  }
}

export interface CallOptions {
  origin?: string
  bearer?: string
  cookie?: string
  /** The client address the server rate-limits on (`X-Real-IP`, honoured from loopback). */
  ip?: string
  headers?: Record<string, string>
  method?: string
  /** Send the body form-encoded (the OAuth endpoints). */
  form?: boolean
}

export async function call<T = any>(route: string, body: unknown, opts: CallOptions = {}): Promise<T> {
  const origin = opts.origin ?? MAIN_ORIGIN
  const headers: Record<string, string> = { 'content-type': opts.form ? 'application/x-www-form-urlencoded' : 'application/json', origin, ...opts.headers }
  if (opts.bearer) headers.authorization = `Bearer ${opts.bearer}`
  if (opts.cookie) headers.cookie = opts.cookie
  if (opts.ip) headers['x-real-ip'] = opts.ip
  const method = opts.method ?? (body === undefined ? 'GET' : 'POST')
  const res = await fetch(`${origin}${route}`, { method, headers, body: body === undefined ? undefined : opts.form ? new URLSearchParams(body as Record<string, string>).toString() : JSON.stringify(body) })
  const text = await res.text()
  let parsed: unknown = text
  try { parsed = text ? JSON.parse(text) : null } catch { /* not JSON */ }
  if (!res.ok) throw new ApiFailure(res.status, parsed, `${method} ${route}`)
  return parsed as T
}

export interface Tokens { access_token: string; refresh_token: string; user_id?: string }

/**
 * Sign up by email code (`/register/email/*`) and return the new account's tokens. `code` is the test-mode code for a
 * test identity; the Owner's address is outside the test-mode pattern and reads its code from the capture server.
 */
export async function signUp(
  email: string,
  { password = PASSWORD, name = 'E2E Person', code = TEST_CODE, ip, origin }: { password?: string; name?: string; code?: string | (() => Promise<string>); ip?: string; origin?: string } = {},
): Promise<Tokens> {
  const started = await call<{ signup_token: string }>('/register/email/start', { email }, { ip, origin })
  const token = started.signup_token
  const resolved = typeof code === 'function' ? await code() : code
  await call('/register/email/verify', { signup_token: token, code: resolved }, { ip, origin })
  await call('/register/email/password', { signup_token: token, password }, { ip, origin })
  return call<Tokens>('/register/email/complete', { signup_token: token, name }, { ip, origin })
}

/** Turn on an authenticator app for the signed-in account; returns the authenticator and the backup codes. */
export async function enrolTotp(accessToken: string, ip?: string): Promise<{ authenticator: Authenticator; backupCodes: string[] }> {
  const setup = await call<{ secret: string }>('/2fa/totp/setup', {}, { bearer: accessToken, ip })
  const authenticator = new Authenticator(setup.secret)
  const enabled = await call<{ backup_codes: string[] }>('/2fa/totp/enable', { code: await authenticator.code() }, { bearer: accessToken, ip })
  return { authenticator, backupCodes: enabled.backup_codes }
}

/** Sign in by password (the server's answer, tokens or `requires_mfa`). */
export function passwordLogin(email: string, password: string, ip?: string): Promise<any> {
  return call('/login', { email, password }, { ip })
}

/** Run `lullaby grant-owner <email>` against the main server's database, from `/` as the image would. */
export function grantOwner(env: Record<string, string>, bin: string, configPath: string, email: string): string {
  return execFileSync(bin, ['grant-owner', email], {
    cwd: '/',
    env: { ...process.env, ...env, LULLABY_CONFIG: configPath },
    encoding: 'utf8',
  }).trim()
}

export const defaultBinary = (): string => path.join(process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, 'target'), 'debug', 'lullaby')
