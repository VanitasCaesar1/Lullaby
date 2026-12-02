/**
 * The seeded Owner's console session, the way `scripts/smoke.sh` gets one: sign in, `POST /web/session` for the
 * cookie, and a step-up proof (a code to the Owner's inbox, read from the capture server) for each console write.
 * Management keys cannot create pending terms or an SSO organization, so the fixtures use this.
 */
import { MAIN_ORIGIN } from '../env'
import { Mailbox } from '../capture'
import { call, passwordLogin } from './api'
import type { Authenticator } from './totp'

export interface OwnerCredentials { email: string; password: string }

export class OwnerConsole {
  private constructor(
    private readonly creds: OwnerCredentials,
    private readonly mailbox: Mailbox,
    private readonly accessToken: string,
    private readonly cookie: string,
    private readonly authenticator?: Authenticator,
  ) {}

  /** `authenticator` is the Owner's app, when one is enrolled: sign-in then asks for its code, and an organization's
   *  SSO approval needs one (a step-up that a code to the inbox cannot make). */
  static async open(
    creds: OwnerCredentials,
    mailbox = new Mailbox(),
    authenticator?: Authenticator,
    /** Tokens the Owner already holds (from sign-up), so no sign-in (and no authenticator code) is spent. */
    given?: { access_token: string; refresh_token: string },
  ): Promise<OwnerConsole> {
    let tokens = given ?? (await passwordLogin(creds.email, creds.password))
    if (tokens.requires_mfa) {
      if (!authenticator) throw new Error('the Owner has an authenticator app but the fixture has no secret for it')
      tokens = await call('/login/mfa', { mfa_token: tokens.mfa_token, code: await authenticator.code(), method: 'totp' })
    }
    if (!tokens.access_token) throw new Error(`the Owner's sign-in gave no token: ${JSON.stringify(tokens)}`)
    const res = await fetch(`${MAIN_ORIGIN}/web/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: MAIN_ORIGIN },
      body: JSON.stringify({ access_token: tokens.access_token, refresh_token: tokens.refresh_token }),
    })
    if (!res.ok) throw new Error(`POST /web/session answered ${res.status}`)
    const cookie = res.headers.getSetCookie().map((c) => c.split(';')[0]).filter((c) => c.startsWith('__Host-')).join('; ')
    if (!cookie) throw new Error('POST /web/session set no __Host- cookie')
    return new OwnerConsole(creds, mailbox, tokens.access_token, cookie, authenticator)
  }

  /** A step-up proof for a console purpose (`console_sign_in_experience_change`, ...), by a code to the Owner's inbox. */
  async stepUp(purpose: string): Promise<string> {
    const since = Date.now() - 500
    const sent = await call<{ request_id: string }>('/account/step-up/otp', {}, { bearer: this.accessToken })
    const otp = await this.mailbox.emailCode(this.creds.email, since)
    const proof = await call<{ proof_token: string }>(
      '/account/step-up',
      { purpose, method: 'otp', request_id: sent.request_id, otp },
      { bearer: this.accessToken },
    )
    return proof.proof_token
  }

  /** A step-up proof anchored for an organization, by the authenticator app (`sso_config_approve`, ...). */
  async stepUpTotp(purpose: string, organizationId: string): Promise<string> {
    if (!this.authenticator) throw new Error('no authenticator app enrolled')
    const proof = await call<{ proof_token: string }>(
      '/account/step-up',
      { purpose, method: 'totp', code: await this.authenticator.code(), organization_id: organizationId },
      { bearer: this.accessToken },
    )
    return proof.proof_token
  }

  /** A console call with the cookie, and a step-up proof when `purpose` is given. */
  async call<T = any>(method: string, route: string, body?: unknown, purpose?: string): Promise<T> {
    const headers: Record<string, string> = {}
    if (purpose) headers['x-lullaby-step-up'] = await this.stepUp(purpose)
    return call<T>(route, body, { method, cookie: this.cookie, headers })
  }

  /** A call as the Owner's account (a bearer, for routes that are not console-only, like `/organizations`). */
  async bearerCall<T = any>(method: string, route: string, body?: unknown, purpose?: string, extra: Record<string, string> = {}): Promise<T> {
    const headers: Record<string, string> = { ...extra }
    if (purpose) headers['x-lullaby-step-up'] = await this.stepUp(purpose)
    return call<T>(route, body, { method, bearer: this.accessToken, headers })
  }

  /** Save an OIDC draft for an organization, submit it and approve it (each step names the draft's version). */
  async configureOidc(orgId: string, settings: Record<string, unknown>): Promise<void> {
    const draftRoute = `/organizations/${orgId}/sso`
    const version = async (): Promise<string> => {
      const d = await this.bearerCall('GET', `${draftRoute}/draft`)
      return String(d.version ?? d.draft?.version)
    }
    await this.bearerCall('POST', `${draftRoute}/oidc`, settings)
    await this.bearerCall('POST', `${draftRoute}/draft/submit`, {}, undefined, { 'if-match': await version() })
    await this.bearerCall('POST', `${draftRoute}/draft/approve`, {}, undefined, {
      'if-match': await version(),
      'x-lullaby-step-up': await this.stepUpTotp('sso_config_approve', orgId),
    })
  }
}
