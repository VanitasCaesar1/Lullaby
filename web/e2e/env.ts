/**
 * Constants shared by the global setup (one process) and the workers (many). Anything that varies per run lives in
 * the state file the setup writes (`state.json` in the run directory), never here.
 */
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const WEB_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
export const REPO_ROOT = path.resolve(WEB_ROOT, '..')

/** The main server, the stub identity provider and the capture server (email and SMS). */
export const MAIN_PORT = 3105
export const IDP_PORT = 3106
export const CAPTURE_PORT = 3107
/** The app the tests sign in for (its OAuth redirect address). Not port 9 or another port browsers refuse. */
export const APP_PORT = 3109

/** `localhost`, not 127.0.0.1: WebAuthn needs a domain for its relying party (`[webauthn] rp_id`). */
export const MAIN_ORIGIN = `http://localhost:${MAIN_PORT}`
/** The stub provider's issuer: a Lullaby on loopback `http` (`[test_mode] allow_loopback_http_issuer`). */
export const IDP_ORIGIN = `http://127.0.0.1:${IDP_PORT}`
export const CAPTURE_ORIGIN = `http://127.0.0.1:${CAPTURE_PORT}`

export const MAIN_DB = 'lullaby_test_e2e'
export const IDP_DB = 'lullaby_test_e2e_idp'

/** The run directory: config, keys, logs, the web build and `state.json`. Fixed so workers find it. */
export const RUN_DIR = process.env.E2E_DIR || path.join(process.env.TMPDIR || os.tmpdir(), 'lullaby-e2e')
export const STATE_FILE = path.join(RUN_DIR, 'state.json')

/** Signing secret of the capture server's webhook endpoints (32 bytes or more). */
export const CAPTURE_SECRET = 'e2e-capture-signing-secret-0123456789abcdef0123456789abcdef'

/** Every test identity ends with this, so `[test_mode]` gives it the fixed email code. */
export const TEST_DOMAIN = 'example.test'
export const TEST_EMAIL_PATTERN = `*+e2e@${TEST_DOMAIN}`
export const TEST_CODE = '424242'

/** Short timings (seconds): long enough for a test to finish a step, short enough to wait out. */
export const OTP_TTL_SECS = 30
export const LOCKOUT_SECS = 6
export const MFA_CHALLENGE_TTL_SECS = 10
export const MAX_LOGIN_ATTEMPTS = 5

/** The test PKCE client every spec signs in through (`[[clients]]` in the main config). */
export const CLIENT_ID = 'e2e-app'
export const CLIENT_REDIRECT = `http://127.0.0.1:${APP_PORT}/callback`
/** A second client whose sign-in must show the terms (`sign_up.require_terms`). */
export const TERMS_CLIENT_ID = 'e2e-terms-app'
/** A client that is not first-party: its sign-in ends on the consent page. */
export const THIRD_PARTY_CLIENT_ID = 'e2e-third-party-app'
/** The stub provider's own client: the main server signs in to it as an OIDC relying party. */
export const IDP_CLIENT_ID = 'e2e-sso-rp'
export const IDP_CLIENT_SECRET = 'e2e-sso-relying-party-secret-0123456789abcdef0123456789'
/** The SSO organization's verified domain, apart from the test identities' own, so only its people are sent to SSO. */
export const SSO_DOMAIN = `sso.${TEST_DOMAIN}`
export const SSO_ORG_SLUG = 'e2e-sso-org'

export interface E2eState {
  /** The seeded Owner: the console session is opened fresh when needed (access tokens last 15 minutes). */
  owner: { email: string; password: string }
  /** The organization the stub IdP signs in for. */
  sso: { orgId: string; slug: string }
}

/**
 * Whether this browser drops the account session over the suite's plain-HTTP origin. The session cookie is
 * `__Host-lullaby_session`, always `Secure` (crates/api/src/cookies.rs), and WebKit on Linux (CI's `webkit-phone`)
 * refuses a `Secure` cookie on `http://localhost`, where Chromium and WebKit on a Mac keep it. A spec that needs the
 * session skips there; chromium covers it in CI and `webkit-desktop` on a Mac runs it locally.
 */
export const dropsSecureCookiesOnLocalhost = (browserName: string): boolean =>
  browserName === 'webkit' && process.platform === 'linux'
export const DROPS_SECURE_COOKIES = 'WebKit on Linux refuses the Secure session cookie on http://localhost'
