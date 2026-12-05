/**
 * Global setup of the browser suite: a real Lullaby from this commit, never a mock.
 *
 *  1. The web app is built to `<run dir>/static` (`vite build --outDir`), so the tracked `static/` is untouched.
 *  2. The capture server starts (email and SMS arrive there as signed webhooks).
 *  3. `scripts/lib/server.sh` starts the main server (port 3105, database `lullaby_test_e2e`) and a second Lullaby
 *     (port 3106, database `lullaby_test_e2e_idp`) that acts as an organization's OpenID Connect provider. Each gets
 *     its own database, private Redis and configuration; both serve the same web build.
 *  4. The fixtures are seeded as `scripts/smoke.sh` does: the Owner signs up by an email code read from the capture
 *     server, `lullaby grant-owner`, a console session, and step-up proofs. With that session the setup publishes
 *     the terms, sets the sign-in experience and creates the SSO organization against the second Lullaby.
 *
 * Environment: E2E_PG (Postgres base URL, default `postgres://localhost`), E2E_DIR (run directory), LULLABY_BIN
 * (the binary; default `target/debug/lullaby` under CARGO_TARGET_DIR), E2E_SKIP_BUILD=1 (reuse a web build already in
 * the run directory).
 */
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdir, rm, symlink, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { startAppServer, startCaptureServer } from './capture'
import {
  CAPTURE_ORIGIN, CAPTURE_SECRET, CLIENT_ID, CLIENT_REDIRECT, E2eState, IDP_CLIENT_ID, IDP_CLIENT_SECRET, IDP_DB, IDP_ORIGIN,
  IDP_PORT, LOCKOUT_SECS, MAIN_DB, MAIN_ORIGIN, MAIN_PORT, MAX_LOGIN_ATTEMPTS, MFA_CHALLENGE_TTL_SECS, OTP_TTL_SECS,
  REPO_ROOT, RUN_DIR, SSO_ORG_SLUG, STATE_FILE, TEST_CODE, SSO_DOMAIN, TEST_EMAIL_PATTERN, TERMS_CLIENT_ID, THIRD_PARTY_CLIENT_ID, WEB_ROOT,
} from './env'
import { defaultBinary, enrolTotp, grantOwner, PASSWORD, signUp } from './fixtures/api'
import { OwnerConsole } from './fixtures/console'
import { Mailbox } from './capture'

const SERVER_SH = path.join(REPO_ROOT, 'scripts/lib/server.sh')
const pgBase = (process.env.E2E_PG || 'postgres://localhost').replace(/\/+$/, '')

interface Instance {
  port: number
  db: string
  dir: string
  origin: string
  env: Record<string, string>
  config: string
}

function instanceConfig(i: { port: number; origin: string; clients: string; testMode: string; webauthnOrigin: string; branding?: string }): string {
  return `
[server]
host = "127.0.0.1"
port = ${i.port}

[jwt]
access_token_ttl_secs = 900
refresh_token_ttl_secs = 2592000
issuer = "${i.origin}"

[storage]
database_url = ""

[security]
password_min_length = 8
max_login_attempts = ${MAX_LOGIN_ATTEMPTS}
lockout_duration_secs = ${LOCKOUT_SECS}
otp_ttl_secs = ${OTP_TTL_SECS}
mfa_challenge_ttl_secs = ${MFA_CHALLENGE_TTL_SECS}

[cache]
enabled = true

[sms]
enabled = true
provider = "webhook"

[email]
provider = "webhook"
from_email = "no-reply@example.test"
base_url = "${i.origin}"

[webauthn]
rp_id = "localhost"
origins = ["${i.webauthnOrigin}"]

[test_mode]
${i.testMode}
${i.branding ? `\n[branding]\n${i.branding}\n` : ''}
${i.clients}
`
}

function serverEnv(i: { port: number; origin: string; webauthnOrigin: string; dir: string; secrets: Record<string, string> }): Record<string, string> {
  return {
    HOST: '127.0.0.1',
    PORT: String(i.port),
    RUST_LOG: 'info',
    LOG_FORMAT: 'json',
    JWT_ISSUER: i.origin,
    BASE_URL: i.origin,
    KEYS_PATH: path.join(i.dir, 'keys'),
    CORS_ALLOWED_ORIGINS: i.origin,
    SECRETS_MASTER_KEYS: `e2e:${randomBytes(32).toString('base64')}`,
    PROTECTION_KEY: randomBytes(32).toString('hex'),
    DEPLOYMENT_NAME: 'development',
    // As smoke.sh: the seeded Owner may use the console without enrolling a second factor.
    ADMIN_MFA_REQUIRED: 'false',
    ENTERPRISE_SSO_ENABLED: 'true',
    PRODUCT_NAME: 'E2E ID',
    // BASE_URL would otherwise become the WebAuthn origin.
    WEBAUTHN_RP_ID: 'localhost',
    WEBAUTHN_RP_ORIGINS: i.webauthnOrigin,
    EMAIL_WEBHOOK_URL: `${CAPTURE_ORIGIN}/email`,
    EMAIL_WEBHOOK_SECRET: CAPTURE_SECRET,
    SMS_WEBHOOK_URL: `${CAPTURE_ORIGIN}/sms`,
    SMS_WEBHOOK_SECRET: CAPTURE_SECRET,
    ...i.secrets,
  }
}

/** Starts one instance through `scripts/lib/server.sh` (it creates the database and Redis and waits for /health). */
function startInstance(i: Instance, bin: string): void {
  const script = `
set -u
source "$SERVER_SH"
env_lines=()
while IFS= read -r line; do [ -n "$line" ] && env_lines+=("$line"); done <<< "$E2E_SERVER_ENV"
LULLABY_BIN="$E2E_BIN" LULLABY_SERVER_ENV=("\${env_lines[@]}")
lullaby_server_start "$E2E_PORT" "$E2E_DB_URL" "$E2E_DIR_PATH"
`
  execFileSync('bash', ['-c', script], {
    stdio: ['ignore', 'inherit', 'inherit'],
    env: {
      ...process.env,
      SERVER_SH,
      E2E_BIN: bin,
      E2E_PORT: String(i.port),
      E2E_DB_URL: `${pgBase}/${i.db}`,
      E2E_DIR_PATH: i.dir,
      E2E_SERVER_ENV: Object.entries(i.env).map(([k, v]) => `${k}=${v}`).join('\n'),
    },
  })
}

function stopInstance(i: { port: number; dir: string }): void {
  try {
    execFileSync('bash', ['-c', 'source "$SERVER_SH"; lullaby_server_stop "$1" "$2"', 'stop', String(i.port), i.dir], {
      stdio: 'inherit',
      env: { ...process.env, SERVER_SH },
    })
  } catch { /* already stopped */ }
}

export default async function globalSetup(): Promise<() => Promise<void>> {
  const bin = process.env.LULLABY_BIN || defaultBinary()
  if (!existsSync(bin)) throw new Error(`no server binary at ${bin}: cargo build -p lullaby-api --bin lullaby (or set LULLABY_BIN)`)
  if (!process.env.E2E_SKIP_BUILD) await rm(RUN_DIR, { recursive: true, force: true })
  const mainDir = path.join(RUN_DIR, 'main')
  const idpDir = path.join(RUN_DIR, 'idp')
  for (const d of [mainDir, idpDir]) await mkdir(path.join(d, 'keys'), { recursive: true })

  // 1. The web build, in the run directory.
  const staticDir = path.join(mainDir, 'static')
  if (!(process.env.E2E_SKIP_BUILD && existsSync(path.join(staticDir, 'index.html')))) {
    execFileSync('npx', ['vite', 'build', '--outDir', staticDir, '--emptyOutDir'], { cwd: WEB_ROOT, stdio: 'inherit' })
  }
  if (!existsSync(path.join(idpDir, 'static'))) await symlink(staticDir, path.join(idpDir, 'static'))

  // 2. The capture server, and the app the tests sign in for.
  const capture = await startCaptureServer()
  const appServer = await startAppServer()

  // 3. The two servers.
  const mainSecrets = { E2E_APP_SECRET: randomBytes(32).toString('hex'), E2E_TERMS_SECRET: randomBytes(32).toString('hex') }
  const main: Instance = {
    port: MAIN_PORT, db: MAIN_DB, dir: mainDir, origin: MAIN_ORIGIN, config: path.join(mainDir, 'config.toml'),
    env: serverEnv({ port: MAIN_PORT, origin: MAIN_ORIGIN, webauthnOrigin: MAIN_ORIGIN, dir: mainDir, secrets: mainSecrets }),
  }
  const idp: Instance = {
    port: IDP_PORT, db: IDP_DB, dir: idpDir, origin: IDP_ORIGIN, config: path.join(idpDir, 'config.toml'),
    env: serverEnv({ port: IDP_PORT, origin: IDP_ORIGIN, webauthnOrigin: `http://localhost:${IDP_PORT}`, dir: idpDir, secrets: { E2E_RP_SECRET: IDP_CLIENT_SECRET } }),
  }
  const testMode = `identifiers = ["${TEST_EMAIL_PATTERN}"]\ncode = "${TEST_CODE}"\nallow_loopback_http_issuer = true`
  await writeFile(main.config, instanceConfig({
    port: MAIN_PORT, origin: MAIN_ORIGIN, webauthnOrigin: MAIN_ORIGIN, testMode,
    clients: `
[[clients]]
id = "${CLIENT_ID}"
name = "E2E app"
type = "public"
redirect_uris = ["${CLIENT_REDIRECT}"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = true

[[clients]]
id = "${TERMS_CLIENT_ID}"
name = "E2E terms app"
type = "public"
redirect_uris = ["${CLIENT_REDIRECT}"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = true

[[clients]]
id = "${THIRD_PARTY_CLIENT_ID}"
name = "E2E third-party app"
type = "public"
redirect_uris = ["${CLIENT_REDIRECT}"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = false
`,
  }))
  const idpTestMode = `identifiers = ["${TEST_EMAIL_PATTERN}", "*+e2e@${SSO_DOMAIN}"]\ncode = "${TEST_CODE}"`
  await writeFile(idp.config, instanceConfig({
    // The IdP is served on 127.0.0.1 so its cookies stay apart from the main server's (cookies ignore ports); WebAuthn
    // needs a domain, and the IdP never uses it.
    port: IDP_PORT, origin: IDP_ORIGIN, webauthnOrigin: `http://localhost:${IDP_PORT}`, testMode: idpTestMode,
    // The one hosted page with a font of its own: fonts.spec.ts reads it to see that the default faces are not loaded.
    branding: 'font = "serif"',
    clients: `
[[clients]]
id = "${IDP_CLIENT_ID}"
name = "E2E organization sign-in"
type = "confidential"
secret_env = "E2E_RP_SECRET"
redirect_uris = ["${MAIN_ORIGIN}/sso/oidc/${SSO_ORG_SLUG}/callback"]
scopes = ["openid", "profile", "email"]
first_party = true
`,
  }))

  let started = false
  const teardown = async () => {
    stopInstance(idp)
    stopInstance(main)
    await capture.stop()
    await appServer.stop()
  }
  try {
    startInstance(main, bin)
    started = true
    startInstance(idp, bin)

    // 4. Fixtures.
    const mailbox = new Mailbox()
    const ownerEmail = 'owner.e2e@example.test'
    const ownerTokens = await signUp(ownerEmail, { password: PASSWORD, name: 'E2E Owner', code: () => mailbox.emailCode(ownerEmail) })
    // An authenticator app: approving an organization's SSO needs a step-up that only a passkey or an app can make.
    const { authenticator } = await enrolTotp(ownerTokens.access_token)
    console.log(grantOwner({ ...main.env, DATABASE_URL: `${pgBase}/${MAIN_DB}`, REDIS_URL: `redis://127.0.0.1:${MAIN_PORT + 100}` }, bin, main.config, ownerEmail))
    const owner = await OwnerConsole.open({ email: ownerEmail, password: PASSWORD }, mailbox, authenticator, ownerTokens)

    // The terms: published once, required only by the terms client.
    await owner.call('POST', '/admin/consent-notices', {
      purpose: 'account', title: 'Terms of service', body_url: '/legal/e2e-terms', body_sha256: 'ab'.repeat(32),
    }, 'console_consent_notice_publish')
    const experience = await owner.call('GET', '/admin/sign-in-experience')
    const sie = experience.sign_in_experience ?? experience
    for (const m of sie.sign_in) if (m.identifier === 'email') m.magic_link = true
    sie.sign_up = { ...sie.sign_up, identifiers: ['email'], password: true, require_terms: [TERMS_CLIENT_ID] }
    sie.show_sso_button = true
    await owner.call('PUT', '/admin/sign-in-experience', sie, 'console_sign_in_experience_change')

    // The SSO organization, signing in through the second Lullaby.
    const org = await owner.bearerCall('POST', '/organizations', { name: 'E2E SSO organization', slug: SSO_ORG_SLUG })
    const orgId: string = org.id ?? org.organization?.id
    await owner.configureOidc(orgId, {
      issuer: IDP_ORIGIN, client_id: IDP_CLIENT_ID, client_secret: IDP_CLIENT_SECRET, scopes: ['openid', 'email', 'profile'],
    })

    // The organization's domain is `sso.example.test`, so no other test identity is taken to SSO. Proving it needs DNS, which a test machine has no say in, so the
    // verification is marked in the database, the one step that does not go through a route.
    await owner.bearerCall('POST', `/organizations/${orgId}/domains`, { domain: SSO_DOMAIN })
    execFileSync('psql', [`${pgBase}/${MAIN_DB}`, '-q', '-v', 'ON_ERROR_STOP=1', '-c',
      `UPDATE domain_verifications SET verified = true, verified_at = now(), approved_at = now() WHERE organization_id = '${orgId}'`], { stdio: 'inherit' })

    const state: E2eState = {
      owner: { email: ownerEmail, password: PASSWORD },
      sso: { orgId, slug: SSO_ORG_SLUG },
    }
    await writeFile(STATE_FILE, JSON.stringify(state, null, 2))
  } catch (err) {
    if (started) await teardown()
    else { await capture.stop(); await appServer.stop() }
    throw err
  }
  return teardown
}
