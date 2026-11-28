/**
 * Universal Login: the one hosted sign-in page for every OAuth client.
 *
 * Supports: Phone OTP, Email OTP, Email+Password, Phone+Password,
 * Passkeys (conditional mediation + explicit), MFA (TOTP, backup, passkey),
 * SSO (SAML/OIDC), LDAP, inline email registration.
 *
 * What it offers follows the server's public sign-in experience (lib/sign-in-options.ts); the app's name and look
 * come from its branding (lib/branding.ts).
 */

import { useState, useEffect, useRef, useCallback, useMemo } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { useNavigate } from 'react-router'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Button } from '@/components/shadcn/button'
import { Checkbox } from '@/components/shadcn/checkbox'
import { Input } from '@/components/shadcn/input'
import { InputGroup, InputGroupInput } from '@/components/shadcn/input-group'
import { Spinner } from '@/components/shadcn/spinner'
import { Notice, SoftField } from '@/components/soft/soft-kit'
import {
  BackButton, LegalLine, NoticeLink, OtherWays, OtpField, PasswordField, StepHeader, SubmitButton, TextLink,
} from '@/pages/auth/signin-parts'
import {
  Fingerprint, Smartphone, Lock, Mail, Building2,
  Server, KeyRound, UserPlus, Copy, Check,
} from 'lucide-react'

import { ApiError, startWebSession } from '@/lib/api'
import { postSignInPath, readReturnTo, signedOutNotice } from '@/lib/returnTo'
import { tr, trNodes } from '@/lib/i18n'
import { CaptchaWidget, captchaPending } from '@/components/CaptchaWidget'
import { DEFAULT_SIGN_IN_OPTIONS, identifierCopy, normalizePhone, signInOptions } from '@/lib/sign-in-options'
import { brandText, setBrandOrganization, useBrand, useClientBranding } from '@/lib/branding'
import { cleanIdentifier, suggestIdentifier } from '@/lib/identifier-hint'
import { useProductName } from '@/lib/product'
import { describeError, errorCode, retryAfterSeconds } from '@/lib/errors'
import { beginSsoFlow, endSsoFlow, getOAuthParams, isOAuthFlow, completeOAuthFlow, followOAuthResult, scrubLoginHint, withoutLoginHint, type OAuthParams } from '@/lib/oauth'
import { SSO_ERROR_CODES, ssoErrorText } from '@/lib/ssoErrors'
import {
  startConditionalMediation, serializeAssertionForServer, formatAssertionForServer,
  parsePublicKeyOptions, parsePublicKeyCreationOptions, formatAttestationForServer,
  silentPasskeyEnrollment, PASSKEY_SIGN_IN_SUPPORTS,
} from '@/lib/webauthn'
import {
  apiPost, sendOtp, verifyOtp, loginWithPassword, verifyMfa, loginLdap, startEmailSignup, finishEmailSignup,
  fetchMfaFactors, fetchCaptchaConfig, identifyAccount, isCaptchaRequired, fetchMagicLinkEnabled, type CaptchaConfig,
  sendMagicLink, rememberOAuthState, saveProfileName, newEmailNext,
  fetchRequiredTerms, acceptTerms, loadPublicSignInExperience, type PendingTerms,
  redirectIfSsoRequired, ssoRequiredSlug, startSso, isExistingFactorRefusal,
  completePasswordChange, isPasswordChangeTokenExpired,
  type IdentifyResponse, type LoginResponse, type PasskeyLoginResponse,
} from '@/lib/api-helpers'

// ── Types ───────────────────────────────────────────────────────────

type Step =
  | 'identify'
  | 'otp'
  | 'password'
  | 'passkey'
  | 'register'
  | 'mfa-totp'
  | 'mfa-backup'
  | 'enroll_mfa'
  | 'sso'
  | 'sso-choice'
  | 'ldap'
  | 'terms'
  | 'change-password'
  | 'name'

// Steps that show the captcha widget: each can start a request the server gates. Changing a starting password ends
// with a password sign-in, so that step carries the widget too.
const CAPTCHA_STEPS: Step[] = ['identify', 'otp', 'password', 'register', 'change-password']

/** The enrolment-only token of a refused phone-code sign-in (`sso_enroll:<43 base64url>`), or null. */
function ssoEnrolToken(err: unknown): string | null {
  const body = err instanceof ApiError && err.body && typeof err.body === 'object' ? (err.body as Record<string, unknown>) : {}
  const token = body.enroll_token
  return typeof token === 'string' && /^sso_enroll:[A-Za-z0-9_-]{16,128}$/.test(token) ? token : null
}

/** The second-factor challenge is expired or burned by wrong answers: sign in again from the start. */
function isMfaChallengeGone(err: unknown): boolean {
  const code = errorCode(err)
  return code === 'mfa_expired' || code === 'mfa_attempts_exceeded'
}

/** What to tell the person when an SSO start was refused: the page's words for a public code, else the usual text. */
function ssoStartError(err: unknown): string {
  const code = errorCode(err)
  return code && SSO_ERROR_CODES.includes(code) ? ssoErrorText(code) : describeError(err)
}

/** The password policy's refusal, one rule per line (the server joins the rules with ';'), or null for any other error. */
function passwordPolicyText(err: unknown): string | null {
  if (errorCode(err) !== 'password_policy' || !(err instanceof Error)) return null
  return err.message.split(';').map((s) => s.trim()).filter(Boolean).join('\n')
}

// ── Component ───────────────────────────────────────────────────────

export function UniversalLogin() {
  const navigate = useNavigate()
  const [parsed] = useState(() => getOAuthParams())
  // The login hint pre-fills the identifier and goes no further: the request the page parks or builds links from has
  // none, and the address bar loses it on load.
  const oauth = useMemo(() => withoutLoginHint(parsed), [parsed])
  useEffect(() => { scrubLoginHint() }, [])
  const [config, setConfig] = useState(DEFAULT_SIGN_IN_OPTIONS)
  // The app's display name from GET /clients/:id/branding. Never the raw client id.
  const appName = useClientBranding(oauth.clientId)?.name ?? ''
  const productName = useProductName()
  const brand = useBrand(oauth.clientId)
  /** The operator's words for a key (console Branding), else the default. */
  const t = (key: string, fallback: string) => brandText(brand, key, fallback)

  // ── Core state ──
  const [step, setStep] = useState<Step>('identify')
  const [direction, setDirection] = useState<'forward' | 'backward'>('forward')
  const [identifier, setIdentifier] = useState(parsed.loginHint)
  /** "Did you mean ...?" under the identifier: offered, never applied on its own (lib/identifier-hint.ts). */
  const [identifierHint, setIdentifierHint] = useState<string | null>(null)
  // Offered once typing pauses, not on blur: a line appearing as the field loses focus would move the Continue button
  // out from under a click that is already on its way.
  useEffect(() => {
    setIdentifierHint(null)
    const timer = window.setTimeout(() => setIdentifierHint(suggestIdentifier(identifier)), 700)
    return () => window.clearTimeout(timer)
  }, [identifier])
  const [identifyResult, setIdentifyResult] = useState<IdentifyResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(() => signedOutNotice())

  // ── OTP state ──
  const [otpRequestId, setOtpRequestId] = useState('')
  const [otpCode, setOtpCode] = useState('')
  // An account an email code just created (passwordless sign-up): its tokens wait for the name.
  const [newAccount, setNewAccount] = useState<{ accessToken: string; refreshToken: string } | null>(null)
  const [newName, setNewName] = useState('')
  const [resendTimer, setResendTimer] = useState(0)
  // Emailed sign-in link: offered only when the public sign-in experience turns it on for email.
  const [magicLinkEnabled, setMagicLinkEnabled] = useState(false)
  const [linkSent, setLinkSent] = useState(false)
  const [linkSending, setLinkSending] = useState(false)
  const resendIntervalRef = useRef<ReturnType<typeof setInterval> | undefined>(undefined)

  // ── Password state ──
  const [password, setPassword] = useState('')
  // A starting password an administrator set: the single-use change token (memory only) and the new password.
  const [changeAfterBreach, setChangeAfterBreach] = useState(false)
  const [changeToken, setChangeToken] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [newPasswordConfirm, setNewPasswordConfirm] = useState('')

  // ── MFA state ──
  const [mfaToken, setMfaToken] = useState('')
  // Terms the client requires before the redirect, and the token that will finish it.
  const [pendingTerms, setPendingTerms] = useState<PendingTerms | null>(null)
  const [termsAccepted, setTermsAccepted] = useState(false)
  const [termsToken, setTermsToken] = useState('')
  const [mfaMethods, setMfaMethods] = useState<string[]>([])
  const [mfaCode, setMfaCode] = useState('')

  // ── MFA enrollment state (mandatory policy; the token lives in mfaToken, memory only) ──
  const [enrollFactors, setEnrollFactors] = useState<string[]>([])
  const [enrollView, setEnrollView] = useState<'pick' | 'totp' | 'backup'>('pick')
  const [enrollQr, setEnrollQr] = useState('')
  const [enrollSecret, setEnrollSecret] = useState('')
  const [passkeyEnrolled, setPasskeyEnrolled] = useState(false)
  // After TOTP is enabled and /login/mfa succeeds: the held access token (memory only) and the one-time backup codes.
  const [enrollAccessToken, setEnrollAccessToken] = useState('')
  const [enrollRefreshToken, setEnrollRefreshToken] = useState('')
  const [backupCodes, setBackupCodes] = useState<string[]>([])
  const [codesCopied, setCodesCopied] = useState(false)

  // ── Register state ──
  const [regName, setRegName] = useState('')
  const [regPassword, setRegPassword] = useState('')
  // Set while the code step finishes a code-first sign-up (`/register/email/*`) rather than a sign-in.
  const [signupToken, setSignupToken] = useState<string | null>(null)
  const [regConfirm, setRegConfirm] = useState('')

  // ── SSO state ──
  const [ssoSlug, setSsoSlug] = useState('')
  // Set while the person adds a first passkey or authenticator app because their organization requires SSO and
  // they have none: the enrolment ends at the organization's sign-in, not at a token.
  const [ssoEnrol, setSsoEnrol] = useState<{ slug: string } | null>(null)

  // ── LDAP state ──
  const [ldapLogin, setLdapLogin] = useState('')
  const [ldapPassword, setLdapPassword] = useState('')

  // ── Lockout state ──
  const [lockoutSeconds, setLockoutSeconds] = useState(0)
  const [lockoutIsRateLimit, setLockoutIsRateLimit] = useState(false)
  const lockoutIntervalRef = useRef<ReturnType<typeof setInterval> | undefined>(undefined)

  // ── Captcha (null unless the public sign-in experience says turnstile) ──
  const [captcha, setCaptcha] = useState<CaptchaConfig | null>(null)
  const captchaTokenRef = useRef('')
  const captchaWidgetRef = useRef<string | undefined>(undefined)
  const captchaUsedAtRef = useRef(0)

  // ── Passkey mediation ──
  const conditionalAbortRef = useRef<AbortController | undefined>(undefined)
  const identifierInputRef = useRef<HTMLInputElement>(null)

  // ── Derived ──
  const isEmail = identifier.trim().includes('@') && !identifier.trim().startsWith('+')

  // ── Navigation helpers ──
  /** Show a sign-in error; an organization that enforces SSO sends the browser to its SSO instead. */
  function fail(err: unknown) {
    // A phone-code sign-in that SSO refuses may carry a token that adds a first factor: the factor is what proves
    // the account when the organization's sign-in links to it.
    const slug = ssoRequiredSlug(err)
    const enrolToken = ssoEnrolToken(err)
    if (slug && enrolToken) {
      setSsoEnrol({ slug })
      void beginEnrollment(enrolToken)
      return
    }
    setError(describeError(err))
    redirectIfSsoRequired(err, oauth, readReturnTo())
  }

  const goForward = (next: Step) => { setDirection('forward'); setError(''); setStep(next) }
  const goBack = (prev: Step) => { setDirection('backward'); setError(''); setStep(prev) }

  // ── Lifecycle ──
  useEffect(() => {
    fetchCaptchaConfig().then(setCaptcha)
    fetchMagicLinkEnabled().then(setMagicLinkEnabled)
    loadPublicSignInExperience().then((exp) => setConfig(signInOptions(exp)))
  }, [])

  useEffect(() => {
    identifierInputRef.current?.focus()

    return () => {
      if (resendIntervalRef.current) clearInterval(resendIntervalRef.current)
      if (lockoutIntervalRef.current) clearInterval(lockoutIntervalRef.current)
    }
  }, [])

  // Passkey autofill runs only while the identifier step is showing: started when
  // the step mounts, aborted when leaving it (submit, OTP/password/passkey switch, unmount).
  useEffect(() => {
    if (step !== 'identify') return
    const abort = new AbortController()
    conditionalAbortRef.current = abort
    startConditionalMediation(apiPost, async (sessionId, credential) => {
      await handlePasskeyFinish(sessionId, credential)
    }, abort)

    return () => {
      abort.abort()
      if (conditionalAbortRef.current === abort) conditionalAbortRef.current = undefined
    }
  }, [step])

  // ── Resend timer ──
  function startResendTimer() {
    setResendTimer(30)
    if (resendIntervalRef.current) clearInterval(resendIntervalRef.current)
    resendIntervalRef.current = setInterval(() => {
      setResendTimer(t => {
        if (t <= 1) { clearInterval(resendIntervalRef.current!); return 0 }
        return t - 1
      })
    }, 1000)
  }

  // ── Lockout timer ──
  function startLockoutTimer(seconds: number) {
    setLockoutSeconds(seconds)
    if (lockoutIntervalRef.current) clearInterval(lockoutIntervalRef.current)
    lockoutIntervalRef.current = setInterval(() => {
      setLockoutSeconds(t => {
        if (t <= 1) { clearInterval(lockoutIntervalRef.current!); return 0 }
        return t - 1
      })
    }, 1000)
  }

  // ── Complete login (OAuth or dashboard redirect) ──
  async function completeLogin(accessToken: string, loginMethod: 'password' | 'otp', refreshToken = '') {
    await silentPasskeyEnrollment(accessToken, loginMethod).catch(() => {})

    if (isOAuthFlow(oauth)) {
      const terms = await fetchRequiredTerms(accessToken, oauth.clientId)
      if (terms) {
        setPendingTerms(terms)
        setTermsToken(accessToken)
        setTermsAccepted(false)
        setLoading(false)
        goForward('terms')
        return
      }
      await finishOAuth(accessToken)
    } else {
      // No OAuth client waiting: this is a sign-in to the account pages. Trade the tokens for the
      // session cookie, and go back to an invitation that was opened while signed out. A full load, so
      // the auth provider asks who is signed in.
      await startWebSession(accessToken, refreshToken)
      window.location.href = postSignInPath()
    }
  }

  async function finishOAuth(accessToken: string) {
    try {
      const redirectUrl = await completeOAuthFlow(accessToken, oauth)
      // An app that needs the person's consent is answered on /authorize/consent. This sign-in belongs to
      // that app, so it never becomes a site cookie (server 647938a): the consent page is opened in the app
      // and posts with this access token, held in memory. The other outcomes leave this site and keep nothing.
      followOAuthResult(redirectUrl, accessToken, navigate)
    } catch (err) {
      // The server asks for the terms before it issues a code: show the terms step, then finish again.
      if (errorCode(err) === 'terms_required') {
        const terms = await fetchRequiredTerms(accessToken, oauth.clientId)
        if (terms) {
          setPendingTerms(terms)
          setTermsToken(accessToken)
          setTermsAccepted(false)
          setLoading(false)
          goForward('terms')
          return
        }
      }
      fail(err)
      setLoading(false)
    }
  }

  const handleAcceptTerms = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!termsAccepted) { setError(t('ul.tick_the_box_to_continue', "Tick the box to continue")); return }
    setLoading(true)
    setError('')
    try {
      await acceptTerms(termsToken)
      await finishOAuth(termsToken)
    } catch (err) {
      fail(err)
      setLoading(false)
    }
  }

  // ════════════════════════════════════════════════════════════════════
  // STEP 1: IDENTIFY
  // ════════════════════════════════════════════════════════════════════

  const handleIdentify = async (e: React.FormEvent) => {
    e.preventDefault()
    let id = cleanIdentifier(identifier)
    if (!id) { setError(identifierCopy(config.identifierType).empty); return }
    if (id !== identifier) setIdentifier(id)

    // A phone number carries its country code; nothing is guessed from bare digits.
    const looksLikePhone = /^\+?[\d\s\-().]+$/.test(id)
    if (config.identifierType === 'phone' || (config.identifierType === 'both' && looksLikePhone)) {
      const phone = normalizePhone(id)
      if (!phone) {
        setError(t('ul.enter_the_phone_number_with_its', "Enter the phone number with its country code, like +1 415 555 0123"))
        return
      }
      id = phone
      setIdentifier(id)
    } else if (!id.includes('@') || !id.includes('.') || /[\s,]/.test(id)) {
      const hint = suggestIdentifier(id)
      setIdentifierHint(hint)
      setError(hint
        ? t('ul.check_the_address', "Check the address")
        : config.identifierType === 'email' ? t('ul.enter_a_valid_email', "Enter a valid email address") : t('ul.enter_a_valid_email_or_phone', "Enter a valid email address or phone number"))
      return
    }
    setIdentifierHint(null)

    conditionalAbortRef.current?.abort()

    setLoading(true)
    setError('')
    setLinkSent(false)
    try {
      // The page can start an organization sign-in, so an address on an SSO domain may answer `sso`.
      const supports = ['sso']
      // No token at first: the server asks for one only once this client has asked about many identifiers
      // (`captcha_required`). The widget is already on this step, so the retry spends its token.
      let res: IdentifyResponse
      try {
        res = await identifyAccount<IdentifyResponse>(id, supports, undefined, oauth.clientId || undefined)
      } catch (err) {
        if (!isCaptchaRequired(err) || !captcha) throw err
        res = await withCaptcha((token) => identifyAccount<IdentifyResponse>(id, supports, token, oauth.clientId || undefined))
      }
      setIdentifyResult(res)

      if (res.status === 'sso' && res.sso) {
        // The sign-in is the organization's now: its brand goes on the frame (docs: advanced/branding.md).
        setBrandOrganization(res.sso.org_slug)
        // Only the organization's own sign-in: go there. Otherwise let the person choose.
        if (res.methods.every((m) => m === 'sso')) await beginSso(res.sso.org_slug, id)
        else goForward('sso-choice')
      } else if (res.status === 'new_user') {
        if (res.is_email) {
          const next = newEmailNext(res, config.showRegister)
          if (next === 'code') {
            // This app lets an email code create the account: no password, the name comes after the code.
            await doSendOtp(id, true)
            goForward('otp')
          } else if (next === 'register') {
            goForward('register')
          } else {
            setError(t('ul.no_account_found_contact_your_administrator', "No account found. Contact your administrator."))
          }
        } else {
          await doSendOtp(id, res.is_email || false)
          goForward('otp')
        }
      } else {
        // Prefer passkey → password (email) → OTP → password (phone fallback).
        // Email accounts always include `email_otp` in methods; without this
        // order we'd blast an OTP even when the user has a password set
        const hasPassword =
          res.password_set === true || res.methods.includes('password')
        const emailLogin = res.is_email === true || id.includes('@')

        if (res.passkey_available && res.methods.includes('passkey')) {
          goForward('passkey')
        } else if (emailLogin && hasPassword) {
          goForward('password')
        } else if (res.methods.includes('otp') || res.methods.includes('email_otp')) {
          await doSendOtp(id, res.is_email || false)
          goForward('otp')
        } else if (hasPassword) {
          goForward('password')
        } else {
          setError(t('ul.no_login_methods_available_for_this', "This account has no way to sign in here. Contact your administrator."))
        }
      }
    } catch (err) {
      fail(err)
    } finally {
      setLoading(false)
    }
  }

  // ════════════════════════════════════════════════════════════════════
  // OTP SENDING
  // ════════════════════════════════════════════════════════════════════

  /**
   * Run a start request with the current Turnstile token (none when captcha is off). The token
   * is single use, so the widget is reset afterwards. The widget lives on the steps that start
   * a gated request (CAPTCHA_STEPS); from any other step the user goes back to identify.
   */
  async function withCaptcha<T>(call: (token?: string) => Promise<T>): Promise<T> {
    if (!captcha) return call(undefined)
    let token = captchaTokenRef.current
    // A request that just used the token has the widget making a new one; give it a moment
    // (register, then send the code, is two gated requests in a row).
    if (!token && Date.now() - captchaUsedAtRef.current < 20_000) {
      for (let i = 0; i < 40 && !token; i++) {
        await new Promise((r) => setTimeout(r, 250))
        token = captchaTokenRef.current
      }
    }
    if (!token) {
      if (!CAPTCHA_STEPS.includes(step)) goBack('identify')
      throw new Error(captchaPending())
    }
    captchaTokenRef.current = ''
    captchaUsedAtRef.current = Date.now()
    try {
      return await call(token)
    } finally {
      if (captchaWidgetRef.current) window.turnstile?.reset(captchaWidgetRef.current)
    }
  }

  async function doSendOtp(id: string, emailFlag: boolean) {
    const res = await withCaptcha((token) => sendOtp(id, emailFlag, token, oauth.clientId || undefined))
    setOtpRequestId(res.request_id)
    startResendTimer()
  }

  const handleResendOtp = async () => {
    if (resendTimer > 0) return
    setError('')
    try {
      if (signupToken) {
        // A sign-up's code comes from its own start; a new start sends a new code.
        const started = await withCaptcha((token) => startEmailSignup(identifier.trim(), token, oauth.clientId))
        setSignupToken(started.signup_token)
        setOtpRequestId(started.request_id)
        startResendTimer()
      } else {
        await doSendOtp(identifier.trim(), isEmail)
      }
    } catch (err) {
      fail(err)
    }
  }

  /** Email a sign-in link instead of using the code. The OAuth request is parked for the link's page. */
  const handleSendMagicLink = async () => {
    if (linkSending) return
    setLinkSending(true)
    setError('')
    try {
      rememberOAuthState(oauth)
      await withCaptcha((token) => sendMagicLink(identifier.trim(), oauth.clientId, token))
      setLinkSent(true)
    } catch (err) {
      fail(err)
    } finally {
      setLinkSending(false)
    }
  }

  // ════════════════════════════════════════════════════════════════════
  // STEP 2a: OTP VERIFY
  // ════════════════════════════════════════════════════════════════════

  /**
   * A new password owed after the second factor (the password was right but is in a known breach): open the change
   * step with the token. True when it did, so the caller skips the sign-in.
   */
  function openBreachChangeStep(res: LoginResponse): boolean {
    if (!res.password_change_required || !res.password_change_token) return false
    setChangeToken(res.password_change_token)
    setChangeAfterBreach(true)
    setPassword(''); setNewPassword(''); setNewPasswordConfirm('')
    setMfaCode('')
    goForward('change-password')
    return true
  }

  /** The second-factor step owed after a password or a code (`requires_mfa`). */
  async function startSecondFactor(res: LoginResponse) {
    if (!res.mfa_token) return
    if (res.enrollment_required) {
      await beginEnrollment(res.mfa_token)
      return
    }
    setMfaToken(res.mfa_token)
    setMfaMethods(res.mfa_methods || ['totp'])
    if (res.mfa_methods?.includes('passkey')) {
      await triggerPasskeyMfa(res.mfa_token)
    } else if (res.mfa_methods?.includes('totp')) {
      goForward('mfa-totp')
    } else if (res.mfa_methods?.includes('backup')) {
      goForward('mfa-backup')
    }
  }

  const handleVerifyOtp = async (e?: React.FormEvent, codeOverride?: string) => {
    e?.preventDefault()
    const code = codeOverride || otpCode
    if (code.length < 4) { setError(t('ul.enter_the_verification_code', "Enter the verification code")); return }

    setLoading(true)
    setError('')
    try {
      if (signupToken) {
        const done = await finishEmailSignup(signupToken, code, regPassword, regName || undefined, oauth.clientId)
        setSignupToken(null)
        // The account exists; a required second factor comes before any token.
        if (done.requires_mfa) {
          await startSecondFactor(done)
          return
        }
        if (!done.access_token) throw new Error(tr('err.unknown', "Something went wrong. Try again."))
        await completeLogin(done.access_token, 'otp', done.refresh_token)
        return
      }
      const res = await verifyOtp(identifier.trim(), code, otpRequestId, isEmail, oauth.clientId)
      if (res.mfa) {
        await startSecondFactor(res.mfa)
        return
      }
      if (res.isNewUser) {
        // The code just created the account: ask for a name once, then carry on with the sign-in.
        setNewAccount({ accessToken: res.accessToken, refreshToken: res.refreshToken })
        setNewName('')
        goForward('name')
        return
      }
      await completeLogin(res.accessToken, 'otp', res.refreshToken)
    } catch (err) {
      fail(err)
      setOtpCode('')
    } finally {
      setLoading(false)
    }
  }

  /** Save the new account's name, then finish the sign-in it started. */
  const handleSaveName = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newAccount) return
    const name = newName.trim()
    if (!name) { setError(t('ul.enter_your_name', "Enter your name")); return }
    if (name.length > 100) { setError(t('ul.use_at_most_100_characters', "Use at most 100 characters")); return }
    setLoading(true)
    setError('')
    try {
      await saveProfileName(newAccount.accessToken, name)
      const { accessToken, refreshToken } = newAccount
      setNewAccount(null)
      await completeLogin(accessToken, 'otp', refreshToken)
    } catch (err) {
      fail(err)
    } finally {
      setLoading(false)
    }
  }

  const handleOtpComplete = useCallback((value: string) => {
    setOtpCode(value)
    // Auto-submit with the value directly — don't read from state (race condition)
    handleVerifyOtp(undefined, value)
  }, [identifier, otpRequestId, isEmail, oauth.clientId, signupToken, regPassword, regName])

  // ════════════════════════════════════════════════════════════════════
  // STEP 2b: PASSWORD
  // ════════════════════════════════════════════════════════════════════

  const handlePasswordLogin = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!password) { setError(t('ul.enter_your_password', "Enter your password")); return }

    setLoading(true)
    setError('')
    try {
      const res = await withCaptcha((token) =>
        loginWithPassword(identifier.trim(), password, isEmail, oauth.clientId, token),
      )

      if (res.password_change_required && res.password_change_token) {
        // The right starting password: choose a new one before anything else.
        setChangeToken(res.password_change_token)
        setChangeAfterBreach(false)
        setPassword(''); setNewPassword(''); setNewPasswordConfirm('')
        goForward('change-password')
      } else if (res.requires_mfa && res.mfa_token) {
        await startSecondFactor(res)
      } else if (res.access_token) {
        await completeLogin(res.access_token, 'password', res.refresh_token)
      }
    } catch (err) {
      const lockout = retryAfterSeconds(err)
      if (lockout !== null) {
        const locked = errorCode(err) === 'account_locked'
        setLockoutIsRateLimit(!locked)
        startLockoutTimer(lockout)
        setError('')
      } else if (errorCode(err) === 'password_expired') {
        const id = identifier.trim()
        if (isEmail) {
          window.location.href = `/password/reset?email=${encodeURIComponent(id)}`
        } else {
          window.location.href = `/reset-password?phone=${encodeURIComponent(id)}`
        }
        return
      } else if (errorCode(err) === 'no_password') {
        setError(t('ul.this_account_uses_otp_login_only', "This account signs in with a code only."))
      } else {
        fail(err)
      }
      setPassword('')
    } finally {
      setLoading(false)
    }
  }

  // ════════════════════════════════════════════════════════════════════
  // STEP 2b': CHANGE A STARTING PASSWORD (account an administrator created)
  // ════════════════════════════════════════════════════════════════════

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newPassword) { setError(t('ul.enter_a_new_password', "Enter a new password")); return }
    if (newPassword !== newPasswordConfirm) { setError(t('ul.passwords_don_t_match', "Passwords don't match")); return }

    setLoading(true)
    setError('')
    try {
      await completePasswordChange(changeToken, newPassword)
    } catch (err) {
      if (isPasswordChangeTokenExpired(err)) {
        // Spent or older than 5 minutes: the starting password still works, so sign in with it again.
        setChangeToken(''); setNewPassword(''); setNewPasswordConfirm(''); setPassword('')
        goBack('password')
        setError(changeAfterBreach
          ? t('ul.too_long_sign_in_again', "That took too long. Sign in again.")
          : t('ul.too_long_sign_in_with_given', "That took too long. Sign in again with the password you were given."))
      } else {
        // The policy's rules come joined with ';': one per line.
        setError(passwordPolicyText(err) ?? describeError(err))
      }
      setLoading(false)
      return
    }

    // Changed. The server issued no tokens and ended every session: continue the sign-in with the new password, so
    // the second-factor rules apply as on any sign-in.
    setChangeToken('')
    setChangeAfterBreach(false)
    const chosen = newPassword
    setNewPassword(''); setNewPasswordConfirm('')
    try {
      const res = await withCaptcha((token) =>
        loginWithPassword(identifier.trim(), chosen, isEmail, oauth.clientId, token),
      )
      if (res.requires_mfa && res.mfa_token) {
        await startSecondFactor(res)
      } else if (res.access_token) {
        await completeLogin(res.access_token, 'password', res.refresh_token)
      } else {
        setPassword('')
        goBack('password')
        setError(t('ul.your_password_is_changed_sign_in', "Your password is changed. Sign in with your new password."))
      }
    } catch (err) {
      // The change stands; only the sign-in after it failed.
      setPassword('')
      goBack('password')
      setError(`${tr('ul.password_changed', "Your password is changed.")} ${describeError(err)}`)
    } finally {
      setLoading(false)
    }
  }

  const forgotPasswordHref = () => {
    const id = identifier.trim()
    if (isEmail) return `/password/reset?email=${encodeURIComponent(id)}`
    return `/reset-password?phone=${encodeURIComponent(id)}`
  }

  // ════════════════════════════════════════════════════════════════════
  // STEP 2c: PASSKEY
  // ════════════════════════════════════════════════════════════════════

  async function triggerPasskeyLogin() {
    setLoading(true)
    setError('')
    try {
      const beginRes = await apiPost<{ challenge: any; session_id: string }>(
        '/login/passkey/start', { identifier: identifier.trim(), supports: PASSKEY_SIGN_IN_SUPPORTS }
      )
      const opts = parsePublicKeyOptions(beginRes.challenge)
      const credential = await navigator.credentials.get({
        publicKey: { ...opts, userVerification: 'required' },
      }) as PublicKeyCredential
      await handlePasskeyFinish(beginRes.session_id, credential)
    } catch (err: any) {
      if (err?.name === 'NotAllowedError' || err?.name === 'AbortError') {
        setError('')
      } else {
        fail(err)
      }
      setLoading(false)
    }
  }

  async function handlePasskeyFinish(sessionId: string, credential: PublicKeyCredential) {
    setLoading(true)
    setError('')
    try {
      const res = await apiPost<PasskeyLoginResponse | LoginResponse>('/login/passkey/finish', {
        session_id: sessionId,
        credential: serializeAssertionForServer(credential),
        client_id: oauth.clientId || undefined,
      })
      // A rule fired and the account has an authenticator app: the passkey was the first factor, the code is next.
      if ('requires_mfa' in res && res.requires_mfa && res.mfa_token) {
        await startSecondFactor(res)
        setLoading(false)
        return
      }
      const tokens = res as PasskeyLoginResponse
      await completeLogin(tokens.access_token, 'password', tokens.refresh_token)
    } catch (err) {
      fail(err)
      setLoading(false)
    }
  }

  useEffect(() => {
    if (step === 'passkey') {
      triggerPasskeyLogin()
    }
  }, [step])

  // ════════════════════════════════════════════════════════════════════
  // STEP 2d: REGISTER
  // ════════════════════════════════════════════════════════════════════

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault()
    if (regPassword.length < 8) { setError(t('ul.password_must_be_at_least_8', "Password must be at least 8 characters")); return }
    if (regPassword !== regConfirm) { setError(t('ul.passwords_don_t_match', "Passwords don't match")); return }

    setLoading(true)
    setError('')
    try {
      // Code first: the account exists only after the code sent to this address is entered.
      const started = await withCaptcha((token) => startEmailSignup(identifier.trim(), token, oauth.clientId))
      setSignupToken(started.signup_token)
      setOtpRequestId(started.request_id)
      setOtpCode('')
      startResendTimer()
      goForward('otp')
    } catch (err) {
      const policy = passwordPolicyText(err)
      if (policy) {
        setError(policy)
      } else {
        fail(err)
      }
    } finally {
      setLoading(false)
    }
  }

  // ════════════════════════════════════════════════════════════════════
  // STEP 3: MFA
  // ════════════════════════════════════════════════════════════════════

  const handleMfaTotp = async (e?: React.FormEvent, codeOverride?: string) => {
    e?.preventDefault()
    const code = codeOverride || mfaCode
    if (code.length < 6) { setError(t('ul.enter_the_6_digit_code', "Enter the 6-digit code")); return }

    setLoading(true)
    setError('')
    try {
      const res = await verifyMfa(mfaToken, code, 'totp', oauth.clientId)
      if (openBreachChangeStep(res)) return
      if (res.access_token) await completeLogin(res.access_token, 'password', res.refresh_token)
    } catch (err) {
      if (isMfaChallengeGone(err)) {
        fail(err)
        setTimeout(() => goBack('identify'), 2000)
      } else {
        fail(err)
        setMfaCode('')
      }
    } finally {
      setLoading(false)
    }
  }

  const handleMfaBackup = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!mfaCode.trim()) { setError(t('ul.enter_your_backup_code', "Enter your backup code")); return }

    setLoading(true)
    setError('')
    try {
      const res = await verifyMfa(mfaToken, mfaCode.trim(), 'backup', oauth.clientId)
      if (openBreachChangeStep(res)) return
      if (res.access_token) await completeLogin(res.access_token, 'password', res.refresh_token)
    } catch (err) {
      if (isMfaChallengeGone(err)) {
        fail(err)
        setTimeout(() => goBack('identify'), 2000)
      } else {
        fail(err)
        setMfaCode('')
      }
    } finally {
      setLoading(false)
    }
  }

  async function triggerPasskeyMfa(token: string, onFail?: (err: unknown) => void) {
    setLoading(true)
    setError('')
    try {
      const beginRes = await apiPost<{ challenge: any; session_id: string }>(
        '/login/mfa/passkey/start', { mfa_token: token }
      )
      const opts = parsePublicKeyOptions(beginRes.challenge)
      const credential = await navigator.credentials.get({
        publicKey: { ...opts, userVerification: 'required' },
      }) as PublicKeyCredential

      const res = await apiPost<LoginResponse>('/login/mfa/passkey/finish', {
        mfa_token: token,
        session_id: beginRes.session_id,
        credential: formatAssertionForServer(credential),
        client_id: oauth.clientId || undefined,
      })
      if (openBreachChangeStep(res)) return
      if (res.access_token) await completeLogin(res.access_token, 'password', res.refresh_token)
    } catch (err) {
      if (onFail) onFail(err)
      else goForward(mfaMethods.includes('totp') ? 'mfa-totp' : 'mfa-backup')
      setLoading(false)
    }
  }

  // ════════════════════════════════════════════════════════════════════
  // STEP 3c: ENROLL MFA (mandatory policy, user has no factor yet)
  // ════════════════════════════════════════════════════════════════════

  function clearEnrollment() {
    setSsoEnrol(null)
    setMfaToken('')
    setMfaCode('')
    setEnrollQr('')
    setEnrollSecret('')
    setEnrollView('pick')
    setPasskeyEnrolled(false)
    setEnrollAccessToken('')
    setEnrollRefreshToken('')
    setBackupCodes([])
    setCodesCopied(false)
  }

  // The enrollment token is a 10-minute bearer; a 401 means it is gone.
  function enrollmentExpired() {
    clearEnrollment()
    goBack('identify')
    setError(t('ul.session_expired_please_sign_in_again', "Your session ended. Sign in again."))
  }

  const isUnauthorized = (err: unknown) => (err as { status?: number })?.status === 401

  // The account already has a passkey or an authenticator app, so this forced enrolment cannot add one (server
  // 39550c8). Back to the start, saying what to do: sign in with that factor, then add another from Security.
  function enrollmentHasFactor() {
    clearEnrollment()
    goBack('identify')
    setError(t('ul.this_account_already_has_a_passkey', "This account already has a passkey or an authenticator app. Sign in with it to continue. You can add another one from Security in your account."))
  }

  async function beginEnrollment(token: string) {
    setMfaToken(token)
    setMfaMethods([])
    setMfaCode('')
    setPasskeyEnrolled(false)

    // The public view may not list factors; then offer what the browser can do and let the server decide.
    const allowed = (await fetchMfaFactors()) ?? ['totp', 'webauthn']
    const canPasskey = typeof window !== 'undefined' && !!window.PublicKeyCredential
    const factors = allowed.filter(f => f === 'totp' || (f === 'webauthn' && canPasskey))
    if (factors.length === 0) {
      setMfaToken('')
      setError(t('ul.this_browser_cannot_set_up_2', "This browser can't set up 2-step verification. Try another browser."))
      return
    }

    setEnrollFactors(factors)
    setEnrollView('pick')
    goForward('enroll_mfa')
    if (factors.length === 1 && factors[0] === 'totp') await startEnrollTotp(token)
  }

  async function startEnrollTotp(token: string = mfaToken) {
    setLoading(true)
    setError('')
    try {
      const res = await apiPost<{ qr_uri: string; secret: string }>('/2fa/totp/setup', {}, token)
      // Rendered locally so the secret never leaves the page.
      const QRCode = (await import('qrcode')).default
      const dataUrl = await QRCode.toDataURL(res.qr_uri, {
        width: 200,
        margin: 2,
        color: { dark: '#000000', light: '#FFFFFF' }, // design-allow: hex (a QR code is dark on light in every theme)
      })
      setEnrollQr(dataUrl)
      setEnrollSecret(res.secret)
      setMfaCode('')
      setEnrollView('totp')
    } catch (err) {
      if (isUnauthorized(err)) enrollmentExpired()
      else if (isExistingFactorRefusal(err)) enrollmentHasFactor()
      else fail(err)
    } finally {
      setLoading(false)
    }
  }

  const handleEnrollTotp = async (e?: React.FormEvent, codeOverride?: string) => {
    e?.preventDefault()
    const code = codeOverride || mfaCode
    if (code.length < 6) { setError(t('ul.enter_the_6_digit_code', "Enter the 6-digit code")); return }

    setLoading(true)
    setError('')
    let codes: string[] = []
    try {
      const res = await apiPost<{ enabled: boolean; backup_codes: string[] }>('/2fa/totp/enable', { code }, mfaToken)
      codes = res.backup_codes
    } catch (err) {
      if (isUnauthorized(err)) enrollmentExpired()
      else { fail(err); setMfaCode('') }
      setLoading(false)
      return
    }

    // The enrolment token signs nobody in: show the backup codes, then send the person to their organization.
    if (ssoEnrol) {
      setBackupCodes(codes)
      setEnrollView('backup')
      setLoading(false)
      return
    }

    // Finish the sign-in with the same code while it is still fresh. The result is held, not passed to
    // completeLogin, so the backup codes can be shown first; Continue completes the login from it.
    try {
      const res = await verifyMfa(mfaToken, code, 'totp', oauth.clientId)
      if (res.access_token) {
        setEnrollAccessToken(res.access_token)
        setEnrollRefreshToken(res.refresh_token ?? '')
        setBackupCodes(codes)
        setEnrollView('backup')
      } else {
        setError(t('ul.sign_in_did_not_finish_enter', "Couldn't finish signing in. Enter the code again."))
        setMfaCode('')
      }
    } catch (err) {
      if (isMfaChallengeGone(err)) enrollmentExpired()
      else { fail(err); setMfaCode('') }
    } finally {
      setLoading(false)
    }
  }

  const copyBackupCodes = async () => {
    try {
      await navigator.clipboard.writeText(backupCodes.join('\n'))
      setCodesCopied(true)
      setTimeout(() => setCodesCopied(false), 2000)
    } catch { /* clipboard blocked: the codes stay on screen */ }
  }

  // Completes the sign-in from the result held after enable. No second /login/mfa call, no re-enable.
  const handleEnrollContinue = async () => {
    if (ssoEnrol) {
      await beginSso(ssoEnrol.slug, isEmail ? identifier.trim() : undefined)
      return
    }
    if (!enrollAccessToken) return
    setLoading(true)
    setError('')
    try {
      await completeLogin(enrollAccessToken, 'password', enrollRefreshToken)
    } catch (err) {
      fail(err)
      setLoading(false)
    }
  }

  const handleEnrollPasskey = async () => {
    setLoading(true)
    setError('')
    if (!passkeyEnrolled) {
      try {
        const start = await apiPost<{ challenge: any; session_id: string }>(
          '/2fa/passkey/register/start', {}, mfaToken
        )
        const publicKey = parsePublicKeyCreationOptions(start.challenge)
        const credential = await navigator.credentials.create({ publicKey }) as PublicKeyCredential | null
        if (!credential) { setLoading(false); return }
        await apiPost('/2fa/passkey/register/finish', {
          session_id: start.session_id,
          name: `${navigator.platform}, ${new Date().toLocaleDateString()}`,
          credential: formatAttestationForServer(credential),
        }, mfaToken)
        setPasskeyEnrolled(true)
      } catch (err) {
        if (isUnauthorized(err)) enrollmentExpired()
        else if (isExistingFactorRefusal(err)) enrollmentHasFactor()
        else if ((err as { name?: string })?.name === 'NotAllowedError') setError(t('ul.passkey_setup_was_cancelled', "Passkey setup was cancelled."))
        else fail(err)
        setLoading(false)
        return
      }
    }

    // The passkey now exists. An enrolment for SSO ends at the organization's sign-in, which links the account
    // with it; any other enrolment finishes the login through the normal passkey MFA path.
    if (ssoEnrol) {
      await beginSso(ssoEnrol.slug, isEmail ? identifier.trim() : undefined)
      return
    }
    await triggerPasskeyMfa(mfaToken, (err) => {
      if (isMfaChallengeGone(err) || isUnauthorized(err)) enrollmentExpired()
      else setError(t('ul.passkey_saved_but_sign_in_did', "Passkey saved, but couldn't finish signing in. Try again."))
    })
  }

  // ════════════════════════════════════════════════════════════════════
  // STEP S: SSO
  // ════════════════════════════════════════════════════════════════════

  /**
   * Leave for the organization's identity provider. The OAuth request is parked in this tab first, under the
   * `flow_id` the server hands back with the finished sign-in, so `/sign-in/sso` can complete it.
   * `hint` is the address the person typed; it travels in the body and reaches the IdP as a login hint.
   */
  async function beginSso(slug: string, hint?: string) {
    setLoading(true)
    setError('')
    try {
      const flowId = beginSsoFlow(oauth, readReturnTo())
      window.location.href = await startSso(slug, flowId, hint)
    } catch (err) {
      endSsoFlow()
      setError(ssoStartError(err))
      setLoading(false)
    }
  }

  const handleSso = (e: React.FormEvent) => {
    e.preventDefault()
    const slug = ssoSlug.trim().toLowerCase()
    if (!slug) { setError(t('ul.enter_your_organization_identifier', "Enter your organization identifier")); return }
    void beginSso(slug, isEmail ? identifier.trim() : undefined)
  }

  // ════════════════════════════════════════════════════════════════════
  // STEP L: LDAP
  // ════════════════════════════════════════════════════════════════════

  const handleLdap = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!ldapLogin.trim()) { setError(t('ul.enter_your_username', "Enter your username")); return }
    if (!ldapPassword) { setError(t('ul.enter_your_password', "Enter your password")); return }

    setLoading(true)
    setError('')
    try {
      const res = await loginLdap(ldapLogin.trim(), ldapPassword, oauth.clientId)
      if (res.requires_mfa && res.mfa_token) await startSecondFactor(res)
      else if (res.access_token) await completeLogin(res.access_token, 'password', res.refresh_token)
    } catch (err) {
      fail(err)
      setLdapPassword('')
    } finally {
      setLoading(false)
    }
  }

  // ════════════════════════════════════════════════════════════════════
  // METHOD SWITCHING
  // ════════════════════════════════════════════════════════════════════

  const switchToOtp = async () => {
    setError('')
    try {
      await doSendOtp(identifier.trim(), isEmail)
      goForward('otp')
    } catch (err) {
      fail(err)
    }
  }

  const switchToPassword = () => { setPassword(''); goForward('password') }
  const switchToPasskey = () => { goForward('passkey') }

  // ════════════════════════════════════════════════════════════════════
  // RENDER
  // ════════════════════════════════════════════════════════════════════

  const animClass = direction === 'forward' ? 'animate-slide-left' : 'animate-slide-right'

  // Which "other ways in" the start step offers.
  const showSsoTile = config.showSSO
  const showCreateAccount = config.showRegister
  // `screen_hint=sign-up`: the same identifier step, offered as sign-up (a new address leads into it). An app with
  // sign-up off gets sign-in.
  const signUpFirst = oauth.screenHint === 'sign-up' && showCreateAccount

  return (
    <SignInFrame page="sign-in">

          {/* ── STEP 1: IDENTIFY ── */}
          {step === 'identify' && (
            <div className={animClass}>
              <StepHeader title={signUpFirst ? t('sign_up.title', 'Create your account') : t('sign_in.title', 'Sign in')}>
                {isOAuthFlow(oauth) && appName ? t('sign_in.subtitle_app', 'to continue to {app}') : t('sign_in.subtitle', '') || null}
              </StepHeader>

              <form onSubmit={handleIdentify} className="flex flex-col gap-5">
                <SoftField label={identifierCopy(config.identifierType).label} htmlFor="identifier">
                  <InputGroup>
                    <InputGroupInput
                      id="identifier"
                      name="identifier"
                      ref={identifierInputRef}
                      type={config.identifierType === 'email' ? 'email' : config.identifierType === 'phone' ? 'tel' : 'text'}
                      placeholder={identifierCopy(config.identifierType).placeholder}
                      value={identifier}
                      onChange={(e) => setIdentifier(e.target.value)}
                      autoComplete="username webauthn"
                      aria-describedby={identifierHint ? 'identifier-hint' : undefined}
                      autoFocus
                    />
                  </InputGroup>
                  {identifierHint ? (
                    <p id="identifier-hint" className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]" aria-live="polite">
                      {t('ul.did_you_mean', "Did you mean")}{' '}
                      <Button
                        type="button"
                        variant="link"
                        className="h-auto p-0 align-baseline text-body-sm"
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => {
                          setIdentifier(identifierHint)
                          setIdentifierHint(null)
                          setError('')
                          identifierInputRef.current?.focus()
                        }}
                      >
                        {identifierHint}
                      </Button>
                      ?
                    </p>
                  ) : null}
                </SoftField>

                {captcha && (
                  <CaptchaWidget siteKey={captcha.siteKey} tokenRef={captchaTokenRef} widgetRef={captchaWidgetRef} />
                )}

                <ErrorMessage error={error} />

                <SubmitButton pending={loading} busy={t('ul.continuing', "Continuing…")}>{t('sign_in.submit', 'Continue')}</SubmitButton>
              </form>

              {/* SSO / LDAP / Register */}
              {(showSsoTile || config.showLDAP || (showCreateAccount && !signUpFirst)) && (
                <OtherWays>
                  {showSsoTile && (
                    <Button type="button" variant="outline" className="w-full" onClick={() => goForward('sso')}>
                      <Building2 aria-hidden /> {t('ul.sign_in_with_sso', "Sign in with SSO")}
                    </Button>
                  )}
                  {config.showLDAP && (
                    <Button type="button" variant="outline" className="w-full" onClick={() => goForward('ldap')}>
                      <Server aria-hidden /> {t('ul.sign_in_with_your_directory', "Sign in with your directory")}
                    </Button>
                  )}
                  {showCreateAccount && !signUpFirst && (
                    <p className="m-0 pt-2 text-center text-body-sm text-[var(--lx-fg-muted)]">
                      {t('ul.no_account_yet', "No account yet?")}{' '}
                      {/* A new email entered above leads to the code-first sign-up; this only puts the person there. */}
                      <Button
                        type="button"
                        variant="link"
                        className="h-auto p-0 align-baseline text-body-sm"
                        onClick={() => document.getElementById('identifier')?.focus()}
                      >
                        {t('sign_in.create_account', 'Create account')}
                      </Button>
                    </p>
                  )}
                </OtherWays>
              )}

              <LegalLine lead={t('ul.by_continuing_you_agree_to_the', "By continuing, you agree to the")} className="mt-6" />
            </div>
          )}

          {/* ── STEP 2a: OTP ── */}
          {step === 'otp' && (
            <div className={animClass}>
              <BackButton onClick={() => { goBack('identify'); setOtpCode(''); setSignupToken(null) }} />
              <StepHeader
                title={identifyResult?.status === 'existing_user' && identifyResult?.first_name
                  ? t('ul.welcome_back_name', "Welcome back, {name}").replace('{name}', identifyResult.first_name)
                  : isEmail ? t('code.title_email', 'Verify your email') : t('code.title_phone', 'Verify your phone')}
              >
                {isEmail ? t('ul.we_sent_a_code_to', "We sent a code to") : t('ul.we_sent_a_code_by_sms_to', "We sent a code by SMS to")}{' '}
                <span className="font-medium text-[var(--lx-fg)]">{identifier}</span>
              </StepHeader>

              {linkSent ? (
                <div className="flex flex-col gap-3">
                  <Notice tone="positive">{t('ul.check_your_email_for_a_sign', "Check your email for a sign-in link.")}</Notice>
                  <div className="text-center">
                    <Button type="button" variant="ghost" size="sm" onClick={() => setLinkSent(false)}>
                      {t('ul.use_a_code_instead', "Use a code instead")}
                    </Button>
                  </div>
                </div>
              ) : (
                <>
                  <form onSubmit={handleVerifyOtp} className="flex flex-col gap-5">
                    <OtpField
                      value={otpCode}
                      onChange={(val) => { setOtpCode(val); setError('') }}
                      onComplete={handleOtpComplete}
                    />

                    {captcha && (
                      <CaptchaWidget siteKey={captcha.siteKey} tokenRef={captchaTokenRef} widgetRef={captchaWidgetRef} />
                    )}

                    <ErrorMessage error={error} />

                    <SubmitButton pending={loading} busy={t('ul.verifying', "Verifying…")}>{t('ul.verify_and_continue', "Verify and continue")}</SubmitButton>
                  </form>

                  {/* Resend */}
                  <div className="mt-4 text-center">
                    {resendTimer > 0 ? (
                      <p className="m-0 text-body-sm text-[var(--lx-fg-muted)]">{tr('ul.resend_in', "Resend code in {s}s", { s: resendTimer })}</p>
                    ) : (
                      <Button type="button" variant="ghost" size="sm" onClick={handleResendOtp}>
                        {t('ul.didn_t_receive_the_code_resend', "Didn't receive the code? Resend")}
                      </Button>
                    )}
                  </div>

                  {isEmail && magicLinkEnabled && !signupToken && (
                    <div className="mt-1 text-center">
                      <Button type="button" variant="ghost" size="sm" onClick={handleSendMagicLink} disabled={linkSending}>
                        {linkSending && <Spinner aria-hidden />} {t('ul.email_me_a_sign_in_link', "Email me a sign-in link")}
                      </Button>
                    </div>
                  )}
                </>
              )}

              {/* Alternative methods */}
              {identifyResult?.methods && identifyResult.methods.length > 1 && (
                <OtherWays>
                  <p className="m-0 text-label text-[var(--lx-fg-muted)]">{t('ul.other_sign_in_methods', "Other sign-in methods")}</p>
                  {identifyResult?.password_set && (
                    <Button type="button" variant="ghost" className="w-full" onClick={switchToPassword}>
                      <Lock aria-hidden /> {t('ul.use_password_instead', "Use password instead")}
                    </Button>
                  )}
                  {identifyResult?.passkey_available && (
                    <Button type="button" variant="ghost" className="w-full" onClick={switchToPasskey}>
                      <Fingerprint aria-hidden /> {t('ul.use_passkey_instead', "Use passkey instead")}
                    </Button>
                  )}
                </OtherWays>
              )}
            </div>
          )}

          {/* ── STEP 2b: PASSWORD ── */}
          {step === 'password' && (
            <div className={animClass}>
              <BackButton onClick={() => { goBack('identify'); setPassword('') }} />
              <StepHeader title={`${t('password.title', 'Welcome back')}${identifyResult?.first_name ? `, ${identifyResult.first_name}` : ''}`}>
                {identifier}
              </StepHeader>

              <form onSubmit={handlePasswordLogin} className="flex flex-col gap-5">
                <PasswordField
                  label={t('ul.password', "Password")}
                  name="password"
                  value={password}
                  onChange={setPassword}
                  placeholder={t('ul.enter_your_password', "Enter your password")}
                  autoComplete="current-password"
                  autoFocus
                />

                {captcha && (
                  <CaptchaWidget siteKey={captcha.siteKey} tokenRef={captchaTokenRef} widgetRef={captchaWidgetRef} />
                )}

                <ErrorMessage error={error} />

                {lockoutSeconds > 0 && (
                  <div role="alert" data-lx-part="security">
                    <Notice tone="warning">
                      {lockoutIsRateLimit ? t('ul.too_many_attempts', "Too many attempts.") : t('ul.account_locked', "Account locked.")} {tr('ul.try_again_in_seconds', "Try again in {s}s", { s: lockoutSeconds })}
                    </Notice>
                  </div>
                )}

                <SubmitButton pending={loading} busy={t('ul.signing_in', "Signing in…")} disabled={lockoutSeconds > 0}>{t('ul.sign_in', "Sign in")}</SubmitButton>
                <p className="m-0 text-center">
                  <TextLink href={forgotPasswordHref()}>{t('ul.forgot_password', "Forgot password?")}</TextLink>
                </p>
              </form>

              {/* Alternative methods */}
              <OtherWays>
                <Button type="button" variant="ghost" className="w-full" onClick={switchToOtp}>
                  {isEmail ? <Mail aria-hidden /> : <Smartphone aria-hidden />}
                  {t('ul.use_otp_instead', "Use a code instead")}
                </Button>
                {identifyResult?.passkey_available && (
                  <Button type="button" variant="ghost" className="w-full" onClick={switchToPasskey}>
                    <Fingerprint aria-hidden /> {t('ul.use_passkey_instead', "Use passkey instead")}
                  </Button>
                )}
              </OtherWays>
            </div>
          )}

          {/* ── STEP 2b': NEW PASSWORD FOR A STARTING PASSWORD ── */}
          {step === 'change-password' && (
            <div className={animClass}>
              <BackButton onClick={() => { goBack('password'); setPassword(''); setChangeToken(''); setNewPassword(''); setNewPasswordConfirm('') }} />
              {changeAfterBreach ? (
                <StepHeader title={t('ul.choose_a_new_password', "Choose a new password")}>
                  {t('ul.breached_password_choose_new', "The password you signed in with has appeared in a data breach of another service. Choose a new one for {id} to continue.").replace('{id}', identifier)}
                </StepHeader>
              ) : (
                <StepHeader title={t('ul.choose_your_own_password', "Choose your own password")}>
                  {t('ul.starting_password_choose_new', "The password you were given was for your first sign-in only. Choose a new one for {id} to continue.").replace('{id}', identifier)}
                </StepHeader>
              )}

              <form onSubmit={handleChangePassword} className="flex flex-col gap-4">
                <PasswordField
                  label={t('ul.new_password', "New password")}
                  name="new-password"
                  value={newPassword}
                  onChange={setNewPassword}
                  placeholder={t('ul.create_a_password', "Create a password")}
                  autoComplete="new-password"
                  autoFocus
                />

                <SoftField label={t('ul.confirm_password', "Confirm password")} htmlFor="change-confirm">
                  <Input
                    id="change-confirm"
                    name="confirm-password"
                    type="password"
                    placeholder={t('ul.confirm_password', "Confirm password")}
                    value={newPasswordConfirm}
                    onChange={(e) => setNewPasswordConfirm(e.target.value)}
                    autoComplete="new-password"
                  />
                </SoftField>

                {captcha && (
                  <CaptchaWidget siteKey={captcha.siteKey} tokenRef={captchaTokenRef} widgetRef={captchaWidgetRef} />
                )}

                <ErrorMessage
                  error={error.includes('\n')
                    ? <ul className="m-0 list-disc space-y-1 pl-4">{error.split('\n').map((e, i) => <li key={i}>{e}</li>)}</ul>
                    : error}
                />

                <SubmitButton pending={loading} busy={t('ul.saving', "Saving…")}>{t('ul.set_password_and_continue', "Set password and continue")}</SubmitButton>
              </form>
            </div>
          )}

          {/* ── STEP 2c: PASSKEY ── */}
          {step === 'passkey' && (
            <div className={animClass}>
              <BackButton onClick={() => goBack('identify')} />
              <StepHeader title={identifyResult?.first_name ? t('ul.welcome_back_name', "Welcome back, {name}").replace('{name}', identifyResult.first_name) : t('ul.welcome_back', "Welcome back")}>
                {t('ul.confirm_your_identity_with_your_passkey', "Confirm your identity with your passkey")}
                {identifyResult?.passkey_hint && (
                  <span className="mt-1 block text-label leading-5 text-[var(--lx-fg-muted)]">{identifyResult.passkey_hint}</span>
                )}
              </StepHeader>

              <div className="flex flex-col items-center gap-3 py-4">
                <div className="flex size-16 items-center justify-center rounded-full bg-[var(--lx-info-soft)]">
                  <Fingerprint size={32} className="text-[var(--lx-accent-fg)]" aria-hidden />
                </div>
                <p className="m-0 text-center text-body text-[var(--lx-fg-muted)]" aria-live="polite">
                  {loading ? t('ul.waiting_for_your_passkey', "Waiting for your passkey…") : t('ul.passkey_verification_cancelled', "Couldn't confirm with your passkey")}
                </p>
                {!loading && (
                  <Button type="button" variant="ghost" size="sm" onClick={triggerPasskeyLogin}>
                    {t('ul.try_again', "Try again")}
                  </Button>
                )}
                {error && <ErrorMessage error={error} className="w-full" />}
              </div>

              {/* Fallback methods */}
              <OtherWays>
                <Button type="button" variant="ghost" className="w-full" onClick={switchToOtp}>
                  {isEmail ? <Mail aria-hidden /> : <Smartphone aria-hidden />}
                  {t('ul.use_otp_instead', "Use a code instead")}
                </Button>
                {identifyResult?.password_set && (
                  <Button type="button" variant="ghost" className="w-full" onClick={switchToPassword}>
                    <Lock aria-hidden /> {t('ul.use_password_instead', "Use password instead")}
                  </Button>
                )}
              </OtherWays>
            </div>
          )}

          {/* ── STEP 2d: REGISTER ── */}
          {step === 'register' && (
            <div className={animClass}>
              <BackButton onClick={() => { goBack('identify'); setRegPassword(''); setRegConfirm('') }} />
              <StepHeader title={t('sign_up.title', 'Create your account')}>
                {trNodes('ul.create_account_with', "Create your {product} account with {id}", {
                  product: productName,
                  id: <span className="font-medium text-[var(--lx-fg)]">{identifier}</span>,
                })}
              </StepHeader>

              <form onSubmit={handleRegister} className="flex flex-col gap-4">
                <SoftField label={t('ul.full_name_optional', "Full name (optional)")} htmlFor="reg-name">
                  <Input
                    id="reg-name"
                    name="name"
                    type="text"
                    placeholder={t('ul.full_name_optional', "Full name (optional)")}
                    value={regName}
                    onChange={(e) => setRegName(e.target.value)}
                    autoComplete="name"
                    autoFocus
                  />
                </SoftField>

                <PasswordField
                  label={t('ul.new_password', "New password")}
                  name="new-password"
                  value={regPassword}
                  onChange={setRegPassword}
                  placeholder={t('ul.create_a_password', "Create a password")}
                  autoComplete="new-password"
                />

                <SoftField label={t('ul.confirm_password', "Confirm password")} htmlFor="reg-confirm">
                  <Input
                    id="reg-confirm"
                    name="confirm-password"
                    type="password"
                    placeholder={t('ul.confirm_password', "Confirm password")}
                    value={regConfirm}
                    onChange={(e) => setRegConfirm(e.target.value)}
                    autoComplete="new-password"
                  />
                </SoftField>

                {captcha && (
                  <CaptchaWidget siteKey={captcha.siteKey} tokenRef={captchaTokenRef} widgetRef={captchaWidgetRef} />
                )}

                <ErrorMessage
                  error={error.includes('\n')
                    ? <ul className="m-0 list-disc space-y-1 pl-4">{error.split('\n').map((e, i) => <li key={i}>{e}</li>)}</ul>
                    : error}
                />

                <SubmitButton pending={loading} busy={t('ul.creating', "Creating…")}><UserPlus aria-hidden /> {t('sign_up.submit', 'Create account')}</SubmitButton>
              </form>

              <LegalLine lead={t('ul.by_creating_an_account_you_agree', "By creating an account, you agree to the")} className="mt-4" />
            </div>
          )}

          {/* ── STEP 3a: MFA TOTP ── */}
          {step === 'mfa-totp' && (
            <div className={animClass}>
              <BackButton onClick={() => goBack('password')} />
              <StepHeader title={t('mfa.title', '2-step verification')}>{t('mfa.subtitle', 'Enter the 6-digit code from your authenticator app')}</StepHeader>

              <form onSubmit={handleMfaTotp} className="flex flex-col gap-5">
                <OtpField
                  value={mfaCode}
                  onChange={(val) => { setMfaCode(val); setError('') }}
                  onComplete={(val) => { setMfaCode(val); handleMfaTotp(undefined, val) }}
                />

                <ErrorMessage error={error} />

                <SubmitButton pending={loading} busy={t('ul.verifying', "Verifying…")} disabled={mfaCode.length < 6}>{t('ul.verify', "Verify")}</SubmitButton>
              </form>

              <p className="m-0 mt-4 text-center text-label leading-5 text-[var(--lx-fg-muted)]">
                {t('ul.lost_your_authenticator_app', "Lost your authenticator app?")}{' '}
                <TextLink href="/recover" className="text-label font-medium">{t('ul.recover_your_account', "Recover your account")}</TextLink>
              </p>

              {(mfaMethods.includes('backup') || mfaMethods.includes('passkey')) && (
                <OtherWays>
                  {mfaMethods.includes('backup') && (
                    <Button type="button" variant="ghost" className="w-full" onClick={() => { setMfaCode(''); setError(''); goForward('mfa-backup') }}>
                      {t('ul.use_backup_code', "Use backup code")}
                    </Button>
                  )}
                  {mfaMethods.includes('passkey') && (
                    <Button type="button" variant="ghost" className="w-full" onClick={() => triggerPasskeyMfa(mfaToken)}>
                      <KeyRound aria-hidden /> {t('ul.use_passkey_instead', "Use passkey instead")}
                    </Button>
                  )}
                </OtherWays>
              )}
            </div>
          )}

          {/* ── STEP 3c: ENROLL MFA (mandatory policy) ── */}
          {step === 'enroll_mfa' && (
            <div className={animClass}>
              {enrollView !== 'backup' && (
                <BackButton
                  onClick={() => {
                    if (enrollView === 'totp' && enrollFactors.length > 1) { setMfaCode(''); setError(''); setEnrollView('pick') }
                    else { clearEnrollment(); goBack('identify') }
                  }}
                />
              )}
              <StepHeader title={enrollView === 'backup' ? t('ul.save_your_backup_codes', "Save your backup codes") : t('ul.set_up_2_step_verification', "Set up 2-step verification")}>
                {enrollView === 'backup'
                  ? t('ul.keep_them_somewhere_safe', "Keep them somewhere safe")
                  : enrollView === 'totp'
                    ? t('ul.scan_the_qr_code', "Scan the QR code with your authenticator app, then enter the 6-digit code")
                    : ssoEnrol
                      ? t('ul.sso_enrol_first', "Your organization signs you in with single sign-on. Add a passkey or an authenticator app first, so we can link your account to it")
                      : t('ul.add_a_second_step', "Add a second step to finish signing in")}
              </StepHeader>

              {enrollView === 'pick' && (
                <div className="flex flex-col gap-3">
                  {enrollFactors.includes('totp') && (
                    <Button type="button" className="w-full" disabled={loading} aria-busy={loading || undefined} onClick={() => startEnrollTotp()}>
                      {loading ? <Spinner aria-hidden /> : <Smartphone aria-hidden />} {t('ul.authenticator_app', "Authenticator app")}
                    </Button>
                  )}
                  {enrollFactors.includes('webauthn') && (
                    <Button type="button" variant="outline" className="w-full" disabled={loading} onClick={handleEnrollPasskey}>
                      <Fingerprint aria-hidden /> {passkeyEnrolled ? t('ul.continue_with_passkey', "Continue with passkey") : t('ul.passkey', "Passkey")}
                    </Button>
                  )}

                  <ErrorMessage error={error} />
                </div>
              )}

              {enrollView === 'totp' && (
                <form onSubmit={handleEnrollTotp} className="flex flex-col gap-5">
                  {enrollQr && (
                    // A QR code needs a light quiet zone to scan, in dark mode too: the one fixed light surface.
                    <div className="flex justify-center rounded-3xl bg-[var(--lx-on-solid)] p-4">
                      <img src={enrollQr} alt={t('ul.scan_this_qr_code', "Scan this QR code with your authenticator app")} className="size-48" />
                    </div>
                  )}

                  {enrollSecret && (
                    <div>
                      <p className="m-0 mb-1.5 text-label text-[var(--lx-fg-muted)]">{t('ul.can_t_scan_enter_this_key', "Can't scan? Enter this key manually:")}</p>
                      <div className="rounded-2xl bg-[var(--lx-bg-subtle)] p-3">
                        <code className="break-all font-mono text-label text-[var(--lx-fg-muted)]">{enrollSecret}</code>
                      </div>
                    </div>
                  )}

                  <OtpField
                    value={mfaCode}
                    onChange={(val) => { setMfaCode(val); setError('') }}
                    onComplete={(val) => { setMfaCode(val); handleEnrollTotp(undefined, val) }}
                  />

                  <ErrorMessage error={error} />

                  <SubmitButton pending={loading} busy={t('ul.verifying', "Verifying…")} disabled={mfaCode.length < 6}>{t('ul.verify', "Verify")}</SubmitButton>
                </form>
              )}

              {enrollView === 'backup' && (
                <div className="flex flex-col gap-5">
                  <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                    {backupCodes.map((code, i) => (
                      <div key={i} className="rounded-2xl bg-[var(--lx-bg-subtle)] px-3 py-2.5 text-center font-mono text-body-sm tracking-wider text-[var(--lx-fg)]">
                        {code}
                      </div>
                    ))}
                  </div>

                  <p className="m-0 text-center text-body-sm text-[var(--lx-fg-muted)]">{t('ul.each_code_works_once_you_won', "Each code works once. You won't see them again.")}</p>

                  <div className="flex flex-col gap-3">
                    <SubmitButton type="button" pending={loading} busy={ssoEnrol ? t('ul.opening', "Opening…") : t('ul.signing_in', "Signing in…")} onClick={handleEnrollContinue}>
                      {ssoEnrol ? t('ul.continue_to_your_organization', "Continue to your organization") : t('ul.continue', "Continue")}
                    </SubmitButton>
                    <Button type="button" variant="outline" className="w-full" onClick={copyBackupCodes}>
                      {codesCopied ? <><Check aria-hidden /> {t('ul.copied', "Copied")}</> : <><Copy aria-hidden /> {t('ul.copy_codes', "Copy codes")}</>}
                    </Button>
                  </div>

                  <ErrorMessage error={error} />
                </div>
              )}
            </div>
          )}

          {/* ── STEP 3b: MFA BACKUP ── */}
          {step === 'mfa-backup' && (
            <div className={animClass}>
              <BackButton onClick={() => { setMfaCode(''); setError(''); goBack(mfaMethods.includes('totp') ? 'mfa-totp' : 'password') }} />
              <StepHeader title={t('ul.use_a_backup_code', "Use a backup code")}>{t('ul.enter_one_of_your_backup_codes', "Enter one of your backup codes")}</StepHeader>

              <form onSubmit={handleMfaBackup} className="flex flex-col gap-5">
                <SoftField label={t('ul.backup_code', "Backup code")} htmlFor="backup-code">
                  <Input
                    id="backup-code"
                    name="backup-code"
                    type="text"
                    placeholder={t('ul.enter_backup_code', "Enter backup code")}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    autoComplete="off"
                    autoFocus
                  />
                </SoftField>

                <ErrorMessage error={error} />

                <SubmitButton pending={loading} busy={t('ul.verifying', "Verifying…")}>{t('ul.verify', "Verify")}</SubmitButton>
              </form>

              <p className="m-0 mt-4 text-center text-label leading-5 text-[var(--lx-fg-muted)]">
                {t('ul.lost_your_authenticator_app_and_codes', "Lost your authenticator app and backup codes?")}{' '}
                <TextLink href="/recover" className="text-label font-medium">{t('ul.recover_your_account', "Recover your account")}</TextLink>
              </p>

              {(mfaMethods.includes('totp') || mfaMethods.includes('passkey')) && (
                <OtherWays>
                  {mfaMethods.includes('totp') && (
                    <Button type="button" variant="ghost" className="w-full" onClick={() => { setMfaCode(''); setError(''); goBack('mfa-totp') }}>
                      {t('ul.use_authenticator_app', "Use authenticator app")}
                    </Button>
                  )}
                  {mfaMethods.includes('passkey') && (
                    <Button type="button" variant="ghost" className="w-full" onClick={() => triggerPasskeyMfa(mfaToken)}>
                      <KeyRound aria-hidden /> {t('ul.use_passkey_instead', "Use passkey instead")}
                    </Button>
                  )}
                </OtherWays>
              )}
            </div>
          )}

          {/* ── STEP T: TERMS (client requires the current terms) ── */}
          {step === 'name' && newAccount && (
            <div className={animClass}>
              <StepHeader title={t('ul.what_should_we_call_you', "What should we call you?")}>
                {t('ul.your_account_is_ready_add_your', "Your account is ready. Add your name to finish.")}
              </StepHeader>
              <form onSubmit={handleSaveName} className="flex flex-col gap-5">
                <SoftField label={t('ul.your_name', "Your name")} htmlFor="new-account-name">
                  <InputGroup>
                    <InputGroupInput
                      id="new-account-name"
                      name="name"
                      autoComplete="name"
                      autoFocus
                      maxLength={100}
                      value={newName}
                      onChange={(e) => { setNewName(e.target.value); setError('') }}
                    />
                  </InputGroup>
                </SoftField>
                <ErrorMessage error={error} />
                <SubmitButton pending={loading} busy={t('ul.saving', "Saving…")}>{t('ul.continue', "Continue")}</SubmitButton>
              </form>
            </div>
          )}

          {step === 'terms' && pendingTerms && (
            <div className={animClass}>
              <StepHeader title={t('ul.before_you_continue', "Before you continue")}>
                {t('ul.app_needs_terms', "{app} needs you to accept its terms of service and privacy policy.").replace('{app}', appName || t('ul.this_app', "This app"))}
              </StepHeader>

              <form onSubmit={handleAcceptTerms} className="flex flex-col gap-5">
                <NoticeLink href={pendingTerms.body_url}>
                  {pendingTerms.title ?? t('ul.terms_and_privacy', "Terms of service and privacy policy")}
                </NoticeLink>

                <label className="flex cursor-pointer items-start gap-3 text-body leading-5 text-[var(--lx-fg)]">
                  <Checkbox checked={termsAccepted} onCheckedChange={(v) => setTermsAccepted(v === true)} className="mt-px size-5 rounded-md" />
                  <span>{t('ul.i_have_read_and_accept_them', "I have read and accept them")}</span>
                </label>

                <ErrorMessage error={error} />

                <SubmitButton pending={loading} busy={t('ul.continuing', "Continuing…")}>{t('ul.continue', "Continue")}</SubmitButton>
              </form>
            </div>
          )}

          {/* ── STEP S0: an address on an SSO domain (home-realm discovery) ── */}
          {step === 'sso-choice' && identifyResult?.sso && (() => {
            const org = identifyResult.sso
            const others = identifyResult.methods.filter((m) => m !== 'sso')
            return (
              <div className={animClass}>
                <BackButton onClick={() => goBack('identify')} />
                <StepHeader title={t('ul.sign_in_with_your_organization', "Sign in with your organization")}>
                  {tr('ul.belongs_to', "{id} belongs to {org}.", { id: identifier.trim(), org: org.org_name })}
                </StepHeader>
                <div className="flex flex-col gap-3">
                  <SubmitButton type="button" pending={loading} busy={t('ul.opening', "Opening…")} onClick={() => beginSso(org.org_slug, identifier.trim())}>
                    <Building2 aria-hidden /> {t('ul.continue_to_your_organization', "Continue to your organization")}
                  </SubmitButton>
                  {others.includes('passkey') && (
                    <Button type="button" variant="outline" className="w-full" disabled={loading} onClick={() => goForward('passkey')}>
                      <Fingerprint aria-hidden /> {t('ul.use_a_passkey', "Use a passkey")}
                    </Button>
                  )}
                  {others.includes('password') && (
                    <Button type="button" variant="outline" className="w-full" disabled={loading} onClick={() => goForward('password')}>
                      <Lock aria-hidden /> {t('ul.use_my_password', "Use my password")}
                    </Button>
                  )}
                  {others.includes('email_otp') && (
                    <Button
                      type="button"
                      variant="outline"
                      className="w-full"
                      disabled={loading}
                      onClick={async () => {
                        setLoading(true)
                        setError('')
                        try {
                          await doSendOtp(identifier.trim(), true)
                          goForward('otp')
                        } catch (err) {
                          fail(err)
                        } finally {
                          setLoading(false)
                        }
                      }}
                    >
                      <Mail aria-hidden /> {t('ul.email_me_a_code', "Email me a code")}
                    </Button>
                  )}
                  <ErrorMessage error={error} />
                </div>
              </div>
            )
          })()}

          {/* ── STEP S: SSO ── */}
          {step === 'sso' && (
            <div className={animClass}>
              <BackButton onClick={() => goBack('identify')} />
              <StepHeader title={t('ul.sign_in_with_sso', "Sign in with SSO")}>{t('ul.enter_your_organization_s_identifier', "Enter your organization's identifier")}</StepHeader>

              <form onSubmit={handleSso} className="flex flex-col gap-5">
                <SoftField label={t('ul.organization_identifier', "Organization identifier")} htmlFor="sso-slug">
                  <Input
                    id="sso-slug"
                    name="sso-slug"
                    type="text"
                    placeholder={t('ul.organization_slug_e_g_acme_corp', "Organization slug, like acme-corp")}
                    value={ssoSlug}
                    onChange={(e) => setSsoSlug(e.target.value)}
                    autoComplete="organization"
                    autoFocus
                  />
                </SoftField>

                <ErrorMessage error={error} />

                <SubmitButton>{t('ul.continue_with_sso', "Continue with SSO")}</SubmitButton>
              </form>

              <p className="m-0 mt-4 text-center text-label text-[var(--lx-fg-muted)]">
                {t('ul.don_t_know_your_org_slug', "Don't know your organization's slug? Ask your IT administrator.")}
              </p>
            </div>
          )}

          {/* ── STEP L: LDAP ── */}
          {step === 'ldap' && (
            <div className={animClass}>
              <BackButton onClick={() => { goBack('identify'); setLdapPassword('') }} />
              <StepHeader title={t('ul.corporate_directory', "Corporate directory")}>{t('ul.sign_in_with_your_corporate_credentials', "Sign in with your corporate credentials")}</StepHeader>

              <form onSubmit={handleLdap} className="flex flex-col gap-4">
                <SoftField label={t('ul.username', "Username")} htmlFor="ldap-username">
                  <Input
                    id="ldap-username"
                    name="ldap-username"
                    type="text"
                    placeholder={t('ul.email_or_username', "Email or username")}
                    value={ldapLogin}
                    onChange={(e) => setLdapLogin(e.target.value)}
                    autoComplete="username"
                    autoFocus
                  />
                </SoftField>

                <PasswordField
                  label={t('ul.password', "Password")}
                  name="ldap-password"
                  value={ldapPassword}
                  onChange={setLdapPassword}
                  placeholder={t('ul.password', "Password")}
                  autoComplete="current-password"
                />

                <ErrorMessage error={error} />

                <SubmitButton pending={loading} busy={t('ul.signing_in', "Signing in…")}>{t('ul.sign_in', "Sign in")}</SubmitButton>
              </form>
            </div>
          )}

    </SignInFrame>
  )
}
