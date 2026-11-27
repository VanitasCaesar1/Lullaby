import { useEffect, useRef, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { useNavigate } from 'react-router'
import { Fingerprint, Mail, Smartphone } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { useProductName } from '@/lib/product'
import { StatusCard, StatusLink } from '@/components/StatusCard'
import { Button } from '@/components/shadcn/button'
import { TextAction } from '@/components/soft/soft-kit'
import { BackButton, OtherWays, OtpField, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import { ApiError } from '@/lib/api'
import { codeOf, friendlyError, linkEmailCode, linkPasskeyOptions, linkVerify } from '@/lib/api-helpers'
import { readSsoFlow } from '@/lib/oauth'
import { ssoRestartPath } from '@/lib/returnTo'
import { parseSsoHash, ssoErrorText } from '@/lib/ssoErrors'
import { parsePublicKeyOptions, serializeAssertionForServer } from '@/lib/webauthn'

/**
 * `/sign-in/sso-confirm#p=<secret>`: the first-link proof. The organization's sign-in
 * matched an existing account by address, and the person proves the account is theirs, once, before the two
 * are linked. The menu is the same for everyone (a passkey, the authenticator app, an emailed code): the server
 * answers the same whatever the account has, so this page never says what it has. A password, a backup code and
 * a code sent to a phone are not offered because the server does not accept them.
 *
 * The proof's answer is a handoff secret for `/sign-in/sso`, which finishes the sign-in as it does for any other.
 */

type View = 'menu' | 'totp' | 'email'

/** The refusals that end this attempt, as the server's public codes (`ssoErrors.ts` has their words). */
const TERMINAL = new Set(['proof_pending_expired', 'proof_attempts_exceeded', 'sso_link_paused', 'invalid_handoff'])

function proofErrorCode(err: unknown): string | null {
  const code = codeOf(err)
  if (err instanceof ApiError && (code === 'invalid_proof' || TERMINAL.has(code))) return code
  return null
}

export function SsoConfirm() {
  const productName = useProductName()
  const navigate = useNavigate()
  // The secret is read once and kept in memory: out of the address bar and the history entry at once.
  const [secret] = useState(() => {
    const hash = parseSsoHash(window.location.hash)
    return hash.kind === 'proof' ? hash.secret : null
  })
  const [view, setView] = useState<View>('menu')
  const [code, setCode] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const [ended, setEnded] = useState<string | null>(secret ? null : 'proof_pending_expired')
  const [sentNote, setSentNote] = useState(false)

  const scrubbed = useRef(false)
  useEffect(() => {
    if (scrubbed.current) return
    scrubbed.current = true
    window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`)
  }, [])

  if (ended !== null) {
    return (
      <StatusCard
        status="error"
        title="Single sign-on did not finish"
        message={ssoErrorText(ended)}
        action={<StatusLink href={ssoRestartPath(readSsoFlow())}>Sign in</StatusLink>}
      />
    )
  }
  if (!secret) return null

  /** Show a refusal. One that ends the attempt replaces the page; a wrong proof stays on it. */
  function refuse(err: unknown) {
    const known = proofErrorCode(err)
    if (known && TERMINAL.has(known)) {
      setEnded(known)
      return
    }
    setError(known ? ssoErrorText(known) : friendlyError(err))
    setPending(false)
  }

  async function prove(method: 'passkey' | 'totp' | 'email_code', proof: unknown) {
    if (!secret) return
    setPending(true)
    setError('')
    try {
      const handoff = await linkVerify(secret, method, proof)
      // The handoff cookie came with the answer. The finish page takes it from here.
      navigate(`/sign-in/sso#h=${handoff}`, { replace: true })
    } catch (err) {
      refuse(err)
    }
  }

  async function usePasskey() {
    if (!secret) return
    setPending(true)
    setError('')
    try {
      if (!window.PublicKeyCredential || !navigator.credentials) {
        setError('This browser cannot use a passkey. Choose another way.')
        setPending(false)
        return
      }
      const options = parsePublicKeyOptions(await linkPasskeyOptions(secret))
      const credential = (await navigator.credentials.get({ publicKey: options })) as PublicKeyCredential | null
      if (!credential) {
        setPending(false)
        return
      }
      await prove('passkey', serializeAssertionForServer(credential))
    } catch (err) {
      if ((err as { name?: string })?.name === 'NotAllowedError') {
        setError('The passkey was not used. Try again, or choose another way.')
        setPending(false)
        return
      }
      refuse(err)
    }
  }

  async function sendEmailCode() {
    if (!secret) return
    setPending(true)
    setError('')
    try {
      await linkEmailCode(secret)
      setSentNote(true)
      setPending(false)
    } catch (err) {
      refuse(err)
    }
  }

  function choose(next: View) {
    setView(next)
    setCode('')
    setError('')
    setSentNote(false)
    if (next === 'email') void sendEmailCode()
  }

  const submitCode = (e: React.FormEvent) => {
    e.preventDefault()
    if (code.length !== 6) { setError('Enter the 6-digit code'); return }
    void prove(view === 'email' ? 'email_code' : 'totp', code)
  }

  if (view === 'menu') {
    return (
      <SignInFrame>
        <StepHeader title="Confirm it's you">
          Your organization&apos;s sign-in matched an account that uses your address. Prove the account is yours,
          and the two are linked.
        </StepHeader>
        <div className="flex flex-col gap-3">
          <SubmitButton type="button" pending={pending} busy="Waiting for your passkey..." onClick={usePasskey}>
            <Fingerprint aria-hidden /> Use a passkey
          </SubmitButton>
          <Button type="button" variant="outline" className="w-full" disabled={pending} onClick={() => choose('totp')}>
            <Smartphone aria-hidden /> Use my authenticator app
          </Button>
          <Button type="button" variant="outline" className="w-full" disabled={pending} onClick={() => choose('email')}>
            <Mail aria-hidden /> Email me a code
          </Button>
          <ErrorMessage error={error} />
        </div>
        <OtherWays>
          <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
            Cannot use any of these? Sign in the way you did before, add a passkey or an authenticator app
            under Security, then sign in with your organization again. Your IT team can help if you are stuck.
          </p>
        </OtherWays>
      </SignInFrame>
    )
  }

  const email = view === 'email'
  return (
    <SignInFrame>
      <BackButton onClick={() => { setView('menu'); setCode(''); setError('') }} />
      <StepHeader title={email ? 'Enter the emailed code' : 'Enter your authenticator code'}>
        {email
          ? 'If this account can use an emailed code, it is on its way to your work address.'
          : `Open your authenticator app and type the 6-digit code for ${productName}.`}
      </StepHeader>
      <form onSubmit={submitCode} className="flex flex-col gap-5">
        <OtpField value={code} onChange={setCode} error={error || undefined} />
        <SubmitButton pending={pending} busy="Confirming...">Confirm</SubmitButton>
        {email && (
          <p className="m-0 text-center text-label text-[var(--lx-fg-muted)]">
            {sentNote ? 'Sent. ' : ''}
            <TextAction disabled={pending} onClick={() => void sendEmailCode()}>Send a new code</TextAction>
          </p>
        )}
      </form>
    </SignInFrame>
  )
}
