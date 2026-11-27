/**
 * Account recovery (the recovery ladder, POST /recovery/*).
 *
 * For someone who cannot sign in: they prove who they are with a code to the phone or email
 * on the account, or a backup code, then set a new password. An account with an authenticator
 * app or a passkey needs two different ways. With a backup code among them, finishing turns the app
 * off and removes the passkeys at once so they can set them up again. Without one (a code to the
 * phone and a code to the email), the password is reset and the passkeys, app and backup codes are
 * removed 72 hours later unless the owner cancels, which the notices let them do.
 *
 * The server answers the same whether or not the account exists or has that way set up, so
 * the page cannot say "no such account" either.
 *
 * Flow: identifier → choose a way → code → (second way) → new password → done
 */

import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Check, KeyRound, Mail, MessageSquare } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { CaptchaWidget, useCaptchaGate } from '@/components/CaptchaWidget'
import { apiPost, friendlyError, isCaptchaRequired, sendRecoveryCode, startRecovery } from '@/lib/api-helpers'
import { getOAuthParams } from '@/lib/oauth'
import { BackButton, IconBadge, OtpField, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'

type Rung = 'phone_code' | 'email_code' | 'backup_code'
type Step = 'identify' | 'choose' | 'code' | 'new_password' | 'done'

const WAYS: { rung: Rung; label: string; hint: string; icon: typeof Mail }[] = [
  { rung: 'phone_code', label: 'Text a code to my phone', hint: 'The phone number on your account', icon: MessageSquare },
  { rung: 'email_code', label: 'Email a code to me', hint: 'The email address on your account', icon: Mail },
  { rung: 'backup_code', label: 'Use a backup code', hint: 'One of the codes you saved when you set up your authenticator app', icon: KeyRound },
]

function recoveryError(err: unknown): string {
  const msg = err instanceof Error ? err.message : ''
  if (msg === 'invalid_code')
    return "That didn't work. Check the code, or try another way. After 5 tries, wait an hour."
  if (msg === 'invalid_token') return 'This recovery has expired. Start again.'
  return friendlyError(err)
}

export function RecoverAccount() {
  const params = new URLSearchParams(window.location.search)
  const [step, setStep] = useState<Step>('identify')
  const [identifier, setIdentifier] = useState(params.get('identifier') || '')
  const [attemptId, setAttemptId] = useState('')
  const [rung, setRung] = useState<Rung>('phone_code')
  const [proven, setProven] = useState<Rung[]>([])
  const [code, setCode] = useState('')
  const [resetToken, setResetToken] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [authenticatorRemoved, setAuthenticatorRemoved] = useState(false)
  const [passkeysRemoved, setPasskeysRemoved] = useState(false)
  // When the removal of the passkeys, app and backup codes was put on hold (72 hours), if it was.
  const [removalAt, setRemovalAt] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  // The widget shows on the first step only once the server asks (this client has asked about many
  // identifiers); on the step that sends a code it always shows (a code costs a message).
  const [challenged, setChallenged] = useState(false)
  const gate = useCaptchaGate()
  const clientId = getOAuthParams().clientId || undefined

  const start = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!identifier.trim()) { setError('Enter the phone number or email on your account'); return }
    setLoading(true)
    setError('')
    try {
      const id = identifier.trim()
      let res: { attempt_id: string }
      try {
        res = await startRecovery(id, undefined, clientId)
      } catch (err) {
        // Asked about many identifiers: show the widget and send its token with the next try.
        if (!isCaptchaRequired(err) || !gate.captcha) throw err
        if (!challenged) { setChallenged(true); setError(friendlyError(err)); return }
        res = await gate.run((token) => startRecovery(id, token, clientId))
      }
      setAttemptId(res.attempt_id)
      setProven([])
      setStep('choose')
    } catch (err) {
      setError(recoveryError(err))
    } finally {
      setLoading(false)
    }
  }

  const choose = async (next: Rung) => {
    setRung(next)
    setCode('')
    setError('')
    if (next === 'backup_code') { setStep('code'); return }
    setLoading(true)
    try {
      await gate.run((token) => sendRecoveryCode(attemptId, next, token, clientId))
      setStep('code')
    } catch (err) {
      setError(recoveryError(err))
    } finally {
      setLoading(false)
    }
  }

  const verify = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!code.trim()) { setError('Enter the code'); return }
    setLoading(true)
    setError('')
    try {
      const res = await apiPost<{ next?: string; reset_token?: string }>('/recovery/verify', {
        attempt_id: attemptId,
        rung,
        code: code.trim(),
      })
      if (res.reset_token) {
        setResetToken(res.reset_token)
        setStep('new_password')
      } else {
        setProven((p) => [...p, rung])
        setStep('choose')
      }
    } catch (err) {
      setError(recoveryError(err))
    } finally {
      setLoading(false)
    }
  }

  const complete = async (e: React.FormEvent) => {
    e.preventDefault()
    if (newPassword !== confirmPassword) { setError('The passwords do not match'); return }
    setLoading(true)
    setError('')
    try {
      const res = await apiPost<{ authenticator_removed: boolean; passkeys_removed?: boolean; factor_removal_held?: boolean; factor_removal_at?: string }>('/recovery/complete', {
        reset_token: resetToken,
        new_password: newPassword,
      })
      setAuthenticatorRemoved(res.authenticator_removed)
      setPasskeysRemoved(res.passkeys_removed === true)
      setRemovalAt(res.factor_removal_held && res.factor_removal_at ? res.factor_removal_at : '')
      setStep('done')
    } catch (err) {
      setError(recoveryError(err))
    } finally {
      setLoading(false)
    }
  }

  const way = WAYS.find((w) => w.rung === rung)!

  return (
    <SignInFrame>
      {step === 'identify' && (
        <>
          <StepHeader title="Get back into your account">Enter the phone number or email you sign in with</StepHeader>
          <form onSubmit={start} className="flex flex-col gap-5">
            <SoftField label="Phone number or email" htmlFor="recover-identifier">
              <Input
                id="recover-identifier"
                name="identifier"
                placeholder="Email or phone with country code"
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                autoComplete="username"
                autoFocus
              />
            </SoftField>
            {challenged && gate.captcha && (
              <CaptchaWidget siteKey={gate.captcha.siteKey} tokenRef={gate.tokenRef} widgetRef={gate.widgetRef} />
            )}
            <ErrorMessage error={error} />
            <SubmitButton pending={loading} busy="Continuing…">Continue</SubmitButton>
            <p className="m-0 text-center"><TextLink href="/login">Back to sign in</TextLink></p>
          </form>
        </>
      )}

      {step === 'choose' && (
        <>
          <BackButton onClick={() => { setStep('identify'); setError('') }} label="Back">Back</BackButton>
          <StepHeader title={proven.length === 0 ? 'How can we check it’s you?' : 'One more way'}>
            {proven.length === 0
              ? 'Pick a way that still works for you.'
              : 'Your account has an authenticator app or a passkey, so we need a second, different way.'}
          </StepHeader>
          <div className="flex flex-col gap-3">
            {WAYS.filter((w) => !proven.includes(w.rung)).map(({ rung: r, label, hint, icon: Icon }) => (
              <button
                key={r}
                type="button"
                data-lx-part="button"
                data-lx-variant="secondary"
                data-lx-state={loading ? 'disabled' : undefined}
                disabled={loading}
                onClick={() => void choose(r)}
                className="flex w-full cursor-pointer items-start gap-3 rounded-2xl bg-[var(--lx-bg-subtle)] p-4 text-left outline-none hover:bg-[var(--lx-hover)] disabled:opacity-50"
              >
                <Icon size={20} className="mt-0.5 shrink-0 text-[var(--lx-accent-fg)]" aria-hidden="true" />
                <span>
                  <span className="block text-body font-medium leading-5 text-[var(--lx-fg)]">{label}</span>
                  <span className="mt-0.5 block text-label leading-5 text-[var(--lx-fg-muted)]">{hint}</span>
                </span>
              </button>
            ))}
          </div>
          {gate.captcha && (
            <div className="mt-4">
              <CaptchaWidget siteKey={gate.captcha.siteKey} tokenRef={gate.tokenRef} widgetRef={gate.widgetRef} />
            </div>
          )}
          <ErrorMessage error={error} className="mt-4" />
          <p className="m-0 mt-6 text-label leading-5 text-[var(--lx-fg-muted)]">
            None of these work? A phone or email added in the last 7 days does not count. Contact support from the app you use.
          </p>
        </>
      )}

      {step === 'code' && (
        <>
          <BackButton onClick={() => { setStep('choose'); setError('') }} label="Other ways">Other ways</BackButton>
          <StepHeader title={rung === 'backup_code' ? 'Enter a backup code' : 'Enter the code'}>
            {rung === 'backup_code'
              ? 'Each backup code works once.'
              : `If it's set up on your account, a 6-digit code is on its way. ${way.hint}.`}
          </StepHeader>
          <form onSubmit={verify} className="flex flex-col gap-5">
            {rung === 'backup_code' ? (
              <SoftField label="Backup code" htmlFor="recover-backup">
                <Input
                  id="recover-backup"
                  name="backup-code"
                  placeholder="Backup code"
                  value={code}
                  onChange={(e) => { setCode(e.target.value); setError('') }}
                  autoComplete="off"
                  autoFocus
                />
              </SoftField>
            ) : (
              <OtpField value={code} onChange={(val) => { setCode(val); setError('') }} />
            )}
            <ErrorMessage error={error} />
            <SubmitButton pending={loading} busy="Checking…">Continue</SubmitButton>
          </form>
          {rung !== 'backup_code' && (
            <div className="mt-4 text-center">
              {gate.captcha && (
                <div className="mb-3 text-left">
                  <CaptchaWidget siteKey={gate.captcha.siteKey} tokenRef={gate.tokenRef} widgetRef={gate.widgetRef} />
                </div>
              )}
              <Button type="button" variant="ghost" size="sm" disabled={loading} onClick={() => void choose(rung)}>
                Send a new code
              </Button>
            </div>
          )}
        </>
      )}

      {step === 'new_password' && (
        <>
          <StepHeader title="Set a new password">This signs you out everywhere else.</StepHeader>
          <form onSubmit={complete} className="flex flex-col gap-4">
            <SoftField label="New password" htmlFor="recover-new">
              <Input id="recover-new" name="new-password" type="password" placeholder="New password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} autoComplete="new-password" autoFocus />
            </SoftField>
            <SoftField label="Confirm password" htmlFor="recover-confirm">
              <Input id="recover-confirm" name="confirm-password" type="password" placeholder="Confirm password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} autoComplete="new-password" />
            </SoftField>
            <ErrorMessage error={error} />
            <SubmitButton pending={loading} busy="Saving…">Save password</SubmitButton>
          </form>
        </>
      )}

      {step === 'done' && (
        <div className="text-center" role="status">
          <IconBadge tone="positive"><Check /></IconBadge>
          <StepHeader title="You're back in" className="mb-6">
            Sign in with your new password.
            {authenticatorRemoved && ' Your authenticator app was turned off: set it up again in your security settings.'}
            {passkeysRemoved && ' Your passkeys were removed: add a new one in your security settings.'}
            {removalAt && ` Your passkeys and authenticator app stay until ${new Date(removalAt).toLocaleString()}, then they are removed. We emailed you a link to cancel that if this was not you; signing in with your passkey or authenticator app cancels it too.`}
          </StepHeader>
          <TextLink href="/login">Sign in</TextLink>
        </div>
      )}
    </SignInFrame>
  )
}
