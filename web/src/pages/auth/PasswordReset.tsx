import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { ArrowLeft, Mail } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { CaptchaWidget, useCaptchaGate } from '@/components/CaptchaWidget'
import { requestPasswordReset } from '@/lib/api-helpers'
import { getOAuthParams } from '@/lib/oauth'
import { IconBadge, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import { tr, trNodes } from '@/lib/i18n'
import { describeError } from '@/lib/errors'

export function PasswordReset() {
  const params = new URLSearchParams(window.location.search)
  const [step, setStep] = useState<'request' | 'sent'>('request')
  const [email, setEmail] = useState(params.get('email') || '')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const gate = useCaptchaGate()

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!email.trim()) { setError(tr('id.email_empty', "Enter your email address")); return }
    setLoading(true)
    setError('')
    try {
      const clientId = getOAuthParams().clientId || undefined
      await gate.run((token) => requestPasswordReset(email, token, clientId))
      setStep('sent')
    } catch (err) { setError(describeError(err)) }
    finally { setLoading(false) }
  }

  return (
    <SignInFrame page="recovery">
      {step === 'request' && (
        <>
          <StepHeader title={tr('reset.title', "Reset your password")}>{tr('reset.subtitle', "We'll email you a link to choose a new one.")}</StepHeader>

          <form onSubmit={handleSubmit} className="flex flex-col gap-5">
            <SoftField label={tr('id.email_label', "Email address")} htmlFor="reset-email">
              <Input id="reset-email" name="email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" autoFocus />
            </SoftField>
            {gate.captcha && (
              <CaptchaWidget siteKey={gate.captcha.siteKey} tokenRef={gate.tokenRef} widgetRef={gate.widgetRef} />
            )}
            <ErrorMessage error={error} />
            <SubmitButton pending={loading} busy={tr('common.sending', "Sending…")}>{tr('reset.send_link', "Send link")}</SubmitButton>
            <p className="m-0 text-center">
              <TextLink href="/login" className="inline-flex items-center gap-1">
                <ArrowLeft className="size-4" aria-hidden /> {tr('common.back_to_sign_in', "Back to sign in")}
              </TextLink>
            </p>
          </form>
        </>
      )}

      {step === 'sent' && (
        <div className="text-center" role="status">
          <IconBadge tone="positive"><Mail /></IconBadge>
          <StepHeader title={tr('reset.check_email', "Check your email")} className="mb-6">
            {trNodes('reset.sent_to', "If {email} has an account, a link to choose a new password is on its way.", {
              email: <span className="font-medium text-[var(--lx-fg)]">{email}</span>,
            })}
          </StepHeader>
          <TextLink href="/login">{tr('common.back_to_sign_in', "Back to sign in")}</TextLink>
        </div>
      )}
    </SignInFrame>
  )
}
