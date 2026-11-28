/** `sign-in/password` and `sign-in/phone-password`: the password, with the other ways in and "Forgot password?". */
import { useState } from 'react'
import { Fingerprint, Mail, Smartphone } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { BackButton, OtherWays, PasswordField, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import { forgotPasswordHref, identifierOf, isEmailId } from '@/lib/identifier'
import type { StepProps } from '@/flows/types'
import { Captcha, LockoutNotice, StepBody, useClearOnRefusal, useStepText } from './shared'

export function PasswordStep({ ctx, report, status, captcha, direction }: StepProps) {
  const t = useStepText(ctx)
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  useClearOnRefusal(status, () => setPassword(''))
  const identify = ctx.data.identify
  const id = identifierOf(ctx)
  const isEmail = isEmailId(id)

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!password) { setError(t('ul.enter_your_password', "Enter your password")); return }
    setError('')
    report({ type: 'submit', value: { password } })
  }

  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader title={`${t('password.title', 'Welcome back')}${identify?.first_name ? `, ${identify.first_name}` : ''}`}>
        {id}
      </StepHeader>

      <form onSubmit={submit} className="flex flex-col gap-5">
        <PasswordField
          label={t('ul.password', "Password")}
          name="password"
          value={password}
          onChange={setPassword}
          placeholder={t('ul.enter_your_password', "Enter your password")}
          autoComplete="current-password"
          autoFocus
        />

        <Captcha captcha={captcha} />

        <ErrorMessage error={error || status.error} />

        <LockoutNotice lockout={status.lockout} t={t} />

        <SubmitButton pending={status.pending} busy={t('ul.signing_in', "Signing in…")} disabled={!!status.lockout}>{t('ul.sign_in', "Sign in")}</SubmitButton>
        <p className="m-0 text-center">
          <TextLink href={forgotPasswordHref(id)}>{t('ul.forgot_password', "Forgot password?")}</TextLink>
        </p>
      </form>

      {/* Alternative methods */}
      <OtherWays>
        <Button type="button" variant="ghost" className="w-full" onClick={() => report({ type: 'submit', value: { via: 'code' } })}>
          {isEmail ? <Mail aria-hidden /> : <Smartphone aria-hidden />}
          {t('ul.use_otp_instead', "Use a code instead")}
        </Button>
        {identify?.passkey_available && (
          <Button type="button" variant="ghost" className="w-full" onClick={() => report({ type: 'submit', value: { via: 'passkey' } })}>
            <Fingerprint aria-hidden /> {t('ul.use_passkey_instead', "Use passkey instead")}
          </Button>
        )}
      </OtherWays>
    </StepBody>
  )
}
