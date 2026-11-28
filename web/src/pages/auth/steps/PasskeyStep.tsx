/** `sign-in/passkey`: confirm with the passkey. The step's `enter` asks the browser; "Try again" asks again. */
import { Fingerprint, Lock, Mail, Smartphone } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { BackButton, OtherWays, StepHeader } from '@/pages/auth/signin-parts'
import { isEmailId } from '@/lib/identifier'
import type { StepProps } from '@/flows/types'
import { StepBody, useStepText } from './shared'

export function PasskeyStep({ ctx, report, status, direction }: StepProps) {
  const t = useStepText(ctx)
  const identify = ctx.data.identify
  const isEmail = isEmailId(ctx.identifier ?? '')
  const loading = status.pending
  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader title={identify?.first_name ? t('ul.welcome_back_name', "Welcome back, {name}").replace('{name}', identify.first_name) : t('ul.welcome_back', "Welcome back")}>
        {t('ul.confirm_your_identity_with_your_passkey', "Confirm your identity with your passkey")}
        {identify?.passkey_hint && (
          <span className="mt-1 block text-label leading-5 text-[var(--lx-fg-muted)]">{identify.passkey_hint}</span>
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
          <Button type="button" variant="ghost" size="sm" onClick={() => report({ type: 'resend' })}>
            {t('ul.try_again', "Try again")}
          </Button>
        )}
        {status.error && <ErrorMessage error={status.error} className="w-full" />}
      </div>

      {/* Fallback methods */}
      <OtherWays>
        <Button type="button" variant="ghost" className="w-full" onClick={() => report({ type: 'submit', value: { via: 'code' } })}>
          {isEmail ? <Mail aria-hidden /> : <Smartphone aria-hidden />}
          {t('ul.use_otp_instead', "Use a code instead")}
        </Button>
        {identify?.password_set && (
          <Button type="button" variant="ghost" className="w-full" onClick={() => report({ type: 'submit', value: { via: 'password' } })}>
            <Lock aria-hidden /> {t('ul.use_password_instead', "Use password instead")}
          </Button>
        )}
      </OtherWays>
    </StepBody>
  )
}
