/** `sign-in/sso-choice`: an address on an SSO domain (home-realm discovery): the organization, or another method. */
import { Building2, Fingerprint, Lock, Mail } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { BackButton, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import { identifierOf } from '@/lib/identifier'
import type { StepProps } from '@/flows/types'
import { tr } from '@/lib/i18n'
import { StepBody, useStepText } from './shared'

export function SsoChoiceStep({ ctx, report, status, direction }: StepProps) {
  const t = useStepText(ctx)
  const identify = ctx.data.identify
  const org = identify?.sso
  if (!identify || !org) return null
  const others = identify.methods.filter((m) => m !== 'sso')
  const pick = (via: string) => report({ type: 'submit', value: { via } })
  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader title={t('ul.sign_in_with_your_organization', "Sign in with your organization")}>
        {tr('ul.belongs_to', "{id} belongs to {org}.", { id: identifierOf(ctx), org: org.org_name })}
      </StepHeader>
      <div className="flex flex-col gap-3">
        <SubmitButton type="button" pending={status.pending} busy={t('ul.opening', "Opening…")} onClick={() => report({ type: 'submit', value: { via: 'sso' } })}>
          <Building2 aria-hidden /> {t('ul.continue_to_your_organization', "Continue to your organization")}
        </SubmitButton>
        {others.includes('passkey') && (
          <Button type="button" variant="outline" className="w-full" disabled={status.pending} onClick={() => pick('passkey')}>
            <Fingerprint aria-hidden /> {t('ul.use_a_passkey', "Use a passkey")}
          </Button>
        )}
        {others.includes('password') && (
          <Button type="button" variant="outline" className="w-full" disabled={status.pending} onClick={() => pick('password')}>
            <Lock aria-hidden /> {t('ul.use_my_password', "Use my password")}
          </Button>
        )}
        {others.includes('email_otp') && (
          <Button type="button" variant="outline" className="w-full" disabled={status.pending} onClick={() => pick('code')}>
            <Mail aria-hidden /> {t('ul.email_me_a_code', "Email me a code")}
          </Button>
        )}
        <ErrorMessage error={status.error} />
      </div>
    </StepBody>
  )
}
