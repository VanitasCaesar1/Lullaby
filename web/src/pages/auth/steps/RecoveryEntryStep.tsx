/**
 * `recovery/email-request`, `recovery/phone-number` and `recovery/identify`: the first screen of each recovery page. One
 * field (an email address for the emailed link, a phone number for the texted code, or either for the recovery ladder);
 * it reports what was typed and the flow makes the call.
 */
import { useState } from 'react'
import { ArrowLeft } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Input } from '@/components/shadcn/input'
import { Notice, SoftField } from '@/components/soft/soft-kit'
import { StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { tr } from '@/lib/i18n'
import { Captcha, StepBody } from './shared'

type Kind = 'email' | 'phone' | 'recover'

function RecoveryEntry({ kind, ctx, report, status, captcha, direction }: StepProps & { kind: Kind }) {
  const [value, setValue] = useState(ctx.identifier ?? '')
  const [error, setError] = useState('')

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const typed = kind === 'email' ? value : value.trim()
    const empty = kind === 'email' ? !value.trim() : !typed
    if (empty) {
      setError(kind === 'email' ? tr('id.email_empty', "Enter your email address")
        : kind === 'phone' ? tr('id.phone_empty', "Enter your phone number")
          : tr('recover.identifier_empty', "Enter the phone number or email on your account"))
      return
    }
    setError('')
    report({ type: 'submit', value: { value: typed } })
  }

  return (
    <StepBody direction={direction}>
      {kind === 'email' && <StepHeader title={tr('reset.title', "Reset your password")}>{tr('reset.subtitle', "We'll email you a link to choose a new one.")}</StepHeader>}
      {kind === 'phone' && <StepHeader title={tr('reset.title', "Reset your password")}>{tr('reset.phone_subtitle', "We'll text a code to your phone.")}</StepHeader>}
      {kind === 'recover' && <StepHeader title={tr('recover.title', "Get back into your account")}>{tr('recover.subtitle', "Enter the phone number or email you sign in with")}</StepHeader>}
      <div aria-live="polite">{status.notice ? <Notice tone="info" className="mb-5">{status.notice}</Notice> : null}</div>
      <form onSubmit={submit} className="flex flex-col gap-5">
        {kind === 'email' && (
          <SoftField label={tr('id.email_label', "Email address")} htmlFor="reset-email">
            <Input id="reset-email" name="email" type="email" value={value} onChange={(e) => setValue(e.target.value)} autoComplete="email" autoFocus />
          </SoftField>
        )}
        {kind === 'phone' && (
          <SoftField label={tr('id.phone_label', "Phone number")} htmlFor="reset-phone">
            <Input id="reset-phone" name="phone" type="tel" placeholder="+1 415 555 0123" value={value} onChange={(e) => setValue(e.target.value)} autoComplete="tel" autoFocus />
          </SoftField>
        )}
        {kind === 'recover' && (
          <SoftField label={tr('recover.identifier_label', "Phone number or email")} htmlFor="recover-identifier">
            <Input
              id="recover-identifier"
              name="identifier"
              placeholder={tr('recover.identifier_placeholder', "Email, or phone with country code")}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              autoComplete="username"
              autoFocus
            />
          </SoftField>
        )}
        <Captcha captcha={captcha} />
        <ErrorMessage error={error || status.error} />
        {kind === 'recover'
          ? <SubmitButton pending={status.pending} busy={tr('ul.continuing', "Continuing…")}>{tr('ul.continue', "Continue")}</SubmitButton>
          : <SubmitButton pending={status.pending} busy={tr('common.sending', "Sending…")}>{kind === 'email' ? tr('reset.send_link', "Send link") : tr('reset.send_code', "Send code")}</SubmitButton>}
        <p className="m-0 text-center">
          {kind === 'email'
            ? <TextLink href="/login" className="inline-flex items-center gap-1"><ArrowLeft className="size-4" aria-hidden /> {tr('common.back_to_sign_in', "Back to sign in")}</TextLink>
            : <TextLink href="/login">{tr('common.back_to_sign_in', "Back to sign in")}</TextLink>}
        </p>
      </form>
    </StepBody>
  )
}

export const EmailRequestStep = (p: StepProps) => <RecoveryEntry kind="email" {...p} />
export const PhoneNumberStep = (p: StepProps) => <RecoveryEntry kind="phone" {...p} />
export const RecoverIdentifyStep = (p: StepProps) => <RecoveryEntry kind="recover" {...p} />
