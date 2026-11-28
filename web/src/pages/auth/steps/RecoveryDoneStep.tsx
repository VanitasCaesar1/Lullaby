/**
 * The screens that end or wait in a recovery: the emailed link is on its way (`recovery/email-sent`), the password is
 * changed (`recovery/email-done`, `recovery/phone-done`), the account is back (`recovery/done`), and "this was not me"
 * (`recovery/cancel` asks, `recovery/cancelled` says it is done).
 */
import { Check, CheckCircle, Mail } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { StatusBody, StatusLink } from '@/components/StatusCard'
import { IconBadge, StepHeader, TextLink } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { getLocale, tr, trNodes } from '@/lib/i18n'

export function EmailSentStep({ ctx }: StepProps) {
  return (
    <div className="text-center" role="status">
      <IconBadge tone="positive"><Mail /></IconBadge>
      <StepHeader title={tr('reset.check_email', "Check your email")} className="mb-6">
        {trNodes('reset.sent_to', "If {email} has an account, a link to choose a new password is on its way.", {
          email: <span className="font-medium text-[var(--lx-fg)]">{ctx.identifier ?? ''}</span>,
        })}
      </StepHeader>
      <TextLink href="/login">{tr('common.back_to_sign_in', "Back to sign in")}</TextLink>
    </div>
  )
}

export function PasswordChangedStep() {
  return (
    <div className="text-center" role="status">
      <IconBadge tone="positive"><CheckCircle /></IconBadge>
      <StepHeader title={tr('reset.done', "Password changed")} className="mb-6">{tr('reset.done_body', "Sign in with your new password.")}</StepHeader>
      <TextLink href="/login">{tr('ul.sign_in', "Sign in")}</TextLink>
    </div>
  )
}

export function RecoveredStep({ ctx }: StepProps) {
  const removal = ctx.data.recovery?.removal
  return (
    <div className="text-center" role="status">
      <IconBadge tone="positive"><Check /></IconBadge>
      <StepHeader title={tr('recover.done', "You're back in")} className="mb-6">
        {tr('reset.done_body', "Sign in with your new password.")}
        {removal?.authenticator && ` ${tr('recover.app_off', "Your authenticator app was turned off. Set it up again in your security settings.")}`}
        {removal?.passkeys && ` ${tr('recover.passkeys_removed', "Your passkeys were removed. Add a new one in your security settings.")}`}
        {removal?.at && ` ${tr('recover.removal_held', "Your passkeys and authenticator app stay until {date}, then they're removed. We emailed you a link to cancel that if this wasn't you. Signing in with your passkey or authenticator app cancels it too.", { date: new Date(removal.at).toLocaleString(getLocale()) })}`}
      </StepHeader>
      <TextLink href="/login">{tr('ul.sign_in', "Sign in")}</TextLink>
    </div>
  )
}

/** "This was not me": one press cancels (a button, not a request on load: mail scanners open links). */
export function RecoverCancelStep({ ctx, report, status }: StepProps) {
  if (!ctx.data.recovery?.cancelToken) {
    return (
      <StatusBody
        status="error"
        title={tr('recover_cancel.incomplete', "Link incomplete")}
        message={tr('verify_email.incomplete', "This link is incomplete. Open the link from the email again.")}
        action={<StatusLink href="/login">{tr('ul.sign_in', "Sign in")}</StatusLink>}
      />
    )
  }
  return (
    <>
      <StepHeader title={tr('recover_cancel.title', "Wasn't you?")}>
        {tr('recover_cancel.body', "Someone asked to recover your account, or recovered it. Cancel it and your sign-in methods stay as they are.")}
      </StepHeader>
      <ErrorMessage error={status.error} />
      <Button type="button" className="w-full" disabled={status.pending} onClick={() => report({ type: 'submit' })}>
        {status.pending ? tr('recover_cancel.cancelling', "Cancelling…") : tr('recover_cancel.submit', "Cancel the recovery")}
      </Button>
    </>
  )
}

export function RecoverCancelledStep() {
  return (
    <StatusBody
      status="success"
      title={tr('recover_cancel.done', "Recovery cancelled")}
      message={tr('recover_cancel.done_body', "Nobody can recover your account with that request now, and your passkeys and authenticator app stay. Change your password if you think someone knows it.")}
      action={<StatusLink href="/login">{tr('ul.sign_in', "Sign in")}</StatusLink>}
    />
  )
}
