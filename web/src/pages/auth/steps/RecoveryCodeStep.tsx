/**
 * `recovery/phone-code` (the code texted for a password reset, checked with the new password) and `recovery/code` (the
 * recovery ladder's code, or a backup code). It reports the code; the flow checks it. "Send a new code" is a submit with
 * `resend`, so a refusal shows here.
 */
import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { BackButton, OtpField, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { tr } from '@/lib/i18n'
import { Captcha, StepBody } from './shared'
import { recoverWays } from './RecoverChooseStep'

export function PhoneCodeStep({ ctx, report, status, direction }: StepProps) {
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (code.length < 4) { setError(tr('ul.enter_the_verification_code', "Enter the verification code")); return }
    setError('')
    report({ type: 'submit', value: { value: code } })
  }
  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader title={tr('reset.enter_code', "Enter the code")}>{tr('reset.sent_to_phone', "We sent it to {phone}.", { phone: ctx.identifier ?? '' })}</StepHeader>
      <form onSubmit={submit} className="flex flex-col gap-5">
        <OtpField value={code} onChange={(val) => { setCode(val); setError('') }} />
        <ErrorMessage error={error || status.error} />
        <SubmitButton>{tr('common.continue', "Continue")}</SubmitButton>
      </form>
    </StepBody>
  )
}

export function RecoverCodeStep({ ctx, report, status, captcha, direction }: StepProps) {
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const rung = ctx.data.recovery?.rung
  const backup = rung === 'backup_code'
  const way = recoverWays().find((w) => w.rung === rung)

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!code.trim()) { setError(tr('reset.enter_code', "Enter the code")); return }
    setError('')
    report({ type: 'submit', value: { value: code.trim() } })
  }

  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'submit', value: { back: true } })} label={tr('recover.other_ways', "Other ways")}>{tr('recover.other_ways', "Other ways")}</BackButton>
      <StepHeader title={backup ? tr('ul.enter_one_of_your_backup_codes', "Enter one of your backup codes") : tr('reset.enter_code', "Enter the code")}>
        {backup
          ? tr('recover.backup_once', "Each backup code works once.")
          : tr('recover.code_on_way', "If it's set up on your account, a 6-digit code is on its way. {hint}.", { hint: way?.hint ?? '' })}
      </StepHeader>
      <form onSubmit={submit} className="flex flex-col gap-5">
        {backup ? (
          <SoftField label={tr('ul.backup_code', "Backup code")} htmlFor="recover-backup">
            <Input id="recover-backup" name="backup-code" value={code} onChange={(e) => { setCode(e.target.value); setError('') }} autoComplete="off" autoFocus />
          </SoftField>
        ) : (
          <OtpField value={code} onChange={(val) => { setCode(val); setError('') }} />
        )}
        <ErrorMessage error={error || status.error} />
        <SubmitButton pending={status.pending} busy={tr('common.checking', "Checking…")}>{tr('ul.continue', "Continue")}</SubmitButton>
      </form>
      {!backup && (
        <div className="mt-4 text-center">
          {captcha.config && <div className="mb-3 text-left"><Captcha captcha={captcha} /></div>}
          <Button type="button" variant="ghost" size="sm" disabled={status.pending} onClick={() => report({ type: 'submit', value: { resend: true } })}>
            {tr('common.send_new_code', "Send a new code")}
          </Button>
        </div>
      )}
    </StepBody>
  )
}
