/**
 * `recovery/email-password`, `recovery/phone-password` and `recovery/password`: the new password and its confirmation.
 * The step checks what it can on its own (the length the reset pages ask for, the two fields agreeing) and reports the
 * password; the flow makes the call.
 */
import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { PasswordField, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { tr } from '@/lib/i18n'
import { StepBody } from './shared'

type Kind = 'email' | 'phone' | 'recover'

function RecoveryPassword({ kind, report, status, direction }: StepProps & { kind: Kind }) {
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  const prefix = kind === 'recover' ? 'recover' : 'reset'

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (kind !== 'recover' && password.length < 8) { setError(tr('ul.password_must_be_at_least_8', "Password must be at least 8 characters")); return }
    if (password !== confirm) { setError(tr('ul.passwords_don_t_match', "Passwords don't match")); return }
    setError('')
    report({ type: 'submit', value: { password } })
  }

  return (
    <StepBody direction={direction}>
      <StepHeader title={tr('ul.choose_a_new_password', "Choose a new password")}>
        {kind === 'recover' ? tr('recover.signs_out_elsewhere', "This signs you out everywhere else.") : undefined}
      </StepHeader>
      <form onSubmit={submit} className="flex flex-col gap-4">
        {kind === 'email' ? (
          <PasswordField
            label={tr('ul.new_password', "New password")}
            name="new-password"
            value={password}
            onChange={setPassword}
            placeholder={tr('reset.at_least_8', "At least 8 characters")}
            autoComplete="new-password"
          />
        ) : (
          <SoftField label={tr('ul.new_password', "New password")} htmlFor={`${prefix}-new`}>
            <Input
              id={`${prefix}-new`}
              name="new-password"
              type="password"
              placeholder={kind === 'phone' ? tr('reset.at_least_8', "At least 8 characters") : undefined}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="new-password"
              autoFocus
            />
          </SoftField>
        )}
        <SoftField label={tr('ul.confirm_password', "Confirm password")} htmlFor={`${prefix}-confirm`}>
          <Input id={`${prefix}-confirm`} name="confirm-password" type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" />
        </SoftField>
        <ErrorMessage error={error || status.error} />
        <SubmitButton pending={status.pending} busy={tr('ul.saving', "Saving…")}>
          {kind === 'recover' ? tr('recover.save_password', "Save password") : tr('reset.submit', "Reset password")}
        </SubmitButton>
      </form>
    </StepBody>
  )
}

export const EmailPasswordStep = (p: StepProps) => <RecoveryPassword kind="email" {...p} />
export const PhonePasswordStep = (p: StepProps) => <RecoveryPassword kind="phone" {...p} />
export const RecoverPasswordStep = (p: StepProps) => <RecoveryPassword kind="recover" {...p} />
