/** `sign-in/change-password`: a new password for a starting password an administrator set, or one found in a breach. */
import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { BackButton, PasswordField, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import { identifierOf } from '@/lib/identifier'
import type { StepProps } from '@/flows/types'
import { Captcha, errorBody, StepBody, useClearOnRefusal, useStepText } from './shared'

export function ChangePasswordStep({ ctx, report, status, captcha, direction }: StepProps) {
  const t = useStepText(ctx)
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  useClearOnRefusal(status, () => { setPassword(''); setConfirm('') })
  const afterBreach = ctx.data.passwordChange?.afterBreach === true
  const id = identifierOf(ctx)

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!password) { setError(t('ul.enter_a_new_password', "Enter a new password")); return }
    if (password !== confirm) { setError(t('ul.passwords_don_t_match', "Passwords don't match")); return }
    setError('')
    report({ type: 'submit', value: { newPassword: password } })
  }

  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      {afterBreach ? (
        <StepHeader title={t('ul.choose_a_new_password', "Choose a new password")}>
          {t('ul.breached_password_choose_new', "The password you signed in with has appeared in a data breach of another service. Choose a new one for {id} to continue.").replace('{id}', id)}
        </StepHeader>
      ) : (
        <StepHeader title={t('ul.choose_your_own_password', "Choose your own password")}>
          {t('ul.starting_password_choose_new', "The password you were given was for your first sign-in only. Choose a new one for {id} to continue.").replace('{id}', id)}
        </StepHeader>
      )}

      <form onSubmit={submit} className="flex flex-col gap-4">
        <PasswordField
          label={t('ul.new_password', "New password")}
          name="new-password"
          value={password}
          onChange={setPassword}
          placeholder={t('ul.create_a_password', "Create a password")}
          autoComplete="new-password"
          autoFocus
        />

        <SoftField label={t('ul.confirm_password', "Confirm password")} htmlFor="change-confirm">
          <Input
            id="change-confirm"
            name="confirm-password"
            type="password"
            placeholder={t('ul.confirm_password', "Confirm password")}
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            autoComplete="new-password"
          />
        </SoftField>

        <Captcha captcha={captcha} />

        <ErrorMessage error={errorBody(error || status.error)} />

        <SubmitButton pending={status.pending} busy={t('ul.saving', "Saving…")}>{t('ul.set_password_and_continue', "Set password and continue")}</SubmitButton>
      </form>
    </StepBody>
  )
}
