/** `sign-up/password`: the name (optional) and the password of a new account; the code comes next. */
import { useState } from 'react'
import { UserPlus } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { BackButton, LegalLine, PasswordField, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import { identifierOf } from '@/lib/identifier'
import type { StepProps } from '@/flows/types'
import { trNodes } from '@/lib/i18n'
import { useProductName } from '@/lib/product'
import { Captcha, errorBody, StepBody, useClearOnRefusal, useStepText } from './shared'

export function SignUpPasswordStep({ ctx, report, status, captcha, direction }: StepProps) {
  const t = useStepText(ctx)
  const productName = useProductName()
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  useClearOnRefusal(status, () => { setPassword(''); setConfirm('') })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (password.length < 8) { setError(t('ul.password_must_be_at_least_8', "Password must be at least 8 characters")); return }
    if (password !== confirm) { setError(t('ul.passwords_don_t_match', "Passwords don't match")); return }
    setError('')
    report({ type: 'submit', value: { name: name.trim() || undefined, password } })
  }

  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader title={t('sign_up.title', 'Create your account')}>
        {trNodes('ul.create_account_with', "Create your {product} account with {id}", {
          product: productName,
          id: <span className="font-medium text-[var(--lx-fg)]">{identifierOf(ctx)}</span>,
        })}
      </StepHeader>

      <form onSubmit={submit} className="flex flex-col gap-4">
        <SoftField label={t('ul.full_name_optional', "Full name (optional)")} htmlFor="reg-name">
          <Input
            id="reg-name"
            name="name"
            type="text"
            placeholder={t('ul.full_name_optional', "Full name (optional)")}
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoComplete="name"
            autoFocus
          />
        </SoftField>

        <PasswordField
          label={t('ul.new_password', "New password")}
          name="new-password"
          value={password}
          onChange={setPassword}
          placeholder={t('ul.create_a_password', "Create a password")}
          autoComplete="new-password"
        />

        <SoftField label={t('ul.confirm_password', "Confirm password")} htmlFor="reg-confirm">
          <Input
            id="reg-confirm"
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

        <SubmitButton pending={status.pending} busy={t('ul.creating', "Creating…")}><UserPlus aria-hidden /> {t('sign_up.submit', 'Create account')}</SubmitButton>
      </form>

      <LegalLine lead={t('ul.by_creating_an_account_you_agree', "By creating an account, you agree to the")} className="mt-4" />
    </StepBody>
  )
}
