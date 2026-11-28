/** `sign-in/ldap`: the corporate directory's username and password. */
import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { BackButton, PasswordField, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { StepBody, useClearOnRefusal, useStepText } from './shared'

export function LdapStep({ ctx, report, status, direction }: StepProps) {
  const t = useStepText(ctx)
  const [login, setLogin] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  useClearOnRefusal(status, () => setPassword(''))

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!login.trim()) { setError(t('ul.enter_your_username', "Enter your username")); return }
    if (!password) { setError(t('ul.enter_your_password', "Enter your password")); return }
    setError('')
    report({ type: 'submit', value: { login: login.trim(), password } })
  }

  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader title={t('ul.corporate_directory', "Corporate directory")}>{t('ul.sign_in_with_your_corporate_credentials', "Sign in with your corporate credentials")}</StepHeader>

      <form onSubmit={submit} className="flex flex-col gap-4">
        <SoftField label={t('ul.username', "Username")} htmlFor="ldap-username">
          <Input
            id="ldap-username"
            name="ldap-username"
            type="text"
            placeholder={t('ul.email_or_username', "Email or username")}
            value={login}
            onChange={(e) => setLogin(e.target.value)}
            autoComplete="username"
            autoFocus
          />
        </SoftField>

        <PasswordField
          label={t('ul.password', "Password")}
          name="ldap-password"
          value={password}
          onChange={setPassword}
          placeholder={t('ul.password', "Password")}
          autoComplete="current-password"
        />

        <ErrorMessage error={error || status.error} />

        <SubmitButton pending={status.pending} busy={t('ul.signing_in', "Signing in…")}>{t('ul.sign_in', "Sign in")}</SubmitButton>
      </form>
    </StepBody>
  )
}
