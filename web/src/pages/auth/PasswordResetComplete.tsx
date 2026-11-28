import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { CheckCircle } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { apiPost } from '@/lib/api-helpers'
import { IconBadge, PasswordField, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import { tr } from '@/lib/i18n'
import { describeError } from '@/lib/errors'

interface PasswordResetCompleteProps {
  token: string
}

export function PasswordResetComplete({ token }: PasswordResetCompleteProps) {
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [done, setDone] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (password.length < 8) { setError(tr('ul.password_must_be_at_least_8', "Password must be at least 8 characters")); return }
    if (password !== confirm) { setError(tr('ul.passwords_don_t_match', "Passwords don't match")); return }
    setLoading(true)
    setError('')
    try {
      await apiPost(`/password/reset/${token}`, { new_password: password })
      setDone(true)
    } catch (err) { setError(describeError(err)) }
    finally { setLoading(false) }
  }

  return (
    <SignInFrame page="recovery">
      {!done ? (
        <>
          <StepHeader title={tr('ul.choose_a_new_password', "Choose a new password")} />
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <PasswordField
              label={tr('ul.new_password', "New password")}
              name="new-password"
              value={password}
              onChange={setPassword}
              placeholder={tr('reset.at_least_8', "At least 8 characters")}
              autoComplete="new-password"
            />
            <SoftField label={tr('ul.confirm_password', "Confirm password")} htmlFor="reset-confirm">
              <Input
                id="reset-confirm"
                name="confirm-password"
                type="password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                autoComplete="new-password"
              />
            </SoftField>
            <ErrorMessage error={error} />
            <SubmitButton pending={loading} busy={tr('ul.saving', "Saving…")}>{tr('reset.submit', "Reset password")}</SubmitButton>
          </form>
        </>
      ) : (
        <div className="text-center" role="status">
          <IconBadge tone="positive"><CheckCircle /></IconBadge>
          <StepHeader title={tr('reset.done', "Password changed")} className="mb-6">{tr('reset.done_body', "Sign in with your new password.")}</StepHeader>
          <TextLink href="/login">{tr('ul.sign_in', "Sign in")}</TextLink>
        </div>
      )}
    </SignInFrame>
  )
}
