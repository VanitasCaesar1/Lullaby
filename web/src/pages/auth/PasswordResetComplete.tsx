import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { CheckCircle } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { apiPost, friendlyError } from '@/lib/api-helpers'
import { IconBadge, PasswordField, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'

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
    if (password.length < 8) { setError('Password must be at least 8 characters'); return }
    if (password !== confirm) { setError('Passwords do not match'); return }
    setLoading(true)
    setError('')
    try {
      await apiPost(`/password/reset/${token}`, { new_password: password })
      setDone(true)
    } catch (err) { setError(friendlyError(err)) }
    finally { setLoading(false) }
  }

  return (
    <SignInFrame>
      {!done ? (
        <>
          <StepHeader title="New password">Choose a strong password for your account</StepHeader>
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <PasswordField
              label="New password"
              name="new-password"
              value={password}
              onChange={setPassword}
              placeholder="At least 8 characters"
              autoComplete="new-password"
            />
            <SoftField label="Confirm password" htmlFor="reset-confirm">
              <Input
                id="reset-confirm"
                name="confirm-password"
                type="password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="Re-enter password"
                autoComplete="new-password"
              />
            </SoftField>
            <ErrorMessage error={error} />
            <SubmitButton pending={loading} busy="Resetting...">Reset password</SubmitButton>
          </form>
        </>
      ) : (
        <div className="text-center" role="status">
          <IconBadge tone="positive"><CheckCircle /></IconBadge>
          <StepHeader title="Password reset" className="mb-6">Your password has been updated. You can now sign in.</StepHeader>
          <TextLink href="/login">Sign in</TextLink>
        </div>
      )}
    </SignInFrame>
  )
}
