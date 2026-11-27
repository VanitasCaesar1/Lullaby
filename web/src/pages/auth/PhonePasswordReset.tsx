/**
 * Phone-based password reset flow
 *
 * For users who registered via phone OTP and set a password.
 * Uses phone OTP verification instead of email token.
 *
 * Flow: Enter phone → Verify OTP → Set new password
 */

import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Check } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { CaptchaWidget, useCaptchaGate } from '@/components/CaptchaWidget'
import { apiPost, friendlyError, initiatePhoneReset } from '@/lib/api-helpers'
import { getOAuthParams } from '@/lib/oauth'
import { BackButton, IconBadge, OtpField, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'

type Step = 'phone' | 'otp' | 'new_password' | 'done'

export function PhonePasswordReset() {
  const params = new URLSearchParams(window.location.search)
  const [step, setStep] = useState<Step>('phone')
  const [phone, setPhone] = useState(params.get('phone') || '')
  const [requestId, setRequestId] = useState('')
  const [otp, setOtp] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const gate = useCaptchaGate()

  const handleSendOtp = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!phone.trim()) { setError('Enter your phone number'); return }

    setLoading(true)
    setError('')
    try {
      const clientId = getOAuthParams().clientId || undefined
      const result = await gate.run((token) => initiatePhoneReset(phone.trim(), token, clientId))
      setRequestId(result.request_id)
      setStep('otp')
    } catch (err) {
      setError(friendlyError(err))
    } finally {
      setLoading(false)
    }
  }

  const handleVerifyAndReset = async (e: React.FormEvent) => {
    e.preventDefault()
    if (step === 'otp') {
      if (otp.length < 4) { setError('Enter the verification code'); return }
      setError('')
      setStep('new_password')
      return
    }

    if (newPassword.length < 8) { setError('Password must be at least 8 characters'); return }
    if (newPassword !== confirmPassword) { setError('Passwords do not match'); return }

    setLoading(true)
    setError('')
    try {
      await apiPost('/reset-password/complete', {
        request_id: requestId,
        phone: phone.trim(),
        otp,
        new_password: newPassword,
      })
      setStep('done')
    } catch (err) {
      setError(friendlyError(err))
    } finally {
      setLoading(false)
    }
  }

  return (
    <SignInFrame>
      {/* Step: Phone */}
      {step === 'phone' && (
        <>
          <StepHeader title="Reset password">We'll send a verification code to your phone</StepHeader>
          <form onSubmit={handleSendOtp} className="flex flex-col gap-5">
            <SoftField label="Phone number" htmlFor="reset-phone">
              <Input id="reset-phone" name="phone" type="tel" placeholder="+1 415 555 0123" value={phone} onChange={(e) => setPhone(e.target.value)} autoComplete="tel" autoFocus />
            </SoftField>
            {gate.captcha && (
              <CaptchaWidget siteKey={gate.captcha.siteKey} tokenRef={gate.tokenRef} widgetRef={gate.widgetRef} />
            )}
            <ErrorMessage error={error} />
            <SubmitButton pending={loading} busy="Sending...">Send code</SubmitButton>
            <p className="m-0 text-center"><TextLink href="/login">Back to sign in</TextLink></p>
          </form>
        </>
      )}

      {/* Step: OTP */}
      {step === 'otp' && (
        <>
          <BackButton onClick={() => { setStep('phone'); setError('') }} label="Back">Back</BackButton>
          <StepHeader title="Enter code">Sent to {phone}</StepHeader>
          <form onSubmit={handleVerifyAndReset} className="flex flex-col gap-5">
            <OtpField value={otp} onChange={(val) => { setOtp(val); setError('') }} />
            <ErrorMessage error={error} />
            <SubmitButton>Continue</SubmitButton>
          </form>
        </>
      )}

      {/* Step: New Password */}
      {step === 'new_password' && (
        <>
          <StepHeader title="Set new password">Choose a strong password for your account</StepHeader>
          <form onSubmit={handleVerifyAndReset} className="flex flex-col gap-4">
            <SoftField label="New password" htmlFor="reset-new">
              <Input id="reset-new" name="new-password" type="password" placeholder="New password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} autoComplete="new-password" autoFocus />
            </SoftField>
            <SoftField label="Confirm password" htmlFor="reset-confirm">
              <Input id="reset-confirm" name="confirm-password" type="password" placeholder="Confirm password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} autoComplete="new-password" />
            </SoftField>
            <ErrorMessage error={error} />
            <SubmitButton pending={loading} busy="Resetting...">Reset password</SubmitButton>
          </form>
        </>
      )}

      {/* Step: Done */}
      {step === 'done' && (
        <div className="text-center" role="status">
          <IconBadge tone="positive"><Check /></IconBadge>
          <StepHeader title="Password reset" className="mb-6">Your password has been updated. You can now sign in.</StepHeader>
          <TextLink href="/login">Sign in</TextLink>
        </div>
      )}
    </SignInFrame>
  )
}
