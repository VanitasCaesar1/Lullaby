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
import { apiPost, initiatePhoneReset } from '@/lib/api-helpers'
import { getOAuthParams } from '@/lib/oauth'
import { BackButton, IconBadge, OtpField, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import { tr } from '@/lib/i18n'
import { describeError } from '@/lib/errors'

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
    if (!phone.trim()) { setError(tr('id.phone_empty', "Enter your phone number")); return }

    setLoading(true)
    setError('')
    try {
      const clientId = getOAuthParams().clientId || undefined
      const result = await gate.run((token) => initiatePhoneReset(phone.trim(), token, clientId))
      setRequestId(result.request_id)
      setStep('otp')
    } catch (err) {
      setError(describeError(err))
    } finally {
      setLoading(false)
    }
  }

  const handleVerifyAndReset = async (e: React.FormEvent) => {
    e.preventDefault()
    if (step === 'otp') {
      if (otp.length < 4) { setError(tr('ul.enter_the_verification_code', "Enter the verification code")); return }
      setError('')
      setStep('new_password')
      return
    }

    if (newPassword.length < 8) { setError(tr('ul.password_must_be_at_least_8', "Password must be at least 8 characters")); return }
    if (newPassword !== confirmPassword) { setError(tr('ul.passwords_don_t_match', "Passwords don't match")); return }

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
      setError(describeError(err))
    } finally {
      setLoading(false)
    }
  }

  return (
    <SignInFrame page="recovery">
      {/* Step: Phone */}
      {step === 'phone' && (
        <>
          <StepHeader title={tr('reset.title', "Reset your password")}>{tr('reset.phone_subtitle', "We'll text a code to your phone.")}</StepHeader>
          <form onSubmit={handleSendOtp} className="flex flex-col gap-5">
            <SoftField label={tr('id.phone_label', "Phone number")} htmlFor="reset-phone">
              <Input id="reset-phone" name="phone" type="tel" placeholder="+1 415 555 0123" value={phone} onChange={(e) => setPhone(e.target.value)} autoComplete="tel" autoFocus />
            </SoftField>
            {gate.captcha && (
              <CaptchaWidget siteKey={gate.captcha.siteKey} tokenRef={gate.tokenRef} widgetRef={gate.widgetRef} />
            )}
            <ErrorMessage error={error} />
            <SubmitButton pending={loading} busy={tr('common.sending', "Sending…")}>{tr('reset.send_code', "Send code")}</SubmitButton>
            <p className="m-0 text-center"><TextLink href="/login">{tr('common.back_to_sign_in', "Back to sign in")}</TextLink></p>
          </form>
        </>
      )}

      {/* Step: OTP */}
      {step === 'otp' && (
        <>
          <BackButton onClick={() => { setStep('phone'); setError('') }} />
          <StepHeader title={tr('reset.enter_code', "Enter the code")}>{tr('reset.sent_to_phone', "We sent it to {phone}.", { phone })}</StepHeader>
          <form onSubmit={handleVerifyAndReset} className="flex flex-col gap-5">
            <OtpField value={otp} onChange={(val) => { setOtp(val); setError('') }} />
            <ErrorMessage error={error} />
            <SubmitButton>{tr('common.continue', "Continue")}</SubmitButton>
          </form>
        </>
      )}

      {/* Step: New Password */}
      {step === 'new_password' && (
        <>
          <StepHeader title={tr('ul.choose_a_new_password', "Choose a new password")} />
          <form onSubmit={handleVerifyAndReset} className="flex flex-col gap-4">
            <SoftField label={tr('ul.new_password', "New password")} htmlFor="reset-new">
              <Input id="reset-new" name="new-password" type="password" placeholder={tr('reset.at_least_8', "At least 8 characters")} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} autoComplete="new-password" autoFocus />
            </SoftField>
            <SoftField label={tr('ul.confirm_password', "Confirm password")} htmlFor="reset-confirm">
              <Input id="reset-confirm" name="confirm-password" type="password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} autoComplete="new-password" />
            </SoftField>
            <ErrorMessage error={error} />
            <SubmitButton pending={loading} busy={tr('ul.saving', "Saving…")}>{tr('reset.submit', "Reset password")}</SubmitButton>
          </form>
        </>
      )}

      {/* Step: Done */}
      {step === 'done' && (
        <div className="text-center" role="status">
          <IconBadge tone="positive"><Check /></IconBadge>
          <StepHeader title={tr('reset.done', "Password changed")} className="mb-6">{tr('reset.done_body', "Sign in with your new password.")}</StepHeader>
          <TextLink href="/login">{tr('ul.sign_in', "Sign in")}</TextLink>
        </div>
      )}
    </SignInFrame>
  )
}
