import { useState, type FormEvent } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Link } from 'react-router'
import { accountApi, authApi } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { describeError } from '@/lib/errors'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Card, Notice, SoftField, SoftPage, SoftPageHeader, SoftSection, Tray } from '@/components/soft/soft-kit'
import { ReauthFields, emptyReauth, reauthReady, type ReauthValue } from '@/components/ReauthFields'

/**
 * The first password of an account that signs in with codes. The server wants proof first (a
 * one-time code to the verified phone or email), so a stolen access token cannot add a password
 * login. An account that has a password changes it under Security.
 */
export function PhonePassword() {
  const [{ user }, { refresh }] = useAuth()
  const [password, setPassword] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [proof, setProof] = useState<ReauthValue>(emptyReauth)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [warnings, setWarnings] = useState<string[]>([])
  const [success, setSuccess] = useState(false)

  const canProve = !!user && (user.phone_verified || user.email_verified)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    if (password.length < 8) { setError('Password must be at least 8 characters'); return }
    if (password !== confirmPw) { setError('Passwords do not match'); return }
    if (!reauthReady(false, proof)) { setError('Send yourself a code and enter it to confirm it is you'); return }
    setSaving(true)
    try {
      const res = await accountApi.setPhonePassword(password, proof.requestId, proof.otp.trim())
      setWarnings(res?.warnings ?? [])
      setSuccess(true)
      setPassword(''); setConfirmPw('')
      await refresh()
    } catch (err) { setError(describeError(err)) }
    finally { setSaving(false) }
  }

  if (user?.password_set && !success) {
    return (
      <SoftPage>
        <SoftPageHeader title="Set a password" subtitle="Add a password to an account that signs in with codes" />
        <Notice tone="info">
          This account already has a password. Change it on the <Link to="/account/security" className="font-semibold text-[var(--lx-accent-fg)] underline">Security</Link> page.
        </Notice>
      </SoftPage>
    )
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Set a password" subtitle="Add a password to an account that signs in with codes" />

      <div aria-live="polite" className="empty:absolute">
        {success && (
          <Notice tone="positive">
            Password set. Your other sessions were signed out.
            {warnings.includes('password_breached') && ' This password appears in a known data breach; consider choosing another.'}
          </Notice>
        )}
      </div>

      <SoftSection title="Password" footnote="We confirm it is you with a one-time code before the password is added.">
        <Tray>
          <Card className="p-5">
            {!canProve ? (
              <Notice tone="warning">
                Verify a phone number or an email before you set a password. We need one of them to confirm it is you.
              </Notice>
            ) : (
              <form onSubmit={handleSubmit} className="flex flex-col gap-4">
                <ReauthFields
                  hasPassword={false}
                  idPrefix="set-password"
                  sendCode={async () => {
                    const r = await authApi.reauthOtp()
                    return { requestId: r.request_id, hint: r.destination_hint }
                  }}
                  onChange={setProof}
                  onError={setError}
                />
                <SoftField label="New password" htmlFor="new-password">
                  <Input id="new-password" type="password" autoComplete="new-password" placeholder="At least 8 characters" value={password} onChange={(e) => setPassword(e.target.value)} required />
                </SoftField>
                <SoftField label="Confirm password" htmlFor="confirm-password">
                  <Input id="confirm-password" type="password" autoComplete="new-password" value={confirmPw} onChange={(e) => setConfirmPw(e.target.value)} required />
                </SoftField>
                <ErrorMessage error={error} />
                <div className="flex justify-end">
                  <Button type="submit" disabled={saving || success} loading={saving}>Set password</Button>
                </div>
              </form>
            )}
          </Card>
        </Tray>
      </SoftSection>
    </SoftPage>
  )
}
