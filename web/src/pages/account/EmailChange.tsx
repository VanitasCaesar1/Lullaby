import { useState, type FormEvent } from 'react'
import { useAuth } from '@/lib/auth'
import { accountApi } from '@/lib/api'
import { describeError } from '@/lib/errors'
import { ReauthFields, emptyReauth, reauthReady, type ReauthValue } from '@/components/ReauthFields'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Link } from 'react-router'
import { Mail, CheckCircle } from 'lucide-react'
import { Notice, SoftCard, SoftField, SoftPage, SoftPageHeader, SoftRows, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { Busy, Feedback } from './_parts/Feedback'

export function EmailChange() {
  const [state] = useAuth()
  const [newEmail, setNewEmail] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [sent, setSent] = useState(false)
  const [proof, setProof] = useState<ReauthValue>(emptyReauth)

  // The server wants proof first: the password of an account that has one, else a code to the
  // current verified email (preferred) or, without one, the verified phone.
  const noEmail = !state.user?.email || /@lullaby\.local$/i.test(state.user.email)
  const hasPassword = !!state.user?.password_set
  const canProve = hasPassword || !!state.user?.phone_verified || (!!state.user?.email_verified && !noEmail)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    const email = newEmail.trim()
    if (!email) { setError('Enter your new email'); return }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { setError('Enter a valid email'); return }
    if (email === state.user?.email) { setError('This is already your email'); return }
    if (!reauthReady(hasPassword, proof)) {
      setError(hasPassword ? 'Enter your current password to confirm it is you' : 'Send yourself a code and enter it to confirm it is you')
      return
    }
    setSaving(true)
    try {
      await accountApi.requestEmailChange(email, hasPassword
        ? { password: proof.password }
        : { request_id: proof.requestId, otp: proof.otp.trim() })
      setSent(true)
    } catch (err) { setError(describeError(err, 'Could not send the verification link.')) }
    finally { setSaving(false) }
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Email address" subtitle="Change your account email" />

      <SoftSection title="Current email">
        <Tray>
          <SoftCard className="px-5 py-2">
            <SoftRows
              rows={[
                {
                  label: <span className="flex items-center gap-2"><Mail size={16} aria-hidden /> Email</span>,
                  value: <span className="font-medium">{noEmail ? 'No email address yet' : state.user?.email}</span>,
                  key: 'email',
                },
                ...(noEmail ? [] : [{
                  label: 'Status',
                  value: state.user?.email_verified ? <TintTag tone="positive">Verified</TintTag> : <TintTag tone="warning">Not verified</TintTag>,
                  key: 'status',
                }]),
              ]}
            />
          </SoftCard>
        </Tray>
      </SoftSection>

      <SoftSection title="New email" footnote="We send a verification link to the new address. Your email does not change until you open the link.">
        <Tray>
          <SoftCard className="p-5">
            {sent ? (
              <div className="flex flex-col items-center gap-1 py-4 text-center" role="status">
                <span aria-hidden className="mb-2 grid size-12 place-items-center rounded-full bg-[var(--lx-success-soft)] text-[var(--lx-success-fg)]">
                  <CheckCircle size={24} />
                </span>
                <p className="m-0 text-title-sm font-semibold">Verification sent</p>
                <p className="m-0 text-body-sm text-[var(--lx-fg-muted)]">
                  Check <span className="font-medium text-[var(--lx-fg)]">{newEmail}</span> and click the link to confirm.
                </p>
                <Button variant="ghost" className="mt-3" onClick={() => { setSent(false); setNewEmail('') }}>
                  Use a different email
                </Button>
              </div>
            ) : !canProve ? (
              <Notice tone="warning">
                To change your email we need to confirm it is you. <Link to="/account/phone-password" className="font-semibold underline">Set a password</Link> or verify an email address or phone number first.
              </Notice>
            ) : (
              <form onSubmit={handleSubmit} className="flex flex-col gap-4">
                <SoftField label="New email address" htmlFor="new-email">
                  <Input
                    id="new-email"
                    type="email"
                    autoComplete="email"
                    placeholder="you@example.com"
                    value={newEmail}
                    onChange={(e) => setNewEmail(e.target.value)}
                  />
                </SoftField>
                <ReauthFields
                  hasPassword={hasPassword}
                  idPrefix="email-change"
                  sendCode={async () => {
                    const r = await accountApi.emailChangeOtp()
                    return { requestId: r.request_id, hint: r.destination_hint ?? r.phone_hint }
                  }}
                  onChange={setProof}
                  onError={setError}
                />
                <Feedback error={error} />
                <div className="flex justify-end">
                  <Button type="submit" disabled={saving}><Busy on={saving} /> Send verification</Button>
                </div>
              </form>
            )}
          </SoftCard>
        </Tray>
      </SoftSection>
    </SoftPage>
  )
}
