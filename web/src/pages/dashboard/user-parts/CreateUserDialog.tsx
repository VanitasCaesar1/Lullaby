import { useState } from 'react'
import { usersApi, type Delivery, type UserDetailData } from '@/lib/api/users'
import { Input } from '@/components/shadcn/input'
import { FormDialog, Field, ChoiceSelect, ToggleRow } from '@/components/dashboard/shared'

type Mode = 'invite' | 'password' | 'none'

const MODES: { id: Mode; label: string }[] = [
  { id: 'invite', label: 'Invite: the person sets a password' },
  { id: 'password', label: 'Set a starting password' },
  { id: 'none', label: 'Create only: they sign in with a code' },
]

/** What an invitation did, in one sentence for a notice. */
export function deliveryText(d: Delivery | null): string {
  if (!d) return ''
  if (d.sent) return 'The invitation email is on its way.'
  if (d.reason === 'email_not_configured') return 'Email sending is not configured here, so no invitation went out.'
  if (d.reason === 'send_failed') return 'The invitation email could not be sent. Use Resend invitation to try again.'
  if (d.reason === 'sms_not_sent') return 'No message was sent. The person signs in with the code sent to their phone.'
  return 'No invitation went out.'
}

/** POST /admin/users in a dialog: email and/or phone, a name, and how the person gets in. */
export function CreateUserDialog({
  open, onClose, onCreated,
}: {
  open: boolean
  onClose: () => void
  onCreated: (user: UserDetailData, delivery: Delivery | null) => void
}) {
  const [email, setEmail] = useState('')
  const [phone, setPhone] = useState('')
  const [name, setName] = useState('')
  const [mode, setMode] = useState<Mode>('invite')
  const [password, setPassword] = useState('')
  const [emailVerified, setEmailVerified] = useState(false)
  const [phoneVerified, setPhoneVerified] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const reset = () => {
    setEmail(''); setPhone(''); setName(''); setMode('invite'); setPassword('')
    setEmailVerified(false); setPhoneVerified(false); setError('')
  }
  const close = () => { reset(); onClose() }

  const submit = async () => {
    const e = email.trim()
    const p = phone.trim()
    if (!e && !p) { setError('Give an email, a phone number, or both.'); return }
    if (mode === 'password' && !password) { setError('Enter a starting password.'); return }
    setBusy(true); setError('')
    try {
      const r = await usersApi.create({
        email: e || undefined,
        phone: p || undefined,
        name: name.trim() || undefined,
        password: mode === 'password' ? password : undefined,
        invite: mode === 'invite',
        email_verified: !!e && emailVerified,
        phone_verified: !!p && phoneVerified,
      })
      reset()
      onCreated(r.user, r.delivery)
    } catch (err: any) {
      setError(err?.status === 409
        ? 'That email or phone number already belongs to another account.'
        : err?.message || 'Could not create the user.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <FormDialog
      open={open}
      title="Create user"
      formId="create-user"
      submitLabel="Create user"
      busy={busy}
      error={error}
      onSubmit={submit}
      onClose={close}
    >
      <Field label="Email">
        <Input type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="name@example.com" />
      </Field>
      <Field label="Phone" hint="With the country code, like +14155550123.">
        <Input type="tel" autoComplete="off" value={phone} onChange={(e) => setPhone(e.target.value)} placeholder="+1 415 555 0123" />
      </Field>
      <Field label="Name">
        <Input autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field
        label="How the person gets in"
        hint={mode === 'invite'
          ? (email.trim() ? 'They get an email with a link, good for 7 days, to choose a password.' : 'A phone-only account sends no message yet. The person signs in with the code sent to their phone.')
          : mode === 'password' ? 'They must change it the first time they sign in.' : 'No password is set.'}
      >
        <ChoiceSelect label="How the person gets in" value={mode} onChange={setMode} options={MODES} />
      </Field>
      {mode === 'password' && (
        <Field label="Starting password">
          <Input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
      )}
      {email.trim() && <ToggleRow label="Email is already verified" hint="Only if you know the address is theirs." checked={emailVerified} onChange={setEmailVerified} />}
      {phone.trim() && <ToggleRow label="Phone is already verified" checked={phoneVerified} onChange={setPhoneVerified} />}
    </FormDialog>
  )
}
