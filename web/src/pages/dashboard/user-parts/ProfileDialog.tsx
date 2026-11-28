import { useEffect, useState } from 'react'
import { usersApi, type ProfilePatch, type UserDetailData } from '@/lib/api/users'
import { Input } from '@/components/shadcn/input'
import { Notice } from '@/components/soft/soft-kit'
import { FormDialog, Field, ToggleRow, type MintProof } from '@/components/dashboard/shared'
import { describeError, errorCode } from '@/lib/errors'

/**
 * PATCH /admin/users/:id: name, email, phone. A changed email or phone starts unverified and signs the person out, and
 * needs a `console_user_contact_change` proof (a new address is a new way to sign in); a name alone needs none.
 */
export function ProfileDialog({
  open, user, isSelf, onClose, onSaved,
}: {
  open: boolean
  user: UserDetailData
  isSelf: boolean
  onClose: () => void
  onSaved: (user: UserDetailData) => void
}) {
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [phone, setPhone] = useState('')
  const [sendVerification, setSendVerification] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!open) return
    setName(user.name ?? ''); setEmail(user.phone_only ? '' : user.email); setPhone(user.phone ?? '')
    setSendVerification(true); setError('')
  }, [open, user])

  const emailChanged = email.trim().toLowerCase() !== (user.phone_only ? '' : user.email.toLowerCase()) && email.trim() !== ''
  const phoneChanged = phone.trim() !== (user.phone ?? '')
  const nameChanged = name.trim() !== (user.name ?? '')

  const submit = async (mintProof: MintProof) => {
    const patch: ProfilePatch = {}
    if (nameChanged) patch.name = name.trim() || null
    if (emailChanged) { patch.email = email.trim(); patch.send_verification = sendVerification }
    if (phoneChanged) patch.phone = phone.trim() || null
    if (Object.keys(patch).length === 0) { onClose(); return }
    setBusy(true); setError('')
    try {
      const proof = emailChanged || phoneChanged ? await mintProof() : undefined
      onSaved(await usersApi.updateProfile(user.id, patch, proof))
    } catch (err: any) {
      // 403 carries the rule (own account, another administrator, step-up); 409 is a taken address unless the
      // account was erased.
      setError(err?.status === 409 && errorCode(err) !== 'account_erased'
        ? 'That email or phone number already belongs to another account.'
        : describeError(err, 'Could not save the profile.'))
    } finally {
      setBusy(false)
    }
  }

  const lockContact = isSelf
  return (
    <FormDialog
      open={open}
      title="Edit profile"
      formId="edit-profile"
      submitLabel="Save"
      busy={busy}
      error={error}
      stepUp={emailChanged || phoneChanged ? 'console_user_contact_change' : undefined}
      onSubmit={submit}
      onClose={onClose}
    >
      <Field label="Name">
        <Input autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field label="Email" hint={user.phone_only ? 'This account has no email yet.' : undefined}>
        <Input type="email" autoComplete="off" value={email} disabled={lockContact} onChange={(e) => setEmail(e.target.value)} />
      </Field>
      <Field label="Phone" hint="With the country code. Clear it to remove the phone (the account needs an email for that).">
        <Input type="tel" autoComplete="off" value={phone} disabled={lockContact} onChange={(e) => setPhone(e.target.value)} />
      </Field>
      {lockContact && <p className="m-0 text-label text-[var(--lx-fg-muted)]">Change your own email or phone from your account pages.</p>}
      {(emailChanged || phoneChanged) && (
        <Notice tone="warning">
          The new {emailChanged && phoneChanged ? 'email and phone start' : emailChanged ? 'email starts' : 'phone starts'} unverified, and the person is signed out everywhere.
        </Notice>
      )}
      {emailChanged && <ToggleRow label="Send a verification email" checked={sendVerification} onChange={setSendVerification} />}
    </FormDialog>
  )
}
