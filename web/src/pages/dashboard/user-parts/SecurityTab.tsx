import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import {
  usersApi, signInLinkRefusal, type Identity, type MfaState, type PasskeyInfo, type TrustedDevice, type UserDetailData,
} from '@/lib/api/users'
import { Button } from '@/components/shadcn/button'
import { ConfirmDialog, ListSkeleton } from '@/components/dashboard/shared'
import { Card, EmptyState, SoftList, SoftListRow, SoftSection, StatusDot, TintTag } from '@/components/soft/soft-kit'
import { fmt } from '@/lib/utils'
import { describeError, errorCode } from '@/lib/errors'
import { Fingerprint, KeyRound, Mail, Phone, ShieldCheck, Smartphone, Globe } from 'lucide-react'

type Pending =
  | { kind: 'totp' }
  | { kind: 'passkey'; passkey: PasskeyInfo }
  | { kind: 'reset' }
  | { kind: 'sign-in-link' }
  | { kind: 'verify'; field: 'email' | 'phone'; value: boolean }

const providerLabel = (kind: string) => ({ email: 'Email', phone: 'Phone', google: 'Google', apple: 'Apple' } as Record<string, string>)[kind] ?? kind

/**
 * Verification, password reset and invitation, second factors, sign-in methods and trusted devices of one user.
 * Every change is its own call and its own audit row; a failed section shows its error and leaves the others.
 */
export function SecurityTab({
  user, isSelf, canVerify, canRemoveFactors, canSendSignInLink = false, onUser, onNotice,
}: {
  user: UserDetailData
  isSelf: boolean
  /** Admin: mark an email or phone verified or not. Console support may send a link but not change the flag. */
  canVerify: boolean
  /** Admin: remove an authenticator app or a passkey. */
  canRemoveFactors: boolean
  /** Console support and up: mail the person a sign-in link at their verified email. */
  canSendSignInLink?: boolean
  onUser: (u: UserDetailData) => void
  onNotice: (text: string) => void
}) {
  const [mfa, setMfa] = useState<MfaState | null>(null)
  const [identities, setIdentities] = useState<Identity[] | null>(null)
  const [devices, setDevices] = useState<TrustedDevice[] | null>(null)
  const [errors, setErrors] = useState<{ mfa?: string; identities?: string; devices?: string }>({})
  const [pending, setPending] = useState<Pending | null>(null)
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState('')

  const load = useCallback(() => {
    usersApi.mfa(user.id).then(setMfa).catch((e) => { setMfa({ totp_enabled: false, backup_codes_remaining: 0, passkeys: [] }); setErrors((x) => ({ ...x, mfa: e?.message || 'Could not load second factors.' })) })
    usersApi.identities(user.id).then(setIdentities).catch((e) => { setIdentities([]); setErrors((x) => ({ ...x, identities: e?.message || 'Could not load sign-in methods.' })) })
    usersApi.devices(user.id).then(setDevices).catch((e) => { setDevices([]); setErrors((x) => ({ ...x, devices: e?.message || 'Could not load trusted devices.' })) })
  }, [user.id])
  useEffect(() => { load() }, [load])

  const run = async (work: () => Promise<void>) => {
    setBusy(true); setActionError('')
    try { await work(); setPending(null) } catch (err: any) {
      setActionError((pending?.kind === 'sign-in-link' ? signInLinkRefusal(err) : undefined) ?? (errorCode(err) === 'step_up_required' ? describeError(err) : err?.status === 403
        ? 'Not allowed. You cannot change your own security here, and only a super admin can change another administrator.'
        : err?.status === 503 ? 'Email sending is not configured here.' : err?.message || 'The action failed.'))
    } finally { setBusy(false) }
  }

  const confirm = (proof?: string) => {
    if (!pending) return
    if (pending.kind === 'totp') return run(async () => { await usersApi.removeTotp(user.id, proof); setMfa((m) => m && { ...m, totp_enabled: false, backup_codes_remaining: 0 }); onNotice('Authenticator app removed.') })
    if (pending.kind === 'passkey') return run(async () => { await usersApi.removePasskey(user.id, pending.passkey.id, proof); setMfa((m) => m && { ...m, passkeys: m.passkeys.filter((p) => p.id !== pending.passkey.id) }); onNotice('Passkey removed.') })
    if (pending.kind === 'sign-in-link') return run(async () => { await usersApi.sendSignInLink(user.id); onNotice('Sign-in link sent to the verified email. You do not see it; only the person can open it.') })
    if (pending.kind === 'reset') return run(async () => { await usersApi.sendPasswordReset(user.id, proof); onNotice('Password reset link sent. It works once, for one hour.') })
    const body = pending.field === 'email' ? { email_verified: pending.value } : { phone_verified: pending.value }
    return run(async () => { onUser(await usersApi.setVerification(user.id, body, proof)); onNotice(`${pending.field === 'email' ? 'Email' : 'Phone'} marked ${pending.value ? 'verified' : 'unverified'}.`) })
  }

  const sendVerification = () => run(async () => { await usersApi.sendVerificationEmail(user.id); onNotice('Verification email sent.') })
  const resendInvitation = () => run(async () => {
    const r = await usersApi.invite(user.id)
    onUser(r.user)
    onNotice(r.delivery?.sent ? 'Invitation sent again.' : 'No invitation went out: ' + (r.delivery?.reason === 'email_not_configured' ? 'email sending is not configured.' : r.delivery?.reason === 'sms_not_sent' ? 'this account is phone-only, so the person signs in with the code sent to their phone.' : 'the email could not be sent.'))
  })

  const dialog = pending && (() => {
    switch (pending.kind) {
      case 'totp': return { title: 'Remove the authenticator app?', confirm: 'Remove', body: 'The app and the backup codes that go with it stop working. The person can set up a new one. They are emailed about it if they have security alerts on.', danger: true }
      case 'passkey': return { title: `Remove passkey “${pending.passkey.name}”?`, confirm: 'Remove', body: 'That passkey can no longer be used to sign in or as a second step.', danger: true }
      case 'reset': return { title: 'Send a password reset link?', confirm: 'Send link', body: `An email with a one-time link, good for one hour, goes to ${user.email}. The current password keeps working until they use it.`, danger: false }
      case 'sign-in-link': return { title: 'Send a sign-in link?', confirm: 'Send link', body: 'The person gets an email with a one-time sign-in link, good for 15 minutes, at their verified email address. You never see the link, and it goes nowhere else.', danger: false }
      case 'verify': return pending.value
        ? { title: `Mark the ${pending.field} verified?`, confirm: 'Mark verified', body: 'Only do this if you know it belongs to the person. It lets them sign in with it.', danger: false }
        : { title: `Mark the ${pending.field} unverified?`, confirm: 'Mark unverified', body: 'It stops counting as proof of who the person is until it is verified again.', danger: true }
    }
  })()

  const methodIcon = (kind: string) => kind === 'email' ? <Mail /> : kind === 'phone' ? <Phone /> : <Globe />

  return (
    <div className="flex flex-col gap-7">
      <SoftSection title="Contact" footnote="A new email or phone starts unverified. Mark it verified here once you are sure it is theirs.">
        <SoftList>
          <SoftListRow
            leading={<Mail />}
            title={user.phone_only ? 'No email' : user.email}
            subtitle={user.phone_only ? 'This account was made for a phone number.' : <StatusDot tone={user.email_verified ? 'positive' : 'warning'} label={user.email_verified ? 'Verified' : 'Not verified'} />}
            trailing={user.phone_only ? undefined : (
              <div className="flex items-center gap-2">
                {!user.email_verified && <Button variant="ghost" disabled={isSelf || busy} onClick={sendVerification}>Send link</Button>}
                {canVerify && <Button variant="outline" disabled={isSelf} onClick={() => setPending({ kind: 'verify', field: 'email', value: !user.email_verified })}>{user.email_verified ? 'Mark unverified' : 'Mark verified'}</Button>}
              </div>
            )}
          />
          <SoftListRow
            leading={<Phone />}
            title={user.phone ?? 'No phone'}
            subtitle={user.phone ? <StatusDot tone={user.phone_verified ? 'positive' : 'warning'} label={user.phone_verified ? 'Verified' : 'Not verified'} /> : 'Add one from Edit profile.'}
            trailing={user.phone ? (
              canVerify ? <Button variant="outline" disabled={isSelf} onClick={() => setPending({ kind: 'verify', field: 'phone', value: !user.phone_verified })}>{user.phone_verified ? 'Mark unverified' : 'Mark verified'}</Button> : undefined
            ) : undefined}
          />
        </SoftList>
      </SoftSection>

      <SoftSection title="Password" footnote="A reset or sign-in link needs a verified email on the account and email sending to be configured.">
        <SoftList>
          <SoftListRow
            leading={<KeyRound />}
            title="Send a password reset link"
            subtitle={user.phone_only ? 'This account has no email. The person can reset with a code sent to their phone.' : 'The person gets a one-time link, good for one hour.'}
            trailing={<Button variant="outline" disabled={isSelf || user.phone_only || user.status !== 'active'} onClick={() => setPending({ kind: 'reset' })}>Send link</Button>}
          />
          {canSendSignInLink && (
            <SoftListRow
              leading={<Mail />}
              title="Send a sign-in link"
              subtitle={user.phone_only ? 'This account has no email. The person signs in with the code sent to their phone.' : 'For someone who cannot sign in. It goes to their verified email only.'}
              trailing={<Button variant="outline" disabled={isSelf || user.phone_only || user.status !== 'active'} onClick={() => setPending({ kind: 'sign-in-link' })}>Send link</Button>}
            />
          )}
          {user.invitation?.pending && (
            <SoftListRow
              leading={<Mail />}
              title={`Invited by ${user.invitation.channel}, not signed in yet`}
              subtitle={`Invited ${fmt.relative(user.invitation.invited_at)}${user.invitation.last_sent_at ? ` · last sent ${fmt.relative(user.invitation.last_sent_at)}` : ' · nothing sent'} · ${user.invitation.send_count} sent`}
              trailing={<Button variant="outline" disabled={isSelf || busy} onClick={resendInvitation}>Resend invitation</Button>}
            />
          )}
        </SoftList>
      </SoftSection>

      <SoftSection title="Second factors" footnote="Removing one is for a person who lost the device. Each removal is audited with your name.">
        <ErrorMessage error={errors.mfa} />
        {!mfa ? <ListSkeleton rows={2} label="Loading second factors" /> : (
          <SoftList>
            <SoftListRow
              leading={<ShieldCheck />}
              title="Authenticator app"
              subtitle={mfa.totp_enabled ? `On · ${mfa.backup_codes_remaining} backup code${mfa.backup_codes_remaining === 1 ? '' : 's'} left` : 'Off'}
              trailing={mfa.totp_enabled && canRemoveFactors ? <Button variant="outline" disabled={isSelf} onClick={() => setPending({ kind: 'totp' })}>Remove</Button> : undefined}
            />
            {mfa.passkeys.length === 0 && <SoftListRow leading={<Fingerprint />} title="Passkeys" subtitle="None registered." />}
            {mfa.passkeys.map((p) => (
              <SoftListRow
                key={p.id}
                leading={<Fingerprint />}
                title={p.name}
                subtitle={`Added ${fmt.date(p.created_at)} · ${p.last_used_at ? `used ${fmt.relative(p.last_used_at)}` : 'never used'}`}
                trailing={canRemoveFactors ? <Button variant="outline" disabled={isSelf} onClick={() => setPending({ kind: 'passkey', passkey: p })}>Remove</Button> : undefined}
              />
            ))}
          </SoftList>
        )}
      </SoftSection>

      <SoftSection title="Sign-in methods" footnote="The email and phone the person can sign in with, and the outside accounts linked to them.">
        <ErrorMessage error={errors.identities} />
        {!identities ? <ListSkeleton rows={2} label="Loading sign-in methods" /> : identities.length === 0 ? (
          <Card><EmptyState title="No sign-in methods">This account has no email, phone or linked account on file.</EmptyState></Card>
        ) : (
          <SoftList>
            {identities.map((i, n) => (
              <SoftListRow
                key={`${i.kind}-${n}`}
                leading={methodIcon(i.kind)}
                title={providerLabel(i.kind)}
                subtitle={[i.identifier, i.name].filter(Boolean).join(' · ') || '—'}
                detail={`Added ${fmt.date(i.added_at)}`}
                trailing={i.verified === null ? <TintTag tone="blue">linked</TintTag> : <TintTag tone={i.verified ? 'positive' : 'warning'}>{i.verified ? 'verified' : 'unverified'}</TintTag>}
              />
            ))}
          </SoftList>
        )}
      </SoftSection>

      <SoftSection title="Trusted devices" footnote="Devices the person chose to trust for 30 days, so they skip the second step.">
        <ErrorMessage error={errors.devices} />
        {!devices ? <ListSkeleton rows={2} label="Loading trusted devices" /> : devices.length === 0 ? (
          <Card><EmptyState title="No trusted devices">The second step is asked on every new sign-in.</EmptyState></Card>
        ) : (
          <SoftList>
            {devices.map((d) => (
              <SoftListRow
                key={d.id}
                leading={<Smartphone />}
                title={d.device_name || [d.browser, d.os].filter(Boolean).join(' on ') || 'Unknown device'}
                subtitle={`${[d.browser, d.os].filter(Boolean).join(' on ')} · ${d.ip_address} · last used ${fmt.relative(d.last_used)}`}
                detail={`Until ${fmt.date(d.expires_at)}`}
              />
            ))}
          </SoftList>
        )}
      </SoftSection>

      <ConfirmDialog
        isOpen={!!pending}
        title={dialog?.title ?? ''}
        confirmLabel={dialog?.confirm ?? 'Confirm'}
        danger={dialog?.danger ?? true}
        stepUp={pending?.kind === 'sign-in-link' ? undefined : pending?.kind === 'reset' ? 'console_user_password_reset' : pending?.kind === 'verify' ? 'console_user_verification' : pending ? 'console_mfa_remove' : undefined}
        pending={busy}
        error={actionError}
        onConfirm={confirm}
        onCancel={() => { setPending(null); setActionError('') }}
      >
        <p>{dialog?.body}</p>
      </ConfirmDialog>
    </div>
  )
}
