import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { useNavigate } from 'react-router'
import {
  adminApi, type AdminSession, type SecurityEvent, type ImpersonateResult,
} from '@/lib/api'
import { usersApi, type UserDetailData } from '@/lib/api/users'
import { stepUpHeaders } from '@/lib/api/console'
import { describeError } from '@/lib/errors'
import { useAuth } from '@/lib/auth'
import { can, CONSOLE_TEAM_ROLES, consoleRoleLabel, type RoleChoice } from '@/lib/consoleRoles'
import { useConsoleCapabilities } from '@/lib/useConsoleCapabilities'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/shadcn/tabs'
import { Textarea } from '@/components/shadcn/textarea'
import {
  EmptyState, Notice, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftRows, SoftSection, StatusDot, type TagTone, TintTag,
} from '@/components/soft/soft-kit'
import { ConfirmDialog, CopyButton, CopyValue, Field, ListSkeleton } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'
import { ProfileDialog } from './user-parts/ProfileDialog'
import { SecurityTab } from './user-parts/SecurityTab'
import { MetadataTab } from './user-parts/MetadataTab'
import { SignInHistory } from './user-parts/SignInHistory'
import { MembershipsTab } from './user-parts/MembershipsTab'
import { Ban, RotateCcw, Unlock, Trash2, UserCheck, Monitor, Smartphone, Pencil, LogOut } from 'lucide-react'

interface UserDetailProps {
  userId: string
}

type Role = RoleChoice

type Pending =
  | { kind: 'suspend' | 'reactivate' | 'unlock' | 'delete' | 'sign-out-everywhere' }
  | { kind: 'role'; role: Role }
  | { kind: 'revoke-session'; session: AdminSession }

const MIN_REASON = 10

/** What the role-change dialog says each role gives. The person is told by email of every change. */
const ROLE_CONSEQUENCE: Record<Role, string> = {
  user: 'The account loses access to this console.',
  read_only: "The account can open this console and see totals and settings, but no person-level data. It can't change anything.",
  support: "The account can find people, read their records and security history, unlock them and end their sessions. It can't export, suspend, delete or change contact details.",
  admin: 'The account can manage users, organizations, applications and settings in this console. Only an owner can change roles.',
  super_admin: 'The account gets every power in this console, including changing roles and impersonating people.',
}

const isLocked = (u: UserDetailData) => u.locked

export default function UserDetail({ userId }: UserDetailProps) {
  const navigate = useNavigate()
  const [{ user: me }] = useAuth()
  // What this console role may do comes from the server's route table; the server still refuses the rest.
  const capabilities = useConsoleCapabilities()
  const allow = (capability: string) => can(me?.role, capability, capabilities)
  const [user, setUser] = useState<UserDetailData | null>(null)
  const [profileOpen, setProfileOpen] = useState(false)
  const [sessions, setSessions] = useState<AdminSession[] | null>(null)
  const [activity, setActivity] = useState<SecurityEvent[] | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [tabErrors, setTabErrors] = useState<{ sessions?: string; activity?: string }>({})
  const [notice, setNotice] = useState('')
  const [tab, setTab] = useState<string>('details')

  const [pending, setPending] = useState<Pending | null>(null)
  const [reason, setReason] = useState('')
  const [acting, setActing] = useState(false)
  const [actionError, setActionError] = useState('')

  // Impersonation
  const [impOpen, setImpOpen] = useState(false)
  const [impReason, setImpReason] = useState('')
  const [impMinutes, setImpMinutes] = useState('15')
  const [impBusy, setImpBusy] = useState(false)
  const [impError, setImpError] = useState('')
  const [impResult, setImpResult] = useState<ImpersonateResult | null>(null)
  const [impEnded, setImpEnded] = useState(false)

  const fetchUser = useCallback(() => {
    setLoading(true)
    setTabErrors({})
    usersApi.detail(userId)
      .then((u) => { setUser(u); setLoadError('') })
      .catch((err) => setLoadError(err?.status === 404 ? "This user doesn't exist (or was deleted)." : err?.message || "Couldn't load this user."))
      .finally(() => setLoading(false))
    // Both lists are asked for this user; the extra filter keeps them right on a server that
    // ignores `user_id`.
    adminApi.sessions({ user_id: userId, limit: 100 })
      .then((r) => setSessions(r.sessions.filter((s) => s.user_id === userId)))
      .catch((err) => { setSessions([]); setTabErrors((e) => ({ ...e, sessions: err?.message || "Couldn't load sessions." })) })
    adminApi.securityEvents({ user_id: userId, limit: 100 })
      .then((r) => setActivity(r.events.filter((e) => e.user_id === userId)))
      .catch((err) => { setActivity([]); setTabErrors((e) => ({ ...e, activity: err?.message || "Couldn't load activity." })) })
  }, [userId])

  useEffect(() => { fetchUser() }, [fetchUser])

  const open = (p: Pending) => { setPending(p); setReason(''); setActionError('') }

  const runAction = async (proof?: string) => {
    if (!pending || !user) return
    setActing(true); setActionError('')
    try {
      switch (pending.kind) {
        case 'suspend':
          if (!reason.trim()) { setActionError("Give a reason. It's shown on this page and kept in the audit log."); setActing(false); return }
          await adminApi.updateStatus(user.id, 'suspended', reason.trim(), proof); setNotice('User suspended.'); break
        case 'reactivate': await adminApi.updateStatus(user.id, 'active', reason); setNotice('User reactivated.'); break
        case 'unlock': await adminApi.unlockUser(user.id); setNotice('Sign-in lock cleared.'); break
        case 'sign-out-everywhere':
          await usersApi.revokeSessions(user.id, stepUpHeaders(proof)); setNotice('Signed out everywhere.'); setSessions([]); break
        case 'role': await adminApi.updateRole(user.id, pending.role, proof); setNotice(`Role changed to ${consoleRoleLabel(pending.role)}.`); break
        case 'revoke-session':
          try {
            await adminApi.revokeSession(pending.session.id)
            setNotice('Session revoked.')
          } catch (err: any) {
            // 404: it had already ended (or was revoked elsewhere). Either way it is gone from the list.
            if (err?.status !== 404) throw err
            setNotice('That session had already ended.')
          }
          setSessions((list) => list?.filter((s) => s.id !== pending.session.id) ?? null)
          setPending(null)
          return
        case 'delete':
          await adminApi.deleteUser(user.id, proof)
          navigate('/dashboard/users', { replace: true })
          return
      }
      setPending(null)
      fetchUser()
    } catch (err: any) {
      // The server says which rule refused it (your own account, another administrator, an erased account).
      setActionError(describeError(err, 'The action failed.'))
    } finally {
      setActing(false)
    }
  }

  const openImpersonate = () => {
    setImpOpen(true); setImpReason(''); setImpMinutes('15'); setImpError(''); setImpResult(null); setImpEnded(false)
  }

  const impMinutesValid = Number.isInteger(Number(impMinutes)) && Number(impMinutes) >= 1 && Number(impMinutes) <= 60
  const impReady = impReason.trim().length >= MIN_REASON && impMinutesValid

  // Starting needs a `console_impersonation_start` proof; the dialog holds the button until the form is valid.
  const startImpersonation = async (proof?: string) => {
    if (!user) return
    const minutes = Number(impMinutes)
    if (impReason.trim().length < MIN_REASON) { setImpError(`Give a reason of at least ${MIN_REASON} characters. It's kept in the audit log.`); return }
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 60) { setImpError('Duration must be 1 to 60 minutes.'); return }
    setImpBusy(true); setImpError('')
    try {
      setImpResult(await adminApi.impersonate(user.id, impReason.trim(), minutes, proof))
    } catch (err: any) {
      setImpError(describeError(err, "Couldn't start impersonation."))
    } finally {
      setImpBusy(false)
    }
  }

  const endImpersonation = async (proof?: string) => {
    if (!impResult) return
    setImpBusy(true); setImpError('')
    try {
      await adminApi.endImpersonation(impResult.session_id, proof)
      setImpEnded(true)
    } catch (err: any) {
      setImpError(err?.message || "Couldn't end the session.")
    } finally {
      setImpBusy(false)
    }
  }

  const DeviceIcon = (type?: string | null) => /mobile|phone|tablet/i.test(type || '') ? Smartphone : Monitor
  const isSelf = !!me && !!user && me.id === user.id
  const who = user ? user.email || user.phone || user.id : ''

  const dialog = pending && (() => {
    switch (pending.kind) {
      case 'suspend': return { title: `Suspend ${who}?`, confirm: 'Suspend', body: "The account is signed out everywhere and can't sign in until you reactivate it. The reason is shown on this page.", withReason: true, requiredReason: true }
      case 'sign-out-everywhere': return { title: `Sign ${who} out everywhere?`, confirm: 'Sign out', body: 'Every session and stored token of this account ends. The person can sign in again.' }
      case 'reactivate': return { title: `Reactivate ${who}?`, confirm: 'Reactivate', body: 'The account can sign in again.', withReason: true, safe: true }
      case 'unlock': return { title: 'Clear the sign-in lock?', confirm: 'Clear lock', body: "Removes the lock from failed sign-in attempts and resets the count. The account status doesn't change.", safe: true }
      case 'delete': return { title: `Delete ${who}?`, confirm: 'Delete user', body: "This permanently deletes the account and can't be undone. Only an owner can do this." }
      case 'role': return { title: `Make ${who} ${consoleRoleLabel(pending.role)}?`, confirm: 'Change role', body: ROLE_CONSEQUENCE[pending.role] }
      case 'revoke-session': return { title: 'Revoke this session?', confirm: 'Revoke', body: 'That device is signed out.' }
    }
  })()

  const severityTone = (s: string): TagTone => (s === 'critical' ? 'error' : s === 'warning' ? 'warning' : 'neutral')
  const detailRows = user ? [
    { label: 'User ID', value: <span className="inline-flex items-center gap-1"><span className="block max-w-[11rem] break-all font-mono text-label sm:max-w-[16rem] 2xl:max-w-[22rem]">{user.id}</span><CopyButton text={user.id} label="Copy User ID" /></span> },
    { label: 'Email', value: <span className="block max-w-[11rem] break-all sm:max-w-[16rem] 2xl:max-w-[22rem]">{user.email || '—'}</span> },
    { label: 'Email verified', value: user.email_verified ? 'Yes' : 'No' },
    { label: 'Phone', value: user.phone ? <span>{user.phone} <span className="text-label font-normal text-[var(--lx-fg-muted)]">{user.phone_verified ? 'verified' : 'not verified'}</span></span> : '—' },
    { label: 'Two-step verification', value: <StatusDot tone={user.mfa_enabled ? 'positive' : 'neutral'} label={user.mfa_enabled ? 'On' : 'Off'} className="font-semibold text-[var(--lx-fg)]" /> },
    { label: 'Failed sign-in attempts', value: String(user.failed_login_attempts) },
    { label: 'Created', value: fmt.datetime(user.created_at) },
    { label: 'Last sign-in', value: user.last_login ? fmt.datetime(user.last_login) : 'Never' },
  ] : []

  return (
    <SoftPage>
      <SoftPageHeader
        title={user ? user.name || 'Unnamed' : 'User'}
        subtitle={user ? [user.email, user.phone].filter(Boolean).join(' · ') : undefined}
        onBack={() => navigate('/dashboard/users')}
        actions={user && allow('users.contact') ? <Button variant="outline" onClick={() => setProfileOpen(true)}><Pencil /> Edit profile</Button> : undefined}
        stamp={user ? (
          <span className="flex shrink-0 items-center gap-1.5">
            <TintTag tone={user.status === 'active' ? 'positive' : 'error'}>{user.status}</TintTag>
            {isLocked(user) && <TintTag tone="warning">locked until {fmt.datetime(user.locked_until!)}</TintTag>}
            <TintTag tone={user.role === 'user' ? 'neutral' : 'blue'}>{consoleRoleLabel(user.role)}</TintTag>
          </span>
        ) : undefined}
      />

      {notice && <Notice tone="positive">{notice}</Notice>}
      <ErrorMessage error={loadError} />

      {loading && !user ? (
        <ListSkeleton rows={5} label="Loading user" />
      ) : user ? (
        <Tabs value={tab} onValueChange={(v) => setTab(String(v))} className="flex-col gap-5">
          <TabsList aria-label="User sections" className="max-w-full self-start justify-start overflow-x-auto">
            <TabsTrigger value="details">Details</TabsTrigger>
            <TabsTrigger value="security">Security</TabsTrigger>
            {allow('users.metadata') && <TabsTrigger value="metadata">Metadata</TabsTrigger>}
            <TabsTrigger value="sessions">Sessions{sessions ? ` (${sessions.length})` : ''}</TabsTrigger>
            <TabsTrigger value="activity">Activity</TabsTrigger>
            <TabsTrigger value="organizations">Organizations</TabsTrigger>
            <TabsTrigger value="actions">Actions</TabsTrigger>
          </TabsList>

          <TabsContent value="details" className="flex flex-col gap-4">
            {user.status === 'suspended' && (
              <Notice
                tone="error"
                title="Suspended"
                action={allow('users.status') ? <Button variant="outline" disabled={isSelf} onClick={() => open({ kind: 'reactivate' })}><RotateCcw /> Reactivate</Button> : undefined}
              >
                {user.suspension ? `${user.suspension.reason} · ${fmt.datetime(user.suspension.set_at)}` : 'No reason was recorded for this suspension.'}
              </Notice>
            )}
            {isLocked(user) && (
              <Notice
                tone="warning"
                title={`Locked until ${fmt.datetime(user.locked_until!)}`}
                action={allow('users.unlock') ? <Button variant="outline" onClick={() => open({ kind: 'unlock' })}><Unlock /> Clear lock</Button> : undefined}
              >
                {user.failed_login_attempts} failed sign-in attempts in a row.
              </Notice>
            )}
            {user.invitation?.pending && (
              <Notice tone="info" title="Invited, not signed in yet">
                Invited {fmt.relative(user.invitation.invited_at)} by {user.invitation.channel}. Resend it from the Security tab.
              </Notice>
            )}
            <div className="grid gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
              <SoftSection title="Account" footnote="What this account has on file.">
                <SoftRows rows={detailRows} />
              </SoftSection>
              <SoftSection title="Console role" footnote="Who can open this console, and how far. Only an owner can change roles." className="self-start">
                {allow('users.role') ? (
                  <>
                    <div className="flex flex-wrap gap-2" role="group" aria-label="Console role">
                      <Button variant={user.role === 'user' ? 'default' : 'outline'} disabled={isSelf} aria-pressed={user.role === 'user'} onClick={() => { if (user.role !== 'user') open({ kind: 'role', role: 'user' }) }}>
                        {consoleRoleLabel('user')}
                      </Button>
                    </div>
                    <p className="m-0 text-label font-medium text-[var(--lx-fg-muted)]">Console team</p>
                    <div className="mt-2 flex flex-wrap gap-2" role="group" aria-label="Console team role">
                      {CONSOLE_TEAM_ROLES.map((role) => {
                        const on = user.role === role
                        return (
                          <Button
                            key={role}
                            variant={on ? 'default' : 'outline'}
                            disabled={isSelf}
                            aria-pressed={on}
                            onClick={() => { if (!on) open({ kind: 'role', role }) }}
                          >
                            {consoleRoleLabel(role)}
                          </Button>
                        )
                      })}
                    </div>
                  </>
                ) : (
                  <p className="m-0 text-body text-[var(--lx-fg)]">{consoleRoleLabel(user.role)}</p>
                )}
                {isSelf && <p className="m-0 text-label text-[var(--lx-fg-muted)]">You can't change your own role.</p>}
              </SoftSection>
            </div>
          </TabsContent>

          <TabsContent value="security">
            <SecurityTab user={user} isSelf={isSelf} canVerify={allow('users.contact')} canRemoveFactors={allow('users.mfa_remove')} canSendSignInLink={allow('users.sign_in_link')} onUser={setUser} onNotice={setNotice} />
          </TabsContent>

          <TabsContent value="metadata">
            <MetadataTab userId={user.id} />
          </TabsContent>

          <TabsContent value="organizations">
            <MembershipsTab userId={user.id} />
          </TabsContent>

          <TabsContent value="sessions" className="flex flex-col gap-3">
            <div className="flex justify-end">
              {allow('users.sessions_revoke') && <Button variant="outline" disabled={isSelf || !sessions || sessions.length === 0} onClick={() => open({ kind: 'sign-out-everywhere' })}><LogOut /> Sign out everywhere</Button>}
            </div>
            <ErrorMessage error={tabErrors.sessions} />
            {!sessions ? <ListSkeleton rows={3} label="Loading sessions" /> :
              sessions.length === 0 ? <EmptyState compact title="No active sessions">This user is signed out everywhere.</EmptyState> : (
                <SoftList>
                  {sessions.map((session) => {
                    const Icon = DeviceIcon(session.device_type)
                    return (
                      <SoftListRow
                        key={session.id}
                        leading={<Icon />}
                        title={session.device_name || [session.browser, session.os].filter(Boolean).join(' on ') || 'Unknown device'}
                        subtitle={(
                          <>
                            <span className="block">{[session.ip_address, [session.city, session.country].filter(Boolean).join(', ')].filter(Boolean).join(' · ') || '—'}</span>
                            <span className="block">Started {fmt.relative(session.created_at)} · expires {fmt.datetime(session.expires_at)}</span>
                          </>
                        )}
                        trailing={(
                          <Button variant="ghost" size="icon-sm" onClick={() => open({ kind: 'revoke-session', session })} aria-label="Revoke session" title="Revoke session" className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]">
                            <Trash2 />
                          </Button>
                        )}
                      />
                    )
                  })}
                </SoftList>
              )}
          </TabsContent>

          <TabsContent value="activity" className="flex flex-col gap-7">
            <SignInHistory userId={user.id} />
            <SoftSection title="Security events" footnote="Lockouts, changes to the account and other events recorded against this person.">
              <ErrorMessage error={tabErrors.activity} />
              {!activity ? <ListSkeleton rows={4} label="Loading activity" /> :
                activity.length === 0 ? <EmptyState compact title="No security events for this user">Sign-ins, lockouts and changes show up here.</EmptyState> : (
                  <SoftList>
                    {activity.map((event) => (
                      <SoftListRow
                        key={event.id}
                        title={event.action}
                        subtitle={(
                          <>
                            <span className="block truncate">{event.details || '—'}</span>
                            <span className="block">{event.ip_address} · {fmt.relative(event.timestamp)}</span>
                          </>
                        )}
                        trailing={<TintTag tone={severityTone(event.severity)}>{event.severity}</TintTag>}
                      />
                    ))}
                  </SoftList>
                )}
          
            </SoftSection>
          </TabsContent>

          <TabsContent value="actions">
            <SoftList>
              {allow('users.status') && (user.status === 'suspended' ? (
                <SoftListRow
                  title="Reactivate account"
                  subtitle="The account can sign in again."
                  trailing={<Button disabled={isSelf} onClick={() => open({ kind: 'reactivate' })}><RotateCcw /> Reactivate</Button>}
                />
              ) : (
                <SoftListRow
                  title="Suspend account"
                  subtitle="Signs the account out everywhere until you reactivate it."
                  trailing={<Button variant="outline" disabled={isSelf} onClick={() => open({ kind: 'suspend' })}><Ban /> Suspend</Button>}
                />
              ))}
              {allow('users.unlock') && <SoftListRow
                title="Sign-in lock"
                subtitle="Clears the lock from failed sign-in attempts and resets the count."
                trailing={<Button variant="outline" disabled={!isLocked(user) && user.failed_login_attempts === 0} onClick={() => open({ kind: 'unlock' })}><Unlock /> Clear sign-in lock</Button>}
              />}
              {allow('users.impersonate') && <SoftListRow
                title="Impersonate"
                subtitle="Get a short-lived token that acts as this user. Logged with your reason."
                trailing={<Button variant="outline" disabled={isSelf} onClick={openImpersonate}><UserCheck /> Impersonate</Button>}
              />}
            </SoftList>
            {allow('users.delete') && (
              // The danger zone is the last section, ruled in the danger colour.
              <SoftSection title="Danger zone" className="mt-7 border-[var(--lx-danger-fg)]">
                <SoftListRow
                  destructive
                  title="Delete user"
                  subtitle="Permanently deletes the account. Only an owner can do this."
                  trailing={<Button variant="destructive" disabled={isSelf} onClick={() => open({ kind: 'delete' })}><Trash2 /> Delete user</Button>}
                />
              </SoftSection>
            )}
          </TabsContent>
        </Tabs>
      ) : null}

      <ConfirmDialog
        isOpen={!!pending}
        title={dialog?.title ?? ''}
        confirmLabel={dialog?.confirm ?? 'Confirm'}
        danger={!dialog?.safe}
        stepUp={pending?.kind === 'delete' ? 'console_user_delete' : pending?.kind === 'suspend' ? 'console_user_ban' : pending?.kind === 'sign-out-everywhere' ? 'console_sessions_revoke_all' : pending?.kind === 'role' ? 'console_role_change' : undefined}
        confirmDisabled={pending?.kind === 'suspend' && !reason.trim()}
        pending={acting}
        error={actionError}
        onConfirm={runAction}
        onCancel={() => setPending(null)}
      >
        <p>{dialog?.body}</p>
        {dialog?.withReason && (
          <Field label={dialog.requiredReason ? 'Reason (shown on this page, kept in the audit log)' : 'Reason (kept in the audit log)'}>
            <Input value={reason} onChange={(e) => setReason(e.target.value)} placeholder={dialog.requiredReason ? 'Required' : 'Optional'} maxLength={500} />
          </Field>
        )}
      </ConfirmDialog>

      {user && (
        <ProfileDialog
          open={profileOpen}
          user={user}
          isSelf={isSelf}
          onClose={() => setProfileOpen(false)}
          onSaved={(u) => { setUser(u); setProfileOpen(false); setNotice('Profile saved.'); fetchUser() }}
        />
      )}

      <ConfirmDialog
        isOpen={impOpen}
        title={impResult ? (impEnded ? 'Impersonation ended' : 'Impersonation session started') : `Impersonate ${who}?`}
        confirmLabel={impResult ? (impEnded ? 'Close' : 'End session now') : 'Start session'}
        danger={!!impResult && !impEnded}
        stepUp={!impResult ? 'console_impersonation_start' : !impEnded ? 'console_impersonation_end' : undefined}
        confirmDisabled={!impResult && !impReady}
        pending={impBusy}
        error={impError}
        onConfirm={impResult ? (impEnded ? () => setImpOpen(false) : endImpersonation) : startImpersonation}
        onCancel={() => setImpOpen(false)}
      >
        {!impResult ? (
          <>
            <p>You get an access token that acts as this user. The session, your reason and everything done with the token are logged.</p>
            <Field label={`Reason (at least ${MIN_REASON} characters)`} hint={`${impReason.trim().length}/${MIN_REASON}`}>
              <Textarea rows={3} value={impReason} onChange={(e) => setImpReason(e.target.value)} />
            </Field>
            <Field label="Duration in minutes (1 to 60)">
              <Input type="number" min={1} max={60} value={impMinutes} onChange={(e) => setImpMinutes(e.target.value)} />
            </Field>
          </>
        ) : impEnded ? (
          <p>The token no longer works.</p>
        ) : (
          <>
            <p>Send this token as <code className="font-mono text-label">Authorization: Bearer …</code> to act as {impResult.target_user.email || impResult.target_user.phone || who}. It expires {fmt.datetime(impResult.expires_at)}. It's shown only now.</p>
            <CopyValue value={impResult.access_token} label="Copy token" className="max-h-36 overflow-y-auto" />
            <p className="text-label text-[var(--lx-fg-muted)]">Session <span className="font-mono">{impResult.session_id}</span>. End it here, or from Impersonation logs, when you're done.</p>
          </>
        )}
      </ConfirmDialog>
    </SoftPage>
  )
}
