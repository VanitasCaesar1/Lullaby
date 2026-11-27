import { useState, useEffect, useCallback, type FormEvent } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Textarea } from '@/components/shadcn/textarea'
import { Mail, Phone, Trash2, Send, RotateCw, Copy } from 'lucide-react'
import { accountOrgs, type AccountOrgInvitation, type AccountOrgScopes } from '@/lib/api-helpers'
import { addableRoles, orgsApi, type BulkInvitationsResponse } from '@/lib/api/orgs'
import { fmt } from '@/lib/utils'
import { ChoiceSelect } from '@/components/dashboard/shared'
import { Card, EmptyState, ListSkeleton, Notice, SegmentedControl, SoftField, SoftList, SoftListRow, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { EXPIRY_OPTIONS, InviteResult, RoleChips, RolePicker, errText } from './orgShared'
import { useConfirm } from '@/components/dashboard/shared'

type Mode = 'email' | 'phone' | 'bulk'

const BULK_LABEL: Record<string, string> = {
  created: 'Invited',
  already_pending: 'Already invited',
  invalid: 'Not valid',
  rate_limited: 'Limit reached',
}

/** Splits pasted text on commas, semicolons, spaces and new lines. */
function splitIdentifiers(text: string): string[] {
  return text.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)
}

export function OrgInvitationsTab({ orgId, scopes }: { orgId: string; scopes: AccountOrgScopes }) {
  const [invites, setInvites] = useState<AccountOrgInvitation[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [mode, setMode] = useState<Mode>('email')
  const [identifier, setIdentifier] = useState('')
  const [bulkText, setBulkText] = useState('')
  const [roles, setRoles] = useState<string[]>([])
  const [hours, setHours] = useState('168')
  const [sending, setSending] = useState(false)
  const [resending, setResending] = useState('')
  // The create and resend responses are the only place an accept link exists; it is shown once.
  const [created, setCreated] = useState<AccountOrgInvitation | null>(null)
  const [bulk, setBulk] = useState<BulkInvitationsResponse | null>(null)
  const { confirm, dialog } = useConfirm()

  const load = useCallback(async () => {
    try {
      const all = await accountOrgs.invitations(orgId)
      setInvites(all.filter((i) => i.status === 'pending' || i.status === 'expired'))
    } catch (err) {
      setError(errText(err))
    } finally {
      setLoading(false)
    }
  }, [orgId])

  useEffect(() => { load() }, [load])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (roles.length === 0) { setError('Choose at least one role'); return }
    const expires = Number(hours)
    setError(''); setSuccess(''); setCreated(null); setBulk(null)

    if (mode === 'bulk') {
      const list = splitIdentifiers(bulkText)
      if (list.length === 0) { setError('Enter at least one email address or phone number'); return }
      if (list.length > 20) { setError('Send up to 20 at a time'); return }
      setSending(true)
      try {
        const res = await orgsApi.bulkInvite(orgId, { identifiers: list, roles, expires_in_hours: expires })
        setBulk(res)
        if (res.failed === 0) setBulkText('')
        await load()
      } catch (err) {
        setError(errText(err))
      } finally {
        setSending(false)
      }
      return
    }

    const value = identifier.trim()
    if (!value) { setError(mode === 'email' ? 'Enter an email address' : 'Enter a phone number'); return }
    if (mode === 'phone' && !/^\+[\d\s()-]{8,20}$/.test(value)) { setError('Enter the phone number with country code, e.g. +14155550123'); return }
    setSending(true)
    try {
      const inv = await orgsApi.invite(orgId, { identifier: value, kind: mode, roles, expires_in_hours: expires })
      setCreated(inv)
      setIdentifier('')
      setRoles([])
      await load()
    } catch (err) {
      setError(errText(err))
    } finally {
      setSending(false)
    }
  }

  const resend = async (inv: AccountOrgInvitation) => {
    setResending(inv.id); setError(''); setSuccess(''); setCreated(null); setBulk(null)
    try {
      const again = await orgsApi.resendInvitation(orgId, inv.id, Number(hours))
      setCreated(again)
      await load()
    } catch (err) {
      setError(errText(err))
    } finally {
      setResending('')
    }
  }

  const revoke = async (inv: AccountOrgInvitation) => {
    if (!await confirm({ title: 'Revoke this invitation?', description: 'The link stops working.', confirmLabel: 'Revoke', destructive: true })) return
    setError(''); setSuccess('')
    try {
      await accountOrgs.revokeInvitation(orgId, inv.id)
      setInvites((list) => list.filter((i) => i.id !== inv.id))
      setSuccess('Invitation revoked')
    } catch (err) {
      setError(errText(err))
    }
  }

  const idLabel = mode === 'email' ? 'Email address' : 'Phone number'
  const days = EXPIRY_OPTIONS.find((o) => o.id === hours)?.label ?? `${hours} hours`

  if (loading) return <ListSkeleton rows={3} />

  return (
    <div className="flex flex-col gap-7">
      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />

      <SoftSection title="Invite someone" footnote={`They join with the roles you choose. The link works for ${days} and only for the invited address. Up to 20 invitations an hour for this organization.`}>
        <Tray>
          <Card className="p-5">
            <form onSubmit={submit} className="flex flex-col gap-4">
              <SegmentedControl
                label="Invite by"
                value={mode}
                onChange={(m) => { setMode(m); setIdentifier('') }}
                items={[{ value: 'email', label: 'Email' }, { value: 'phone', label: 'Phone' }, { value: 'bulk', label: 'Several at once' }]}
                className="self-start"
              />
              {mode === 'bulk' ? (
                <SoftField label="Emails or phone numbers" htmlFor="invite-bulk" help="One per line, or separated by commas. Up to 20. Phone numbers start with the country code.">
                  <Textarea
                    id="invite-bulk"
                    rows={5}
                    placeholder={'alex@example.com\nsam@example.com\n+14155550123'}
                    value={bulkText}
                    onChange={(e) => setBulkText(e.target.value)}
                  />
                </SoftField>
              ) : (
                <SoftField label={idLabel} htmlFor="invite-identifier">
                  <Input
                    id="invite-identifier"
                    aria-label={idLabel}
                    type={mode === 'email' ? 'email' : 'tel'}
                    placeholder={mode === 'email' ? 'name@example.com' : '+14155550123'}
                    value={identifier}
                    onChange={(e) => setIdentifier(e.target.value)}
                  />
                </SoftField>
              )}
              <SoftField label="Roles">
                <RolePicker roles={addableRoles(scopes.roles)} value={roles} onChange={setRoles} disabled={sending} />
              </SoftField>
              <SoftField label="Link valid for" htmlFor="invite-expiry">
                <ChoiceSelect id="invite-expiry" label="Link valid for" className="w-40" value={hours} onChange={setHours} options={EXPIRY_OPTIONS} />
              </SoftField>
              <div className="flex justify-end">
                <Button type="submit" disabled={sending} loading={sending}>
                  {mode === 'email' ? <Mail /> : <Send />} {mode === 'bulk' ? 'Send invitations' : 'Send invitation'}
                </Button>
              </div>
            </form>
          </Card>
        </Tray>
      </SoftSection>

      {created && <InviteResult invitation={created} />}

      {bulk && (
        <SoftSection
          title="Results"
          footnote={bulk.results.some((r) => r.invitation?.token) ? 'Links are shown only now. Copy the ones that were not emailed.' : undefined}
        >
          <Notice tone={bulk.failed === 0 ? 'positive' : 'warning'}>
            {bulk.created} invited{bulk.failed > 0 ? `, ${bulk.failed} not sent` : ''}.
          </Notice>
          <Tray>
            <SoftList>
              {bulk.results.map((r) => (
                <SoftListRow
                  key={`${r.kind}-${r.identifier}`}
                  leading={r.kind === 'email' ? <Mail /> : <Phone />}
                  title={<span className="truncate">{r.identifier}</span>}
                  subtitle={r.invitation?.token && r.invitation.delivery !== 'sent'
                    ? <span className="break-all font-mono">{`${window.location.origin}/invite/${r.invitation.token}`}</span>
                    : undefined}
                  trailing={
                    <span className="flex shrink-0 items-center gap-1">
                      <TintTag tone={r.status === 'created' ? 'positive' : r.status === 'already_pending' ? 'neutral' : 'warning'}>{BULK_LABEL[r.status] ?? r.status}</TintTag>
                      {r.invitation?.token && r.invitation.delivery !== 'sent' && (
                        <Button variant="ghost" size="icon-sm" aria-label={`Copy link for ${r.identifier}`} onClick={() => navigator.clipboard.writeText(`${window.location.origin}/invite/${r.invitation?.token}`)}>
                          <Copy />
                        </Button>
                      )}
                    </span>
                  }
                />
              ))}
            </SoftList>
          </Tray>
        </SoftSection>
      )}

      <SoftSection title="Pending invitations" footnote="Send again gives the invitation a new link and a new expiry, using the length chosen above. The old link stops working.">
        {invites.length === 0 ? (
          <EmptyState title="No pending invitations">Invitations you send wait here until they are accepted.</EmptyState>
        ) : (
          <Tray>
            <SoftList>
              {invites.map((inv) => (
                <SoftListRow
                  key={inv.id}
                  leading={inv.kind === 'email' ? <Mail /> : <Phone />}
                  title={
                    <span className="flex min-w-0 items-center gap-2">
                      <span className="truncate">{inv.identifier}</span>
                      <TintTag>{inv.kind === 'email' ? 'Email' : 'Phone'}</TintTag>
                      {inv.status === 'expired' && <TintTag tone="warning">Expired</TintTag>}
                    </span>
                  }
                  subtitle={
                    <span className="flex flex-wrap items-center gap-1.5">
                      <RoleChips roles={inv.roles} />
                      <span>Sent {fmt.date(inv.created_at)} · {inv.status === 'expired' ? 'Expired' : 'Expires'} {fmt.date(inv.expires_at)}</span>
                    </span>
                  }
                  trailing={
                    <span className="flex shrink-0 items-center gap-1">
                      <Button variant="outline" size="sm" disabled={resending === inv.id} onClick={() => resend(inv)} loading={resending === inv.id}>
                        <RotateCw /> Send again
                      </Button>
                      {inv.status === 'pending' && (
                        <Button variant="ghost" size="icon-sm" onClick={() => revoke(inv)} aria-label="Revoke invitation" className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]">
                          <Trash2 />
                        </Button>
                      )}
                    </span>
                  }
                />
              ))}
            </SoftList>
          </Tray>
        )}
      </SoftSection>
      {dialog}
    </div>
  )
}
