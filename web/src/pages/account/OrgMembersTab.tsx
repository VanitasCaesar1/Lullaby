import { useState, useEffect, useCallback, type FormEvent } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Trash2, Pencil, LogOut, UserPlus, Crown } from 'lucide-react'
import { accountOrgs, type AccountOrgInvitation, type AccountOrgMember, type AccountOrgScopes } from '@/lib/api-helpers'
import { addableRoles, orgsApi } from '@/lib/api/orgs'
import { useAuth } from '@/lib/auth'
import { fmt } from '@/lib/utils'
import { adminScopesIn } from '@/lib/customRoles'
import { Card, EmptyState, ListSkeleton, SegmentedControl, SoftField, SoftList, SoftListRow, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { InviteResult, RoleChips, RolePicker, StatusChip, errText, shortId } from './orgShared'
import { useConfirm } from '@/components/dashboard/shared'
import { ConfirmDialog } from '@/components/dashboard/shared'

export function OrgMembersTab({ orgId, orgName, scopes, myUserId, onLeft, isOwner = false }: {
  orgId: string
  /** For the confirmations ("Leave Northwind Traders?"). */
  orgName?: string
  scopes: AccountOrgScopes
  myUserId?: string
  /** Called after the signed-in person has left this organization. */
  onLeft?: () => void
  /** An owner, a co-owner or a platform admin: who may give an administrative custom role (the server decides). */
  isOwner?: boolean
}) {
  const [auth] = useAuth()
  const [members, setMembers] = useState<AccountOrgMember[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [editing, setEditing] = useState<string | null>(null)
  const [draft, setDraft] = useState<string[]>([])
  const [draftCustom, setDraftCustom] = useState<string[]>([])
  // Giving or taking away a custom role that manages the organization needs a proof: the member waiting for it.
  const [proofFor, setProofFor] = useState<AccountOrgMember | null>(null)
  const [proofError, setProofError] = useState('')
  const [saving, setSaving] = useState(false)
  const [kind, setKind] = useState<'email' | 'phone'>('email')
  const [identifier, setIdentifier] = useState('')
  const [addRoles, setAddRoles] = useState<string[]>([])
  const [adding, setAdding] = useState(false)
  const [invited, setInvited] = useState<AccountOrgInvitation | null>(null)
  // The member ownership is about to move to. Every transfer, the owner's included, needs a `console_org_transfer` proof.
  const [newOwner, setNewOwner] = useState<AccountOrgMember | null>(null)
  const [transferring, setTransferring] = useState(false)
  const [transferError, setTransferError] = useState('')
  const { confirm, dialog } = useConfirm()

  const me = members.find((m) => m.user_id === myUserId)
  // The server decides; these only hide controls that would be refused.
  const iAmOwner = me?.role === 'owner'
  const canTransfer = auth.isAdmin || iAmOwner

  const load = useCallback(async () => {
    try {
      setMembers(await accountOrgs.members(orgId))
    } catch (err) {
      setError(errText(err))
    } finally {
      setLoading(false)
    }
  }, [orgId])

  useEffect(() => { load() }, [load])

  const customRoles = scopes.custom_roles ?? []
  const startEdit = (m: AccountOrgMember) => {
    setEditing(m.user_id); setDraft(m.roles); setDraftCustom((m.custom_roles ?? []).map((r) => r.id)); setError(''); setSuccess('')
  }

  /** Whether the change gives or takes away a custom role that holds an administrative scope. */
  const changesAdministrativeRole = (m: AccountOrgMember) => {
    const had = (m.custom_roles ?? []).map((r) => r.id)
    const changed = [...draftCustom.filter((id) => !had.includes(id)), ...had.filter((id) => !draftCustom.includes(id))]
    return changed.some((id) => adminScopesIn(customRoles.find((r) => r.id === id)?.scopes ?? []).length > 0)
  }

  const save = async (m: AccountOrgMember, proof?: string) => {
    if (draft.length === 0 && draftCustom.length === 0) { setError('Choose at least one role'); return }
    if (proof === undefined && changesAdministrativeRole(m)) { setProofError(''); setProofFor(m); return }
    setSaving(true); setError('')
    try {
      await accountOrgs.setMemberRoles(orgId, m.user_id, draft, draftCustom, proof)
      setEditing(null)
      setProofFor(null)
      setSuccess('Roles updated')
      await load()
    } catch (err) {
      if (proof !== undefined) setProofError(errText(err)); else setError(errText(err))
    } finally {
      setSaving(false)
    }
  }

  const remove = async (m: AccountOrgMember) => {
    if (!await confirm({ title: 'Remove this member from the organization?', description: 'They lose the roles they hold here.', confirmLabel: 'Remove', destructive: true })) return
    setError(''); setSuccess('')
    try {
      await accountOrgs.removeMember(orgId, m.user_id)
      setMembers((list) => list.filter((x) => x.user_id !== m.user_id))
      setSuccess('Member removed')
    } catch (err) {
      setError(errText(err))
    }
  }

  const leave = async () => {
    if (!await confirm({
      title: orgName ? `Leave ${orgName}?` : 'Leave this organization?',
      description: 'You lose the roles you hold here. Your account stays. An owner or admin can invite you again.',
      confirmLabel: 'Leave',
      destructive: true,
    })) return
    setError(''); setSuccess('')
    try {
      await orgsApi.leave(orgId)
      setSuccess('You left the organization')
      setMembers((list) => list.filter((x) => x.user_id !== myUserId))
      onLeft?.()
    } catch (err) {
      setError(errText(err))
    }
  }

  const memberName = (m: AccountOrgMember) => m.name || m.email || m.email_masked || shortId(m.user_id)

  const makeOwner = (m: AccountOrgMember) => { setError(''); setSuccess(''); setTransferError(''); setNewOwner(m) }

  const transfer = async (proof?: string) => {
    if (!newOwner) return
    setTransferring(true); setTransferError('')
    try {
      await orgsApi.transferOwnership(orgId, newOwner.user_id, proof)
      setNewOwner(null)
      setEditing(null)
      setSuccess('Ownership transferred')
      await load()
    } catch (err) {
      setTransferError(errText(err))
    } finally {
      setTransferring(false)
    }
  }

  const add = async (e: FormEvent) => {
    e.preventDefault()
    const value = identifier.trim()
    if (!value) { setError(kind === 'email' ? 'Enter an email address' : 'Enter a phone number'); return }
    if (kind === 'phone' && !/^\+[\d\s()-]{8,20}$/.test(value)) { setError('Enter the phone number with country code, e.g. +14155550123'); return }
    if (!auth.isAdmin && addRoles.length === 0) { setError('Choose at least one role'); return }
    setAdding(true); setError(''); setSuccess(''); setInvited(null)
    try {
      const body = kind === 'email' ? { email: value, roles: addRoles } : { phone: value, roles: addRoles }
      const res = await orgsApi.addMember(orgId, body)
      if (res.result === 'added') setSuccess('Member added')
      else if (res.invitation) setInvited(res.invitation)
      // An invitation the server does not show (an add by account id): it never says whether the account exists.
      else setSuccess('Invitation sent if the account can receive one. They join when they accept it.')
      setIdentifier(''); setAddRoles([])
      await load()
    } catch (err) {
      setError(errText(err))
    } finally {
      setAdding(false)
    }
  }

  const idLabel = kind === 'email' ? 'Email address' : 'Phone number'

  return (
    <div className="flex flex-col gap-7">
      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />
      {invited && <InviteResult invitation={invited} />}

      <SoftSection
        title="Add a member"
        footnote={auth.isAdmin
          ? 'As a platform administrator signed in with your second factor, the account is added straight away and roles are optional. Otherwise they get an invitation and join when they accept it. Ownership moves only with Make owner.'
          : 'They get an invitation and join when they accept it, whether or not they already have an account. Ownership moves only with Make owner.'}
      >
        <Tray>
          <Card className="p-5">
            <form onSubmit={add} className="flex flex-col gap-4">
              <SegmentedControl
                label="Add by"
                value={kind}
                onChange={(k) => { setKind(k); setIdentifier('') }}
                items={[{ value: 'email', label: 'Email' }, { value: 'phone', label: 'Phone' }]}
                className="self-start"
              />
              <SoftField label={idLabel} htmlFor="add-member-identifier">
                <Input
                  id="add-member-identifier"
                  type={kind === 'email' ? 'email' : 'tel'}
                  placeholder={kind === 'email' ? 'name@example.com' : '+14155550123'}
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                />
              </SoftField>
              <SoftField label="Roles">
                <RolePicker roles={addableRoles(scopes.roles)} value={addRoles} onChange={setAddRoles} disabled={adding} />
              </SoftField>
              <div className="flex justify-end">
                <Button type="submit" disabled={adding} loading={adding}>
                  <UserPlus /> {auth.isAdmin ? 'Add member' : 'Send invitation'}
                </Button>
              </div>
            </form>
          </Card>
        </Tray>
      </SoftSection>

      {loading ? <ListSkeleton rows={3} /> : members.length === 0 ? (
        <EmptyState title="No members yet">People who join this organization appear here.</EmptyState>
      ) : (
        <SoftSection title="Members" footnote="The owner cannot be removed or leave until ownership moves to another member. Roles decide what a member can manage here.">
          <Tray>
            <SoftList>
              {members.map((m) => {
                const isEditing = editing === m.user_id
                const isSelf = m.user_id === myUserId
                const contact = [m.email ?? m.email_masked, m.phone ?? m.phone_masked].filter(Boolean).join(' · ')
                return (
                  <div key={m.id}>
                    <SoftListRow
                      title={
                        <span className="flex min-w-0 flex-wrap items-center gap-2">
                          {m.name
                            ? <span title={m.user_id}>{m.name}</span>
                            : <span className="font-mono" title={m.user_id}>{shortId(m.user_id)}</span>}
                          {isSelf && <TintTag tone="blue">You</TintTag>}
                          {m.role === 'owner' && <TintTag tone="warning">Owner</TintTag>}
                          <StatusChip status={m.status} />
                          {m.has_sso_identity && <TintTag>SSO</TintTag>}
                        </span>
                      }
                      subtitle={
                        <span className="flex flex-col gap-1.5">
                          {contact && <span className="break-all font-mono">{contact}</span>}
                          <span className="flex flex-wrap items-center gap-1.5">
                            <RoleChips roles={m.roles} />
                            {(m.custom_roles ?? []).map((r) => <TintTag key={r.id} tone="blue">{r.display_name}</TintTag>)}
                            <span>Joined {fmt.date(m.joined_at)}</span>
                          </span>
                        </span>
                      }
                      trailing={!isEditing ? (
                        <span className="flex shrink-0 items-center gap-1">
                          <Button variant="outline" size="sm" onClick={() => startEdit(m)}>
                            <Pencil /> Edit roles
                          </Button>
                          {isSelf ? (
                            <Button variant="ghost" size="sm" disabled={m.role === 'owner'} onClick={leave} title={m.role === 'owner' ? 'Transfer ownership before leaving' : undefined} className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]">
                              <LogOut /> Leave
                            </Button>
                          ) : (
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              disabled={m.role === 'owner'}
                              onClick={() => remove(m)}
                              aria-label="Remove member"
                              className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]"
                            >
                              <Trash2 />
                            </Button>
                          )}
                        </span>
                      ) : <span />}
                    />
                    {isEditing && (
                      <div className="flex flex-col gap-3 pb-3">
                        <RolePicker
                          roles={scopes.roles}
                          value={draft}
                          onChange={setDraft}
                          disabled={saving}
                          customRoles={customRoles}
                          customValue={draftCustom}
                          onCustomChange={setDraftCustom}
                        />
                        <div className="flex items-center gap-2">
                          <Button onClick={() => save(m)} disabled={saving} loading={saving}>Save roles</Button>
                          <Button variant="ghost" onClick={() => setEditing(null)}>Cancel</Button>
                          {canTransfer && m.role !== 'owner' && m.status === 'active' && (
                            <Button variant="outline" onClick={() => makeOwner(m)} className="ms-auto"><Crown /> Make owner</Button>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                )
              })}
            </SoftList>
          </Tray>
        </SoftSection>
      )}
      {dialog}
      <ConfirmDialog
        isOpen={!!proofFor}
        title="Change a role that manages the organization?"
        confirmLabel="Save roles"
        danger={false}
        stepUp="console_org_role_change"
        pending={saving}
        error={isOwner ? proofError : 'Only an owner of the organization can give or take away a role with these permissions.'}
        confirmDisabled={!isOwner}
        onConfirm={(proof) => { if (proofFor) void save(proofFor, proof) }}
        onCancel={() => setProofFor(null)}
      >
        <p>One of the roles you changed can manage the organization. Confirm it is you to save.</p>
      </ConfirmDialog>
      <ConfirmDialog
        isOpen={!!newOwner}
        title={newOwner ? `Make ${memberName(newOwner)} the owner?` : 'Transfer ownership?'}
        confirmLabel="Transfer ownership"
        stepUp="console_org_transfer"
        pending={transferring}
        error={transferError}
        onConfirm={transfer}
        onCancel={() => setNewOwner(null)}
      >
        <p>They become the owner of the organization. The current owner stays on as an admin and can leave afterwards.</p>
      </ConfirmDialog>
    </div>
  )
}
