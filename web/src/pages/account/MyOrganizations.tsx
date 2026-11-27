import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { Link } from 'react-router'
import { Button } from '@/components/shadcn/button'
import { Building2, ArrowLeftRight, LogOut } from 'lucide-react'
import { useAuth } from '@/lib/auth'
import { accountOrgs, fetchTenants, type AccountOrgBrief } from '@/lib/api-helpers'
import { orgsApi } from '@/lib/api/orgs'
import { EmptyState, ListSkeleton, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { KindChip, RoleChips, StatusChip, errText } from './orgShared'
import { useConfirm } from '@/components/dashboard/shared'

interface Membership {
  org: AccountOrgBrief
  kind?: string
  roles: string[]
  /** `active` through a direct or inherited membership, `inactive` when the server refuses the member list. */
  status: 'active' | 'invited' | 'suspended' | 'inactive'
  inherited: boolean
  canManage: boolean
}

const MANAGE_SCOPES = ['org:members:write', 'org:settings:write']

export function MyOrganizations() {
  const [state] = useAuth()
  const userId = state.user?.id
  const [rows, setRows] = useState<Membership[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [switching, setSwitching] = useState('')
  const [activeOrg, setActiveOrg] = useState<string | null>(null)
  const [leaving, setLeaving] = useState('')
  const { confirm, dialog } = useConfirm()

  const load = useCallback(async () => {
    try {
      const [orgs, current] = await Promise.all([
        accountOrgs.list(),
        fetchTenants().catch(() => ({ tenants: [], truncated: false, activeOrg: null })),
      ])
      setActiveOrg(current.activeOrg)
      const fromProfile = new Map(current.tenants.map((t) => [t.id, t]))
      const built = await Promise.all(orgs.map(async (org): Promise<Membership> => {
        const [members, scopes, tree] = await Promise.allSettled([
          accountOrgs.members(org.id),
          accountOrgs.scopes(org.id),
          accountOrgs.tree(org.id),
        ])
        const tenant = fromProfile.get(org.id)
        const mine = members.status === 'fulfilled' ? members.value.find((m) => m.user_id === userId) : undefined
        const mine_scopes = scopes.status === 'fulfilled' ? scopes.value.my_scopes : (tenant?.scopes ?? [])
        return {
          org,
          kind: tree.status === 'fulfilled' ? tree.value.tree.kind : tenant?.kind,
          roles: mine?.roles ?? tenant?.roles ?? [],
          status: members.status === 'fulfilled' ? (mine?.status ?? 'active') : (tenant ? 'active' : 'inactive'),
          inherited: members.status === 'fulfilled' && !mine,
          canManage: state.isAdmin || mine_scopes.some((s) => MANAGE_SCOPES.includes(s)),
        }
      }))
      setRows(built)
    } catch (err) {
      setError(errText(err))
    } finally {
      setLoading(false)
    }
  }, [userId, state.isAdmin])

  useEffect(() => { load() }, [load])

  const switchTo = async (row: Membership) => {
    setSwitching(row.org.id); setError(''); setSuccess('')
    try {
      const res = await accountOrgs.switchOrg(row.org.id)
      setActiveOrg(res.active_org?.org_id ?? row.org.id)
      setSuccess(`Switched to ${row.org.name}`)
    } catch (err) {
      setError(errText(err))
    } finally {
      setSwitching('')
    }
  }

  const leave = async (row: Membership) => {
    if (!await confirm({
      title: `Leave ${row.org.name}?`,
      description: 'You lose the roles you hold there. Your account stays. An owner or admin can invite you again.',
      confirmLabel: 'Leave',
      destructive: true,
    })) return
    setLeaving(row.org.id); setError(''); setSuccess('')
    try {
      await orgsApi.leave(row.org.id)
      setRows((list) => list.filter((r) => r.org.id !== row.org.id))
      setSuccess(`You left ${row.org.name}`)
    } catch (err) {
      setError(errText(err))
    } finally {
      setLeaving('')
    }
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Organizations" subtitle="Organizations, departments and teams you belong to" />

      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={3} /> : rows.length > 0 ? (
        <SoftSection title="Memberships" footnote="Switch changes the organization your account is acting in.">
          <Tray>
            <SoftList>
              {rows.map((row) => {
                const isCurrent = activeOrg === row.org.id
                return (
                  <SoftListRow
                    key={row.org.id}
                    leading={<Building2 />}
                    title={
                      <span className="flex min-w-0 flex-wrap items-center gap-2">
                        <span>{row.org.name}</span>
                        <KindChip kind={row.kind} />
                        <StatusChip status={row.status} />
                        {isCurrent && <TintTag tone="blue">Current</TintTag>}
                      </span>
                    }
                    subtitle={
                      <span className="flex flex-wrap items-center gap-1.5">
                        <RoleChips roles={row.roles} />
                        {row.inherited && <span>via parent organization</span>}
                      </span>
                    }
                    trailing={
                      <span className="flex shrink-0 items-center gap-2">
                        {row.canManage && (
                          <Link to={`/account/organizations/${row.org.id}`} className="px-2 text-body-sm font-semibold text-[var(--lx-accent-fg)] hover:underline">
                            Manage
                          </Link>
                        )}
                        {row.status === 'active' && !row.inherited && (
                          <Button variant="outline" size="sm" disabled={isCurrent || switching === row.org.id} onClick={() => switchTo(row)} loading={switching === row.org.id}>
                            <ArrowLeftRight /> Switch
                          </Button>
                        )}
                        {row.status !== 'inactive' && !row.inherited && (
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={leaving === row.org.id || row.roles.includes('owner')}
                            title={row.roles.includes('owner') ? 'The owner cannot leave. Transfer ownership first.' : undefined}
                            onClick={() => leave(row)}
                            className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]"
                           loading={leaving === row.org.id}>
                            <LogOut /> Leave
                          </Button>
                        )}
                      </span>
                    }
                  />
                )
              })}
            </SoftList>
          </Tray>
        </SoftSection>
      ) : error ? null : (
        <EmptyState title="You are not a member of any organization">Organizations you join appear here.</EmptyState>
      )}
      {dialog}
    </SoftPage>
  )
}
