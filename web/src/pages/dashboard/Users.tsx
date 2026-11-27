import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { useNavigate } from 'react-router'
import { adminApi, MAX_BULK_STATUS_USERS, type AdminUser, type BulkStatusResponse, type PaginatedUsers } from '@/lib/api'
import { usersApi } from '@/lib/api/users'
import { Button } from '@/components/shadcn/button'
import { Checkbox } from '@/components/shadcn/checkbox'
import { Input } from '@/components/shadcn/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { EmptyState, Notice, SoftPage, SoftPageHeader, StatusDot, TextAction, TintTag } from '@/components/soft/soft-kit'
import { describeError } from '@/lib/errors'
import { ChoiceSelect, ConfirmDialog, Field, ListSkeleton, Pager, SearchField } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'
import { useAuth } from '@/lib/auth'
import { can, consoleRoleLabel, ROLE_CHOICES } from '@/lib/consoleRoles'
import { useConsoleCapabilities } from '@/lib/useConsoleCapabilities'
import { CreateUserDialog, deliveryText } from './user-parts/CreateUserDialog'
import { Ban, Trash2, Eye, Unlock, RotateCcw, Plus, Download } from 'lucide-react'

const PAGE_SIZE = 20

const SORTS = [
  { id: '-created_at', label: 'Newest first' },
  { id: 'created_at', label: 'Oldest first' },
  { id: '-last_login_at', label: 'Recent sign-in' },
  { id: 'email', label: 'Email A to Z' },
]

type PendingAction =
  | { kind: 'suspend' | 'reactivate' | 'unlock' | 'delete'; user: AdminUser }
  | { kind: 'bulk-suspend'; ids: string[] }
  | { kind: 'bulk-reactivate'; ids: string[] }

/** Why one account of a bulk change was left as it was (`error` in POST /admin/users/bulk-status). */
const BULK_ERROR_TEXT: Record<string, string> = {
  not_found: 'No such account.',
  own_account: 'Your own account. Change it from your account pages.',
  super_admin_required: 'A console team member. Only an owner can change another console team member.',
  account_erased: 'The account was erased.',
  last_owner: 'The last active owner of the console. Make someone else an owner first.',
  internal_error: 'The server could not change it. Try again.',
}

/** A finished bulk change: the counts and, per account it did not change, who and why. */
interface BulkOutcome {
  status: BulkStatusResponse['status']
  updated: number
  failures: { id: string; label: string; reason: string }[]
}

const isLocked = (u: AdminUser) => !!u.locked_until && new Date(u.locked_until).getTime() > Date.now()

export default function Users() {
  const navigate = useNavigate()
  const [{ user: me }] = useAuth()
  // What this console role may do comes from the server's route table; the server still refuses the rest.
  const capabilities = useConsoleCapabilities()
  const allow = (capability: string) => can(me?.role, capability, capabilities)
  const canStatus = allow('users.status')
  const [search, setSearch] = useState('')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(1)
  const [statusFilter, setStatusFilter] = useState('')
  const [roleFilter, setRoleFilter] = useState('')
  const [mfaFilter, setMfaFilter] = useState('')
  const [sort, setSort] = useState('-created_at')
  const [selected, setSelected] = useState<Set<string>>(new Set<string>())
  const [data, setData] = useState<PaginatedUsers | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [pending, setPending] = useState<PendingAction | null>(null)
  const [reason, setReason] = useState('')
  const [acting, setActing] = useState(false)
  const [actionError, setActionError] = useState('')
  const [notice, setNotice] = useState('')
  const [bulkOutcome, setBulkOutcome] = useState<BulkOutcome | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)

  // Search on the server, a moment after typing stops.
  useEffect(() => {
    const t = setTimeout(() => { setQuery(search.trim()); setPage(1) }, 300)
    return () => clearTimeout(t)
  }, [search])

  const fetchUsers = useCallback(() => {
    setLoading(true)
    adminApi.users({
      limit: PAGE_SIZE,
      offset: (page - 1) * PAGE_SIZE,
      q: query,
      status: statusFilter,
      role: roleFilter,
      mfa: mfaFilter,
      sort,
    })
      .then((d) => { setData(d); setLoadError('') })
      .catch((err) => setLoadError(err?.message || 'Could not load users.'))
      .finally(() => setLoading(false))
  }, [page, query, statusFilter, roleFilter, mfaFilter, sort])

  useEffect(() => { fetchUsers() }, [fetchUsers])
  useEffect(() => { setSelected(new Set<string>()) }, [page, query, statusFilter, roleFilter, mfaFilter, sort])

  const openAction = (a: PendingAction) => { setPending(a); setReason(''); setActionError(''); setBulkOutcome(null) }

  const exportCsv = async (proof?: string) => {
    setExporting(true); setLoadError('')
    try {
      const name = await usersApi.exportCsv({ q: query, status: statusFilter, role: roleFilter, mfa: mfaFilter }, proof)
      setExportOpen(false)
      setNotice(`Exported ${hasFilters || query ? 'the filtered users' : 'every user'} to ${name}.`)
    } catch (err: any) {
      setLoadError(err?.message || 'Could not export the users.')
    } finally {
      setExporting(false)
    }
  }

  const runAction = async (proof?: string) => {
    if (!pending) return
    if ((pending.kind === 'bulk-suspend' || pending.kind === 'suspend') && !reason.trim()) {
      setActionError('Give a reason. It is shown on the user page and kept in the audit log.')
      return
    }
    setActing(true); setActionError('')
    try {
      if (pending.kind === 'bulk-suspend' || pending.kind === 'bulk-reactivate') {
        // One request and one proof for the whole selection; the answer says, per account, what happened.
        const status = pending.kind === 'bulk-suspend' ? 'suspended' : 'active'
        const res = await adminApi.bulkStatus(pending.ids, status, reason, status === 'suspended' ? proof : undefined)
        const labelOf = (id: string) => {
          const u = users.find((x) => x.id === id)
          return u ? u.name || u.email || u.phone || id : id
        }
        setSelected(new Set<string>())
        setNotice('')
        setBulkOutcome({
          status: res.status,
          updated: res.updated,
          failures: res.results
            .filter((r) => r.outcome === 'failed')
            .map((r) => ({ id: r.user_id, label: labelOf(r.user_id), reason: BULK_ERROR_TEXT[r.error ?? ''] ?? 'Not changed.' })),
        })
      } else {
        const u = pending.user
        if (pending.kind === 'suspend') await adminApi.updateStatus(u.id, 'suspended', reason, proof)
        if (pending.kind === 'reactivate') await adminApi.updateStatus(u.id, 'active', reason)
        if (pending.kind === 'unlock') await adminApi.unlockUser(u.id)
        if (pending.kind === 'delete') await adminApi.deleteUser(u.id, proof)
        setBulkOutcome(null)
        setNotice({ suspend: 'User suspended.', reactivate: 'User reactivated.', unlock: 'Sign-in lock cleared.', delete: 'User deleted.' }[pending.kind])
      }
      setPending(null)
      fetchUsers()
    } catch (err: any) {
      // The server says which rule refused it (your own account, another administrator, an erased account).
      setActionError(describeError(err, 'The action failed.'))
    } finally {
      setActing(false)
    }
  }

  const toggleSelect = (id: string) => {
    setSelected(prev => {
      const next = new Set<string>(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const users = data?.users ?? []
  const toggleSelectAll = () => {
    if (selected.size === users.length) setSelected(new Set<string>())
    else setSelected(new Set<string>(users.map(u => u.id)))
  }

  const clearFilters = () => { setStatusFilter(''); setRoleFilter(''); setMfaFilter(''); setPage(1) }
  const hasFilters = !!(statusFilter || roleFilter || mfaFilter)
  const total = data?.total ?? 0

  const dialog = pending && (() => {
    if (pending.kind === 'bulk-suspend') {
      return { title: `Suspend ${pending.ids.length} ${pending.ids.length === 1 ? 'user' : 'users'}?`, confirm: 'Suspend', body: 'They are signed out everywhere and cannot sign in until reactivated. Your own account and other administrators (unless you are a super admin) are left as they are.', withReason: true }
    }
    if (pending.kind === 'bulk-reactivate') {
      return { title: `Reactivate ${pending.ids.length} ${pending.ids.length === 1 ? 'user' : 'users'}?`, confirm: 'Reactivate', body: 'They can sign in again. Accounts that are not suspended stay as they are.', withReason: true, safe: true }
    }
    const who = pending.user.email || pending.user.phone || pending.user.id
    switch (pending.kind) {
      case 'suspend': return { title: `Suspend ${who}?`, confirm: 'Suspend', body: 'The account is signed out everywhere and cannot sign in until you reactivate it.', withReason: true }
      case 'reactivate': return { title: `Reactivate ${who}?`, confirm: 'Reactivate', body: 'The account can sign in again.', withReason: true, safe: true }
      case 'unlock': return { title: `Clear the sign-in lock on ${who}?`, confirm: 'Clear lock', body: 'The lock from failed sign-in attempts is removed and the attempt count reset. The account status does not change.', safe: true }
      case 'delete': return { title: `Delete ${who}?`, confirm: 'Delete user', body: 'This permanently deletes the account. It cannot be undone. Only an owner can do this.' }
    }
  })()

  const allOnPage = users.length > 0 && selected.size === users.length

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Users"
        subtitle="Search, filter, suspend or open an account for its sessions and activity."
        actions={(
          <>
            {allow('users.export') && <Button variant="outline" disabled={exporting} onClick={() => setExportOpen(true)}><Download /> {exporting ? 'Exporting' : 'Export CSV'}</Button>}
            {allow('users.contact') && <Button onClick={() => setCreateOpen(true)}><Plus /> Create user</Button>}
          </>
        )}
      />

      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <SearchField label="Search users" placeholder="Search by email, name or phone" value={search} onChange={setSearch} />
          <ChoiceSelect label="Status filter" value={statusFilter} onChange={(v) => { setStatusFilter(v); setPage(1) }} className="w-36" options={[
            { id: '', label: 'Any status' }, { id: 'active', label: 'Active' }, { id: 'suspended', label: 'Suspended' },
          ]} />
          <ChoiceSelect label="Role filter" value={roleFilter} onChange={(v) => { setRoleFilter(v); setPage(1) }} className="w-36" options={[
            { id: '', label: 'Any role' }, ...ROLE_CHOICES.map((id) => ({ id, label: consoleRoleLabel(id) })),
          ]} />
          <ChoiceSelect label="Two-step filter" value={mfaFilter} onChange={(v) => { setMfaFilter(v); setPage(1) }} className="w-40" options={[
            { id: '', label: 'Any two-step' }, { id: 'enabled', label: 'Two-step on' }, { id: 'disabled', label: 'Two-step off' },
          ]} />
          <ChoiceSelect label="Sort users" value={sort} onChange={(v) => { setSort(v); setPage(1) }} className="w-40" options={SORTS.map((s) => ({ id: s.id, label: s.label }))} />
          {hasFilters && <TextAction onClick={clearFilters}>Clear filters</TextAction>}
          {selected.size > 0 && (
            <div className="ml-auto flex items-center gap-2">
              <Button
                variant="outline"
                disabled={selected.size > MAX_BULK_STATUS_USERS}
                onClick={() => openAction({ kind: 'bulk-reactivate', ids: [...selected] })}
              >
                <RotateCcw /> Reactivate ({selected.size})
              </Button>
              <Button
                variant="destructive"
                disabled={selected.size > MAX_BULK_STATUS_USERS}
                title={selected.size > MAX_BULK_STATUS_USERS ? `At most ${MAX_BULK_STATUS_USERS} users at a time.` : undefined}
                onClick={() => openAction({ kind: 'bulk-suspend', ids: [...selected] })}
              >
                <Ban /> Suspend ({selected.size})
              </Button>
            </div>
          )}
        </div>
      </div>

      {notice && <Notice tone="positive">{notice}</Notice>}
      {bulkOutcome && (
        <Notice tone={bulkOutcome.failures.length === 0 ? 'positive' : bulkOutcome.updated === 0 ? 'error' : 'warning'}>
          <span className="flex flex-col gap-1.5">
            <span>
              {bulkOutcome.status === 'suspended' ? 'Suspended' : 'Reactivated'} {bulkOutcome.updated} {bulkOutcome.updated === 1 ? 'user' : 'users'}
              {bulkOutcome.failures.length > 0 ? `; ${bulkOutcome.failures.length} left as ${bulkOutcome.failures.length === 1 ? 'it was' : 'they were'}:` : '.'}
            </span>
            {bulkOutcome.failures.length > 0 && (
              <ul className="m-0 flex list-none flex-col gap-1 p-0" aria-label="Accounts not changed">
                {bulkOutcome.failures.map((f) => (
                  <li key={f.id} className="text-body-sm leading-5">
                    <span className="font-medium text-[var(--lx-fg)]">{f.label}</span>
                    <span className="text-[var(--lx-fg-muted)]"> · {f.reason}</span>
                  </li>
                ))}
              </ul>
            )}
          </span>
        </Notice>
      )}
      <ErrorMessage error={loadError} />

      {loading && !data ? (
        <ListSkeleton rows={8} label="Loading users" />
      ) : users.length === 0 ? (
        <EmptyState title={query || hasFilters ? 'No users match' : 'No users yet'}>
          {query || hasFilters ? 'Try a different search, or clear the filters.' : 'Accounts appear here when people sign up.'}
        </EmptyState>
      ) : (
        <div className="flex flex-col gap-3">
          <Table className={loading ? 'opacity-60' : undefined}>
            <TableHeader>
              <TableRow>
                {canStatus && <TableHead className="w-10">
                  <Checkbox
                    checked={allOnPage}
                    indeterminate={selected.size > 0 && !allOnPage}
                    onCheckedChange={toggleSelectAll}
                    aria-label="Select all on this page"
                  />
                </TableHead>}
                <TableHead>User</TableHead>
                <TableHead className="hidden xl:table-cell">Role</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="hidden 2xl:table-cell">Two-step</TableHead>
                <TableHead className="hidden lg:table-cell">Last sign-in</TableHead>
                <TableHead className="hidden 2xl:table-cell">Joined</TableHead>
                <TableHead><span className="sr-only">Actions</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {users.map((user) => {
                const label = user.name || user.email || user.phone || user.id
                const locked = isLocked(user)
                return (
                  <TableRow key={user.id} data-state={selected.has(user.id) ? 'selected' : undefined}>
                    {canStatus && <TableCell>
                      <Checkbox checked={selected.has(user.id)} onCheckedChange={() => toggleSelect(user.id)} aria-label={`Select ${label}`} />
                    </TableCell>}
                    <TableCell>
                      <div className="flex items-center gap-3">
                        <span aria-hidden className="hidden size-9 shrink-0 place-items-center rounded-full bg-[var(--lx-info-soft)] text-label font-semibold text-[var(--lx-accent-fg)] lg:grid">
                          {label[0]?.toUpperCase()}
                        </span>
                        <div className="min-w-0 max-w-[11rem] lg:max-w-[13rem] xl:max-w-[16rem] 2xl:max-w-[22rem]">
                          <p className="m-0 flex items-center gap-1.5 text-body font-medium leading-5"><span className="truncate" title={user.name || undefined}>{user.name || '—'}</span>{user.role !== 'user' && <TintTag tone="blue" className="xl:hidden">{consoleRoleLabel(user.role)}</TintTag>}</p>
                          <p className="m-0 truncate text-label leading-5 text-[var(--lx-fg-muted)]" title={[user.email, user.phone].filter(Boolean).join(' · ')}>{[user.email, user.phone].filter(Boolean).join(' · ')}</p>
                        </div>
                      </div>
                    </TableCell>
                    <TableCell className="hidden xl:table-cell"><TintTag tone={user.role === 'user' ? 'neutral' : 'blue'}>{consoleRoleLabel(user.role)}</TintTag></TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <StatusDot tone={user.status === 'active' ? 'positive' : user.status === 'suspended' ? 'error' : 'warning'} label={user.status} />
                        {locked && <TintTag tone="warning">locked</TintTag>}
                      </div>
                    </TableCell>
                    <TableCell className="hidden 2xl:table-cell"><StatusDot tone={user.mfa_enabled ? 'positive' : 'neutral'} label={user.mfa_enabled ? 'On' : 'Off'} /></TableCell>
                    <TableCell className="hidden text-body-sm text-[var(--lx-fg-muted)] lg:table-cell">{user.last_login ? fmt.relative(user.last_login) : 'Never'}</TableCell>
                    <TableCell className="hidden text-body-sm text-[var(--lx-fg-muted)] 2xl:table-cell">{fmt.date(user.created_at)}</TableCell>
                    <TableCell>
                      <div className="flex items-center justify-end gap-0.5">
                        <Button variant="ghost" size="icon-xs" onClick={() => navigate(`/dashboard/users/${user.id}`)} aria-label={`View ${label}`} title="View"><Eye /></Button>
                        {locked && allow('users.unlock') && (
                          <Button variant="ghost" size="icon-xs" onClick={() => openAction({ kind: 'unlock', user })} aria-label={`Clear sign-in lock on ${label}`} title="Clear sign-in lock"><Unlock /></Button>
                        )}
                        {canStatus && (user.status === 'suspended' ? (
                          <Button variant="ghost" size="icon-xs" onClick={() => openAction({ kind: 'reactivate', user })} aria-label={`Reactivate ${label}`} title="Reactivate"><RotateCcw /></Button>
                        ) : (
                          <Button variant="ghost" size="icon-xs" onClick={() => openAction({ kind: 'suspend', user })} aria-label={`Suspend ${label}`} title="Suspend"><Ban /></Button>
                        ))}
                        {allow('users.delete') && <Button variant="ghost" size="icon-xs" onClick={() => openAction({ kind: 'delete', user })} aria-label={`Delete ${label}`} title="Delete" className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]"><Trash2 /></Button>}
                      </div>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
          <Pager page={page} pageSize={PAGE_SIZE} total={total} loading={loading} noun="users" onPage={setPage} />
        </div>
      )}

      <ConfirmDialog
        isOpen={!!pending}
        title={dialog?.title ?? ''}
        confirmLabel={dialog?.confirm ?? 'Confirm'}
        danger={!dialog?.safe}
        stepUp={pending?.kind === 'suspend' || pending?.kind === 'bulk-suspend' ? 'console_user_ban' : pending?.kind === 'delete' ? 'console_user_delete' : undefined}
        confirmDisabled={(pending?.kind === 'suspend' || pending?.kind === 'bulk-suspend') && !reason.trim()}
        pending={acting}
        error={actionError}
        onConfirm={runAction}
        onCancel={() => setPending(null)}
      >
        <p>{dialog?.body}</p>
        {dialog?.withReason && (
          <Field label="Reason (kept in the audit log)">
            <Input value={reason} onChange={(e) => setReason(e.target.value)} placeholder={pending?.kind === 'reactivate' ? 'Optional' : 'Required'} maxLength={500} />
          </Field>
        )}
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={exportOpen}
        title="Export users to CSV?"
        confirmLabel="Export"
        danger={false}
        stepUp="console_users_export"
        pending={exporting}
        error={loadError}
        onConfirm={exportCsv}
        onCancel={() => setExportOpen(false)}
      >
        <p>The file holds names, emails and phone numbers of {hasFilters || query ? 'the filtered users' : 'every user'}. The export is recorded in the audit log.</p>
      </ConfirmDialog>

      <CreateUserDialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={(user, delivery) => {
          setCreateOpen(false)
          setNotice(`Created ${user.email && !user.phone_only ? user.email : user.phone}. ${deliveryText(delivery)}`.trim())
          setSort('-created_at'); setPage(1)
          fetchUsers()
        }}
      />
    </SoftPage>
  )
}
