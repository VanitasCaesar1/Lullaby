import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Link, useSearchParams } from 'react-router'
import { adminApi, type SecurityEvent } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { EmptyState, SegmentedControl, SoftPage, SoftPageHeader, type TagTone, TextAction, TintTag } from '@/components/soft/soft-kit'
import { Field, ListSkeleton, Pager, linkClass } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'
import { ShieldAlert, AlertTriangle, Info, RefreshCw, type LucideIcon } from 'lucide-react'

const PAGE_SIZE = 50

const severityConfig: Record<string, { tone: TagTone; icon: LucideIcon; label: string }> = {
  critical: { tone: 'error', icon: ShieldAlert, label: 'Critical' },
  warning: { tone: 'warning', icon: AlertTriangle, label: 'Warning' },
  info: { tone: 'neutral', icon: Info, label: 'Info' },
}

const FILTERS = [
  { value: 'all', label: 'All' },
  { value: 'critical', label: 'Critical' },
  { value: 'warning', label: 'Warning' },
  { value: 'info', label: 'Info' },
] as const

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export default function SecurityEvents() {
  const [params, setParams] = useSearchParams()
  const [filter, setFilter] = useState('all')
  const userId = params.get('user_id') ?? ''
  const [userDraft, setUserDraft] = useState(userId)
  const [page, setPage] = useState(1)
  const [events, setEvents] = useState<SecurityEvent[]>([])
  const [total, setTotal] = useState<number | undefined>(undefined)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const fetchEvents = useCallback(() => {
    setLoading(true)
    adminApi.securityEvents({
      limit: PAGE_SIZE,
      offset: (page - 1) * PAGE_SIZE,
      severity: filter !== 'all' ? filter : undefined,
      user_id: userId || undefined,
    })
      .then((r) => {
        // The filters are also applied here, in case the server ignores one of them.
        setEvents(r.events.filter((e) => (filter === 'all' || e.severity === filter) && (!userId || e.user_id === userId)))
        setTotal(r.total)
        setError('')
      })
      .catch((e) => setError(e?.message || 'Could not load security events.'))
      .finally(() => setLoading(false))
  }, [filter, userId, page])

  useEffect(() => { fetchEvents() }, [fetchEvents])
  useEffect(() => { setPage(1) }, [filter, userId])

  const applyUser = (e: React.FormEvent) => {
    e.preventDefault()
    const v = userDraft.trim()
    if (v && !UUID.test(v)) { setError('Enter a user ID (a UUID), or leave it empty for everyone.'); return }
    const next = new URLSearchParams(params)
    if (v) next.set('user_id', v); else next.delete('user_id')
    setParams(next, { replace: true })
  }

  const hasNext = total !== undefined ? page * PAGE_SIZE < total : events.length >= PAGE_SIZE

  const clearUser = () => { setUserDraft(''); const n = new URLSearchParams(params); n.delete('user_id'); setParams(n, { replace: true }) }

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Security events"
        subtitle="Failed sign-ins, lockouts, suspensions and other account signals"
        actions={<Button variant="outline" size="icon" onClick={fetchEvents} aria-label="Refresh" title="Refresh" disabled={loading}><RefreshCw /></Button>}
      />

      <div className="flex flex-wrap items-end justify-between gap-3">
        <SegmentedControl label="Severity" items={FILTERS} value={filter as (typeof FILTERS)[number]['value']} onChange={setFilter} />
        <form onSubmit={applyUser} className="flex flex-wrap items-end gap-2">
          <Field label="User ID" className="w-72 max-w-full">
            <Input aria-label="Filter by user ID" placeholder="User ID" value={userDraft} onChange={(e) => setUserDraft(e.target.value)} className="font-mono text-label" />
          </Field>
          <Button variant="outline" type="submit">Filter</Button>
          {userId && <TextAction onClick={clearUser}>Clear</TextAction>}
        </form>
      </div>

      <ErrorMessage error={error} />

      {loading && events.length === 0 ? <ListSkeleton rows={8} label="Loading security events" /> : events.length === 0 ? (
        <EmptyState title="No security events">Nothing matches these filters.</EmptyState>
      ) : (
        <div className="flex flex-col gap-3">
          <Table className={loading ? 'opacity-60' : undefined}>
            <TableHeader>
              <TableRow>
                <TableHead>Severity</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>User</TableHead>
                <TableHead className="hidden xl:table-cell">IP address</TableHead>
                <TableHead className="hidden lg:table-cell">Details</TableHead>
                <TableHead>Time</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {events.map((event) => {
                const config = severityConfig[event.severity] || severityConfig.info
                const Icon = config.icon
                return (
                  <TableRow key={event.id}>
                    <TableCell><TintTag tone={config.tone}><Icon className="size-3" aria-hidden /> {config.label}</TintTag></TableCell>
                    <TableCell className="font-medium">{event.action}</TableCell>
                    <TableCell className="max-w-[16rem] truncate">
                      <Link to={`/dashboard/users/${event.user_id}`} className={linkClass} title={event.user_email ?? undefined}>{event.user_email || `${event.user_id.slice(0, 8)}…`}</Link>
                    </TableCell>
                    <TableCell className="hidden font-mono text-label xl:table-cell">{event.ip_address}</TableCell>
                    <TableCell className="hidden max-w-[18rem] truncate text-body-sm text-[var(--lx-fg-muted)] lg:table-cell" title={event.details ?? undefined}>{event.details || '—'}</TableCell>
                    <TableCell className="text-body-sm text-[var(--lx-fg-muted)]" title={fmt.datetime(event.timestamp)}>{fmt.relative(event.timestamp)}</TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
          <Pager page={page} pageSize={PAGE_SIZE} total={total} hasNext={hasNext} loading={loading} noun="events" onPage={setPage} />
        </div>
      )}
    </SoftPage>
  )
}
