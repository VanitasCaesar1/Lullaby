import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { adminApi, type AdminSession } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { EmptyState, Notice, RowActions, SoftPage, SoftPageHeader } from '@/components/soft/soft-kit'
import { describeError } from '@/lib/errors'
import { fmt } from '@/lib/utils'
import { Link } from 'react-router'
import { ConfirmDialog, ListSkeleton, Pager, linkClass } from '@/components/dashboard/shared'
import { Monitor, Smartphone, RefreshCw } from 'lucide-react'

const PAGE_SIZE = 25

export default function GlobalSessions() {
  const [page, setPage] = useState(1)
  const [data, setData] = useState<{ sessions: AdminSession[]; total: number } | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [toRevoke, setToRevoke] = useState<AdminSession | null>(null)
  const [revoking, setRevoking] = useState(false)
  const [revokeError, setRevokeError] = useState('')
  const [notice, setNotice] = useState('')

  const fetchSessions = useCallback(() => {
    setLoading(true)
    adminApi.sessions({ limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE }).then((d) => { setData(d); setError('') }).catch((e) => setError(e?.message || "Couldn't load sessions.")).finally(() => setLoading(false))
  }, [page])

  useEffect(() => { fetchSessions() }, [fetchSessions])

  const revoke = async () => {
    if (!toRevoke) return
    setRevoking(true); setRevokeError(''); setNotice('')
    try {
      await adminApi.revokeSession(toRevoke.id)
      setToRevoke(null)
      fetchSessions()
    } catch (e: any) {
      if (e?.status === 404) {
        // Already ended (expired, signed out or revoked elsewhere): nothing to do but drop it from the list.
        setToRevoke(null)
        setNotice('That session had already ended.')
        fetchSessions()
      } else {
        // 403: only a super admin ends another administrator's session (server 433ed74).
        setRevokeError(describeError(e, "Couldn't revoke the session."))
      }
    } finally { setRevoking(false) }
  }
  const DeviceIcon = (type?: string | null) => /mobile|phone/i.test(type || '') ? Smartphone : Monitor

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Global sessions"
        actions={<Button variant="outline" onClick={fetchSessions} disabled={loading}><RefreshCw /> Refresh</Button>}
      />

      {notice && <Notice tone="info">{notice}</Notice>}
      <ErrorMessage error={error} />

      {loading && !data ? <ListSkeleton rows={8} label="Loading sessions" /> : !data ? null : data.sessions.length === 0 ? (
        <EmptyState title="No active sessions">Sessions appear here while people are signed in.</EmptyState>
      ) : (
        <div className="flex flex-col gap-3">
          <Table className={loading ? 'opacity-60' : undefined}>
            <TableHeader>
              <TableRow>
                <TableHead>Device</TableHead>
                <TableHead>User</TableHead>
                <TableHead className="hidden lg:table-cell">Location</TableHead>
                <TableHead className="hidden xl:table-cell">IP address</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="hidden lg:table-cell">Expires</TableHead>
                <TableHead className="w-24"><span className="sr-only">Actions</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.sessions.map((session) => {
                const Icon = DeviceIcon(session.device_type)
                const sessionLabel = `${session.device_name || 'Unknown Device'} of ${session.user_email || session.user_id}`
                return (
                  <TableRow key={session.id}>
                    <TableCell>
                      <div className="flex items-center gap-3">
                        <span aria-hidden className="grid size-9 shrink-0 place-items-center rounded-full bg-[var(--lx-info-soft)] text-[var(--lx-accent-fg)] [&_svg]:size-[18px]"><Icon /></span>
                        <div className="min-w-0">
                          <p className="m-0 truncate text-body font-medium leading-5">{session.device_name || 'Unknown Device'}</p>
                          <p className="m-0 truncate text-label leading-5 text-[var(--lx-fg-muted)]">{[session.browser, session.os].filter(Boolean).join(' · ') || session.user_agent?.slice(0, 40) || '—'}</p>
                        </div>
                      </div>
                    </TableCell>
                    <TableCell className="max-w-[16rem] truncate">
                      <Link to={`/dashboard/users/${session.user_id}`} className={linkClass} title={session.user_email ?? undefined}>
                        {session.user_email || <span className="font-mono">{session.user_id.slice(0, 8)}…</span>}
                      </Link>
                    </TableCell>
                    <TableCell className="hidden text-body-sm lg:table-cell">
                      {session.city || session.country
                        ? [session.city, session.country].filter(Boolean).join(', ')
                        : <span className="text-[var(--lx-fg-muted)]">—</span>}
                    </TableCell>
                    <TableCell className="hidden font-mono text-label xl:table-cell">{session.ip_address || '—'}</TableCell>
                    <TableCell className="text-body-sm text-[var(--lx-fg-muted)]">{fmt.relative(session.created_at)}</TableCell>
                    <TableCell className="hidden text-body-sm text-[var(--lx-fg-muted)] lg:table-cell">{fmt.datetime(session.expires_at)}</TableCell>
                    <TableCell className="text-right">
                      <RowActions
                        label={sessionLabel}
                        qualifySingle
                        actions={[{ label: 'Revoke', allowed: true, onSelect: () => { setRevokeError(''); setToRevoke(session) } }]}
                      />
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
          <Pager page={page} pageSize={PAGE_SIZE} total={data.total} loading={loading} noun="sessions" onPage={setPage} />
        </div>
      )}

      <ConfirmDialog
        isOpen={!!toRevoke}
        title="Revoke this session?"
        confirmLabel="Revoke"
        pending={revoking}
        error={revokeError}
        onConfirm={revoke}
        onCancel={() => setToRevoke(null)}
      >
        <p>{toRevoke?.user_email || 'The user'} is signed out on that device.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
