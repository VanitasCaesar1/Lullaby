import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Link } from 'react-router'
import { adminApi, type ImpersonationLog } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { EmptyState, SoftPage, SoftPageHeader, StatusText, STATUS_TONE_FROM_DOT, type TagTone } from '@/components/soft/soft-kit'
import { ConfirmDialog, ListSkeleton, linkClass } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'
import { describeError } from '@/lib/errors'
import { RefreshCw } from 'lucide-react'

const isActive = (l: ImpersonationLog) => !l.ended_at && (!l.expires_at || new Date(l.expires_at).getTime() > Date.now())

function stateOf(l: ImpersonationLog): { label: string; tone: TagTone } {
  if (l.ended_at) return { label: l.end_reason ? `ended (${l.end_reason})` : 'ended', tone: 'neutral' }
  if (isActive(l)) return { label: 'active', tone: 'warning' }
  return { label: 'expired', tone: 'neutral' }
}

/** Every impersonation session (newest first, up to 100), with a way to end one still running. */
export default function ImpersonationLogs() {
  const [logs, setLogs] = useState<ImpersonationLog[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [toEnd, setToEnd] = useState<ImpersonationLog | null>(null)
  const [ending, setEnding] = useState(false)
  const [endError, setEndError] = useState('')

  const load = useCallback(() => {
    setLoading(true)
    adminApi.impersonationLogs()
      .then((l) => { setLogs(l); setError('') })
      .catch((e) => setError(e?.message || "Couldn't load impersonation logs."))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => { load() }, [load])

  const end = async (proof?: string) => {
    if (!toEnd) return
    setEnding(true); setEndError('')
    try {
      await adminApi.endImpersonation(toEnd.id, proof)
      setToEnd(null)
      load()
    } catch (e: any) {
      setEndError(describeError(e, "Couldn't end the session."))
    } finally { setEnding(false) }
  }

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Impersonation logs"
        subtitle="Every time an admin acted as a user, and why"
        actions={<Button variant="outline" onClick={load} disabled={loading}><RefreshCw /> Refresh</Button>}
      />
      <ErrorMessage error={error} />

      {loading && logs.length === 0 ? <ListSkeleton rows={6} label="Loading impersonation logs" /> :
        logs.length === 0 ? (error ? null : <EmptyState title="No impersonation sessions">Sessions started from a user's Actions tab are listed here.</EmptyState>) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Acted as</TableHead>
                <TableHead className="hidden lg:table-cell">Reason</TableHead>
                <TableHead className="hidden lg:table-cell">Started</TableHead>
                <TableHead>State</TableHead>
                <TableHead><span className="sr-only">Actions</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {logs.map((log) => {
                const state = stateOf(log)
                return (
                  <TableRow key={log.id}>
                    <TableCell className="max-w-[17rem]">
                      <Link to={`/dashboard/users/${log.target_user_id}`} className={`${linkClass} block truncate`} title={log.target_user_email}>{log.target_user_email || `${log.target_user_id.slice(0, 8)}…`}</Link>
                      <p className="m-0 truncate text-label leading-5 text-[var(--lx-fg-muted)]">
                        by <Link to={`/dashboard/users/${log.admin_id}`} className="hover:text-[var(--lx-accent-fg)] hover:underline" title={log.admin_email}>{log.admin_email || `${log.admin_id.slice(0, 8)}…`}</Link>
                        <span className="lg:hidden"> · {log.started_at ? fmt.datetime(log.started_at) : '—'}</span>
                      </p>
                      <p className="m-0 truncate text-label leading-5 text-[var(--lx-fg-muted)] lg:hidden" title={log.reason}>{log.reason || '—'}</p>
                    </TableCell>
                    <TableCell className="hidden max-w-[20rem] whitespace-normal lg:table-cell"><span className="line-clamp-2 text-body-sm leading-5">{log.reason || '—'}</span></TableCell>
                    <TableCell className="hidden text-body-sm lg:table-cell">
                      {log.started_at ? fmt.datetime(log.started_at) : '—'}
                      {log.ip_address && <span className="block font-mono text-caption text-[var(--lx-fg-muted)]">{log.ip_address}</span>}
                    </TableCell>
                    <TableCell>
                      <StatusText tone={STATUS_TONE_FROM_DOT[state.tone]}>{state.label}</StatusText>
                      {isActive(log) && log.expires_at && <span className="block text-caption text-[var(--lx-fg-muted)]">until {fmt.datetime(log.expires_at)}</span>}
                    </TableCell>
                    <TableCell className="text-right">
                      {isActive(log) && (
                        <Button variant="destructive" onClick={() => { setEndError(''); setToEnd(log) }}>End now</Button>
                      )}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}

      <ConfirmDialog
        isOpen={!!toEnd}
        title="End this impersonation session?"
        confirmLabel="End session"
        stepUp="console_impersonation_end"
        pending={ending}
        error={endError}
        onConfirm={end}
        onCancel={() => setToEnd(null)}
      >
        <p>The token stops working at once.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
