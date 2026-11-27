import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { sessionApi, type Session } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Card, EmptyState, SoftList, SoftListRow, SoftPage, SoftPageHeader, TintTag } from '@/components/soft/soft-kit'
import { ConfirmDialog, ListSkeleton } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'
import { Monitor, Smartphone, Trash2, LogOut } from 'lucide-react'

export default function Sessions() {
  const [sessions, setSessions] = useState<Session[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [confirmAll, setConfirmAll] = useState(false)
  const [revokingAll, setRevokingAll] = useState(false)
  const [confirmError, setConfirmError] = useState('')

  const fetchSessions = useCallback(() => {
    setLoading(true)
    sessionApi.list().then((list) => { setSessions(list); setError('') }).catch((e) => setError(e?.message || 'Could not load sessions.')).finally(() => setLoading(false))
  }, [])

  useEffect(() => { fetchSessions() }, [fetchSessions])

  const revoke = async (id: string) => {
    try { await sessionApi.revoke(id); fetchSessions() } catch (e: any) { setError(e?.message || 'Could not revoke the session.') }
  }

  const revokeAll = async () => {
    setRevokingAll(true); setConfirmError('')
    try {
      await sessionApi.revokeAll()
      setConfirmAll(false)
      fetchSessions()
    } catch (e: any) {
      setConfirmError(e?.message || 'Could not revoke the sessions.')
    } finally { setRevokingAll(false) }
  }

  const DeviceIcon = (s: Session) => /mobile|phone|tablet|android|ios|iphone|ipad/i.test(`${s.device_type ?? ''} ${s.os ?? ''}`) ? Smartphone : Monitor

  return (
    <SoftPage>
      <SoftPageHeader
        title="Sessions"
        subtitle="All active sessions for your account"
        actions={<Button variant="destructive" onClick={() => { setConfirmError(''); setConfirmAll(true) }}><LogOut /> Revoke All Others</Button>}
      />

      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={3} label="Loading sessions" /> :
        sessions.length === 0 ? <Card><EmptyState title="No active sessions">Sessions appear here when you sign in.</EmptyState></Card> : (
          <SoftList>
            {sessions.map((session) => {
              const Icon = DeviceIcon(session)
              return (
                <SoftListRow
                  key={session.id}
                  selected={session.is_current}
                  leading={<Icon />}
                  title={(
                    <span className="inline-flex max-w-full items-center gap-2">
                      <span className="truncate">{session.device_name || [session.browser, session.os].filter(Boolean).join(' on ') || 'Unknown device'}</span>
                      {session.is_current && <TintTag tone="blue">Current</TintTag>}
                    </span>
                  )}
                  subtitle={[session.location, session.ip_address].filter(Boolean).join(' · ')}
                  detail={<span className="hidden sm:inline">Last active {fmt.relative(session.last_used)}</span>}
                  trailing={session.is_current ? <span className="size-10 shrink-0" aria-hidden /> : (
                    <Button variant="ghost" size="icon-sm" onClick={() => revoke(session.id)} aria-label="Revoke session" title="Revoke session" className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]">
                      <Trash2 />
                    </Button>
                  )}
                />
              )
            })}
          </SoftList>
        )}

      <ConfirmDialog
        isOpen={confirmAll}
        title="Revoke all other sessions?"
        confirmLabel="Revoke all"
        pending={revokingAll}
        error={confirmError}
        onConfirm={revokeAll}
        onCancel={() => setConfirmAll(false)}
      >
        <p>Every device except this one is signed out. You stay signed in here.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
