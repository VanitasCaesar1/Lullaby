import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { sessionApi, type Session } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Card, EmptyState, RowActions, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag } from '@/components/soft/soft-kit'
import { ConfirmDialog, ListSkeleton } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'
import { Monitor, Smartphone, LogOut } from 'lucide-react'

export default function Sessions() {
  const [sessions, setSessions] = useState<Session[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [confirmAll, setConfirmAll] = useState(false)
  const [revokingAll, setRevokingAll] = useState(false)
  const [confirmError, setConfirmError] = useState('')

  const fetchSessions = useCallback(() => {
    setLoading(true)
    sessionApi.list().then((list) => { setSessions(list); setError('') }).catch((e) => setError(e?.message || "Couldn't load sessions.")).finally(() => setLoading(false))
  }, [])

  useEffect(() => { fetchSessions() }, [fetchSessions])

  const revoke = async (id: string) => {
    try { await sessionApi.revoke(id); fetchSessions() } catch (e: any) { setError(e?.message || "Couldn't revoke the session.") }
  }

  const revokeAll = async () => {
    setRevokingAll(true); setConfirmError('')
    try {
      await sessionApi.revokeAll()
      setConfirmAll(false)
      fetchSessions()
    } catch (e: any) {
      setConfirmError(e?.message || "Couldn't revoke the sessions.")
    } finally { setRevokingAll(false) }
  }

  const DeviceIcon = (s: Session) => /mobile|phone|tablet|android|ios|iphone|ipad/i.test(`${s.device_type ?? ''} ${s.os ?? ''}`) ? Smartphone : Monitor

  return (
    <SoftPage>
      <SoftPageHeader title="Sessions" subtitle="All active sessions for your account" />

      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={3} label="Loading sessions" /> :
        sessions.length === 0 ? <Card><EmptyState title="No active sessions">Sessions appear here when you sign in.</EmptyState></Card> : (
          <SoftList>
            {sessions.map((session) => {
              const Icon = DeviceIcon(session)
              const name = session.device_name || [session.browser, session.os].filter(Boolean).join(' on ') || 'Unknown device'
              return (
                <SoftListRow
                  key={session.id}
                  selected={session.is_current}
                  leading={<Icon />}
                  title={(
                    <span className="inline-flex max-w-full items-center gap-2">
                      <span className="truncate">{name}</span>
                      {session.is_current && <TintTag tone="blue">Current</TintTag>}
                    </span>
                  )}
                  subtitle={[session.location, session.ip_address].filter(Boolean).join(' · ')}
                  detail={<span className="hidden sm:inline">Last active {fmt.relative(session.last_used)}</span>}
                  trailing={session.is_current ? <span className="size-10 shrink-0" aria-hidden /> : (
                    <RowActions
                      label={name}
                      qualifySingle
                      actions={[{ label: 'Revoke', allowed: true, onSelect: () => revoke(session.id) }]}
                    />
                  )}
                />
              )
            })}
          </SoftList>
        )}

      {!loading && sessions.length > 1 ? (
        // The danger zone is the last section, ruled in the danger colour.
        <SoftSection title="Danger zone" className="mt-7 border-[var(--lx-danger-fg)]">
          <SoftListRow
            destructive
            title="Revoke all other sessions"
            subtitle="Every device except this one is signed out."
            trailing={<Button variant="destructive" onClick={() => { setConfirmError(''); setConfirmAll(true) }}><LogOut /> Revoke All Others</Button>}
          />
        </SoftSection>
      ) : null}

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
