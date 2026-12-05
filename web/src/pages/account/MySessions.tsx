import { useState, useEffect } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { sessionApi, type Session } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Monitor, Smartphone, Trash2, LogOut } from 'lucide-react'
import { fmt } from '@/lib/utils'
import { EmptyState, ListSkeleton, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { useConfirm } from '@/components/dashboard/shared'

export function MySessions() {
  const [sessions, setSessions] = useState<Session[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const { confirm, dialog } = useConfirm()

  useEffect(() => {
    sessionApi.list()
      .then(setSessions)
      .catch((err) => setError(err?.message || "Couldn't load your sessions."))
      .finally(() => setLoading(false))
  }, [])

  const revoke = async (id: string) => {
    if (!await confirm({ title: 'Revoke this session?', description: 'The device is signed out and has to sign in again.', confirmLabel: 'Revoke', destructive: true })) return
    try {
      await sessionApi.revoke(id)
      setSessions(s => s.filter(x => x.id !== id))
      setSuccess('Session revoked')
    } catch (err: any) { setError(err.message) }
  }

  const revokeAll = async () => {
    if (!await confirm({ title: 'Sign out of all other sessions?', description: 'Every device except this one is signed out.', confirmLabel: 'Sign out all others', destructive: true })) return
    try {
      await sessionApi.revokeAll()
      setSessions(s => s.filter(x => x.is_current))
      setSuccess('All other sessions revoked')
    } catch (err: any) { setError(err.message) }
  }

  const getDeviceIcon = (s: Session) => {
    const lower = `${s.device_type ?? ''} ${s.os ?? ''}`.toLowerCase()
    if (/mobile|phone|tablet|android|ios|iphone|ipad/.test(lower)) return Smartphone
    return Monitor
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Active sessions" />

      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={3} /> : sessions.length > 0 ? (
        <SoftSection title="Signed in" footnote="Revoking a session signs that device out. You stay signed in here.">
          <Tray>
            <SoftList>
              {sessions.map((session) => {
                const DeviceIcon = getDeviceIcon(session)
                const name = session.device_name || [session.browser, session.os].filter(Boolean).join(' on ') || 'Unknown device'
                return (
                  <SoftListRow
                    key={session.id}
                    leading={<DeviceIcon />}
                    title={
                      <span className="flex min-w-0 items-center gap-2">
                        <span className="truncate">{name}</span>
                        {session.is_current && <TintTag tone="positive">Current</TintTag>}
                      </span>
                    }
                    subtitle={`${[session.location, session.ip_address].filter(Boolean).join(' · ')} · Last active ${fmt.relative(session.last_used)}`}
                    trailing={!session.is_current ? (
                      <Button variant="ghost" size="icon-sm" onClick={() => revoke(session.id)} aria-label="Revoke session" className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]">
                        <Trash2 />
                      </Button>
                    ) : undefined}
                  />
                )
              })}
            </SoftList>
          </Tray>
        </SoftSection>
      ) : error ? null : (
        <EmptyState title="No active sessions">Devices you sign in on show up here.</EmptyState>
      )}
      {!loading && sessions.length > 1 ? (
        // The danger zone is the last section, ruled in the danger colour.
        <SoftSection title="Danger zone" className="mt-7 border-[var(--lx-danger-fg)]">
          <SoftListRow
            destructive
            title="Sign out all other sessions"
            subtitle="Every device except this one has to sign in again."
            trailing={<Button variant="destructive" onClick={revokeAll}><LogOut /> Sign out all others</Button>}
          />
        </SoftSection>
      ) : null}
      {dialog}
    </SoftPage>
  )
}
