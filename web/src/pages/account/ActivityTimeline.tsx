import { useState, useEffect } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { accountApi, type AccountActivity } from '@/lib/api'
import { Activity, LogIn, LogOut, Shield, Key, Settings, AlertTriangle, Mail } from 'lucide-react'
import { fmt } from '@/lib/utils'
import type { LucideIcon } from 'lucide-react'
import { EmptyState, ListSkeleton, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'

const actionIcons: Record<string, LucideIcon> = {
  login: LogIn,
  logout: LogOut,
  password_change: Key,
  totp_enable: Shield,
  totp_disable: Shield,
  passkey_register: Key,
  session_revoke: LogOut,
  profile_update: Settings,
  email_change: Mail,
  failed_login: AlertTriangle,
}

const actionLabels: Record<string, string> = {
  login: 'Signed in',
  logout: 'Signed out',
  password_change: 'Password changed',
  totp_enable: '2FA enabled',
  totp_disable: '2FA disabled',
  passkey_register: 'Passkey added',
  session_revoke: 'Session revoked',
  profile_update: 'Profile updated',
  email_change: 'Email changed',
  failed_login: 'Failed sign-in attempt',
}

export function ActivityTimeline() {
  const [events, setEvents] = useState<AccountActivity[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [loadingMore, setLoadingMore] = useState(false)

  useEffect(() => {
    accountApi.activity({ limit: 50 })
      .then((page) => { setEvents(page.events); setNextCursor(page.nextCursor) })
      .catch((err) => setError(err?.message || 'Could not load your activity.'))
      .finally(() => setLoading(false))
  }, [])

  const loadMore = async () => {
    if (!nextCursor) return
    setLoadingMore(true)
    try {
      const page = await accountApi.activity({ limit: 50, before: nextCursor })
      setEvents((cur) => [...cur, ...page.events])
      setNextCursor(page.nextCursor)
    } catch (err: any) {
      setError(err?.message || 'Could not load more activity.')
    } finally {
      setLoadingMore(false)
    }
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Account activity" subtitle="Recent security events on your account" />

      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={3} /> : events.length > 0 ? (
        <SoftSection
          title="Events"
          footnote="Newest first. If something here was not you, change your password and sign out your other sessions."
        >
          <Tray>
            <SoftList>
              {events.map((event) => {
                const Icon = actionIcons[event.action] || Activity
                return (
                  <SoftListRow
                    key={event.id}
                    leading={<Icon />}
                    destructive={event.severity === 'critical'}
                    title={
                      <span className="flex min-w-0 items-center gap-2">
                        <span className="truncate">{event.description || actionLabels[event.action] || event.action}</span>
                        {event.severity === 'critical' && <TintTag tone="error">Critical</TintTag>}
                        {event.severity === 'warning' && <TintTag tone="warning">Warning</TintTag>}
                      </span>
                    }
                    subtitle={[fmt.datetime(event.created_at), event.device, event.location, event.ip_address].filter(Boolean).join(' · ')}
                  />
                )
              })}
            </SoftList>
          </Tray>
          {nextCursor && (
            <div className="flex justify-center pt-1">
              <Button variant="outline" onClick={loadMore} disabled={loadingMore} loading={loadingMore}>Show older activity</Button>
            </div>
          )}
        </SoftSection>
      ) : error ? null : (
        <EmptyState title="No recent activity">Security events on your account appear here.</EmptyState>
      )}
    </SoftPage>
  )
}
