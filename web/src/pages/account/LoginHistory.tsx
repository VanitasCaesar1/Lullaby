import { useState, useEffect } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { securityApi, type LoginHistoryEntry } from '@/lib/api'
import { CheckCircle, XCircle } from 'lucide-react'
import { fmt } from '@/lib/utils'
import { EmptyState, ListSkeleton, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, Tray } from '@/components/soft/soft-kit'

export function LoginHistory() {
  const [entries, setEntries] = useState<LoginHistoryEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    securityApi.loginHistory()
      .then(setEntries)
      .catch((err) => setError(err?.message || 'Could not load your sign-in history.'))
      .finally(() => setLoading(false))
  }, [])

  const parseUA = (ua: string) => {
    if (ua.includes('Chrome')) return 'Chrome'
    if (ua.includes('Firefox')) return 'Firefox'
    if (ua.includes('Safari')) return 'Safari'
    if (ua.includes('Edge')) return 'Edge'
    return ua.split(' ')[0] || 'Unknown'
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Login history" subtitle="Recent sign-in attempts" />

      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={3} /> : entries.length > 0 ? (
        <SoftSection title="Sign-ins" footnote="If you do not recognise an attempt, change your password on the Security page.">
          <Tray>
            <SoftList aria-label="Login history">
              {entries.map((entry) => (
                <SoftListRow
                  key={entry.id}
                  leading={entry.success ? <CheckCircle /> : <XCircle />}
                  destructive={!entry.success}
                  title={entry.success
                    ? (entry.method ? `Signed in (${entry.method.replace(/_/g, ' ')})` : 'Signed in')
                    : (entry.failure_reason ? entry.failure_reason.replace(/_/g, ' ') : 'Failed')}
                  subtitle={
                    <>
                      {entry.device_name || parseUA(entry.user_agent)} · {entry.location ? `${entry.location} · ` : ''}<span className="font-mono">{entry.ip_address}</span> · {fmt.datetime(entry.created_at)}
                    </>
                  }
                />
              ))}
            </SoftList>
          </Tray>
        </SoftSection>
      ) : error ? null : (
        <EmptyState title="No login history">Sign-in attempts on your account appear here.</EmptyState>
      )}
    </SoftPage>
  )
}
