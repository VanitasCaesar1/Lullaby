import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { usersApi, type LoginAttemptRow } from '@/lib/api/users'
import { Button } from '@/components/shadcn/button'
import { ListSkeleton } from '@/components/dashboard/shared'
import { Card, EmptyState, SoftList, SoftListRow, SoftSection, TintTag } from '@/components/soft/soft-kit'
import { fmt } from '@/lib/utils'
import { Check, X } from 'lucide-react'

const words = (s: string | null) => (s ? s.replace(/_/g, ' ') : '')

/** One user's sign-in attempts, newest first, a page at a time. */
export function SignInHistory({ userId }: { userId: string }) {
  const [rows, setRows] = useState<LoginAttemptRow[] | null>(null)
  const [next, setNext] = useState<string | null>(null)
  const [loadingMore, setLoadingMore] = useState(false)
  const [error, setError] = useState('')

  const first = useCallback(() => {
    usersApi.loginHistory(userId)
      .then((r) => { setRows(r.attempts); setNext(r.next_before); setError('') })
      .catch((e) => { setRows([]); setError(e?.message || 'Could not load sign-in history.') })
  }, [userId])
  useEffect(() => { first() }, [first])

  const more = async () => {
    if (!next) return
    setLoadingMore(true)
    try {
      const r = await usersApi.loginHistory(userId, next)
      setRows((cur) => [...(cur ?? []), ...r.attempts])
      setNext(r.next_before)
    } catch (e: any) {
      setError(e?.message || 'Could not load more.')
    } finally {
      setLoadingMore(false)
    }
  }

  return (
    <SoftSection title="Sign-in history" footnote="Every attempt to sign in as this person, with how and from where. Failed attempts show why.">
      <ErrorMessage error={error} />
      {!rows ? <ListSkeleton rows={4} label="Loading sign-in history" /> : rows.length === 0 ? (
        <Card><EmptyState title="No sign-in attempts">Attempts show up here the first time the person signs in.</EmptyState></Card>
      ) : (
        <>
          <SoftList>
            {rows.map((a) => (
              <SoftListRow
                key={a.id}
                leading={a.success ? <Check /> : <X />}
                destructive={!a.success}
                title={a.success ? `Signed in${a.login_method ? ` with ${words(a.login_method)}` : ''}` : `Failed${a.failure_reason ? `: ${words(a.failure_reason)}` : ''}`}
                subtitle={(
                  <>
                    <span className="block">{[a.ip_address, [a.city, a.country].filter(Boolean).join(', ')].filter(Boolean).join(' · ')}</span>
                    <span className="block truncate">{[a.app_source || a.client_id, a.user_agent].filter(Boolean).join(' · ')}</span>
                  </>
                )}
                detail={fmt.relative(a.timestamp)}
                trailing={a.two_factor_used ? <TintTag tone="blue">{words(a.two_factor_used)}</TintTag> : undefined}
              />
            ))}
          </SoftList>
          {next && <Button variant="outline" className="self-start" disabled={loadingMore} onClick={more}>{loadingMore ? 'Loading' : 'Show older'}</Button>}
        </>
      )}
    </SoftSection>
  )
}
