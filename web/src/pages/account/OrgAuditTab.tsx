import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Download } from 'lucide-react'
import { accountOrgs, type AccountOrgAuditEvent } from '@/lib/api-helpers'
import { fmt } from '@/lib/utils'
import { EmptyState, ListSkeleton, SoftList, SoftSection, Tray } from '@/components/soft/soft-kit'
import { errText, shortId } from './orgShared'

export function OrgAuditTab({ orgId }: { orgId: string }) {
  const [events, setEvents] = useState<AccountOrgAuditEvent[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [more, setMore] = useState(false)
  const [exporting, setExporting] = useState('')
  const [error, setError] = useState('')

  const load = useCallback(async (next?: string | null) => {
    try {
      const page = await accountOrgs.audit(orgId, next)
      setEvents((prev) => (next ? [...prev, ...page.events] : page.events))
      setCursor(page.next_cursor)
    } catch (err) {
      setError(errText(err))
    }
  }, [orgId])

  useEffect(() => { load().finally(() => setLoading(false)) }, [load])

  const loadMore = async () => { setMore(true); await load(cursor); setMore(false) }

  const download = async (format: 'csv' | 'json') => {
    setExporting(format); setError('')
    try { await accountOrgs.exportAudit(orgId, format) }
    catch (err) { setError(errText(err)) }
    finally { setExporting('') }
  }

  if (loading) return <ListSkeleton rows={3} />

  return (
    <div className="flex flex-col gap-4">
      <SoftSection
        title="Audit log"
        action={
          <>
            <Button variant="outline" size="sm" disabled={exporting === 'csv'} onClick={() => download('csv')} loading={exporting === 'csv'}><Download /> CSV</Button>
            <Button variant="outline" size="sm" disabled={exporting === 'json'} onClick={() => download('json')} loading={exporting === 'json'}><Download /> JSON</Button>
          </>
        }
        footnote="Changes made in this organization, newest first."
      >
        <ErrorMessage error={error} />

        {events.length === 0 ? (
          <EmptyState compact title="No audit events yet">Changes to members, roles and settings are recorded here.</EmptyState>
        ) : (
          <Tray>
            <SoftList>
              {events.map((ev) => {
                const actor = ev.actor?.name || (ev.actor?.id ? shortId(ev.actor.id) : shortId(ev.user_id))
                const failed = ev.result && ev.result !== 'success'
                return (
                  <div key={ev.id} className="py-3">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                      <p className="m-0 break-all text-body font-medium">{ev.key}</p>
                      <span className="text-label text-[var(--lx-fg-muted)]">{fmt.datetime(ev.timestamp)}</span>
                    </div>
                    <p className="m-0 mt-0.5 break-all text-label text-[var(--lx-fg-muted)]">
                      By <span className="font-mono">{actor}</span>
                      {failed && <span className="text-[var(--lx-danger-fg)]"> · {ev.result}</span>}
                      {ev.details && ` · ${ev.details}`}
                    </p>
                  </div>
                )
              })}
            </SoftList>
          </Tray>
        )}

        {cursor && (
          <div className="flex justify-center">
            <Button variant="outline" disabled={more} onClick={loadMore} loading={more}>Load more</Button>
          </div>
        )}
      </SoftSection>
    </div>
  )
}
