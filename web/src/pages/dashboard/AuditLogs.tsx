import { useCallback, useEffect, useState } from 'react'
import { useAuth } from '@/lib/auth'
import { can } from '@/lib/consoleRoles'
import { useConsoleCapabilities } from '@/lib/useConsoleCapabilities'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from '@/components/shadcn/sheet'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { Notice, SoftCard, SoftEmpty, SoftPage, SoftPageHeader, TextAction, TintTag } from '@/components/soft/soft-kit'
import { Download, ShieldCheck, Search } from 'lucide-react'
import {
  adminErrorText, downloadAuditExport, listAuditEvents, verifyAuditChain,
  type AuditEventFilters, type AuditEventRow, type ChainReportRow,
} from '@/lib/api-helpers'
import { BusyButton, CopyButton, ErrorNote, Field, ListSkeleton } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'

interface FilterDraft {
  key_prefix: string
  /** `''` (every event) or `configuration` (settings writes). */
  type: string
  actor_id: string
  target_id: string
  organization_id: string
  since: string
  until: string
}
const NO_FILTERS: FilterDraft = { key_prefix: '', type: '', actor_id: '', target_id: '', organization_id: '', since: '', until: '' }

/** The `datetime-local` value is local time; the API wants RFC 3339. */
function toIso(local: string): string | undefined {
  if (!local) return undefined
  const d = new Date(local)
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString()
}

function toFilters(d: FilterDraft): AuditEventFilters {
  return {
    key_prefix: d.key_prefix.trim() || undefined,
    type: d.type || undefined,
    actor_id: d.actor_id.trim() || undefined,
    target_id: d.target_id.trim() || undefined,
    organization_id: d.organization_id.trim() || undefined,
    since: toIso(d.since),
    until: toIso(d.until),
  }
}

function resultChip(result: string | null) {
  if (!result) return <span className="text-[13px] text-[var(--soft-muted)]">-</span>
  const ok = result.toLowerCase() === 'success'
  return <TintTag tone={ok ? 'positive' : 'error'}>{result}</TintTag>
}

function shortId(id: string) {
  return id.length > 13 ? `${id.slice(0, 8)}…` : id
}

function actorLabel(e: AuditEventRow) {
  if (!e.actor) return <span className="text-[var(--soft-muted)]">system</span>
  return <span title={e.actor.id}>{e.actor.name || shortId(e.actor.id)} <span className="text-[var(--soft-muted)]">({e.actor.type})</span></span>
}

function targetLabel(e: AuditEventRow) {
  if (e.targets.length === 0) return <span className="text-[var(--soft-muted)]">-</span>
  const t = e.targets[0]
  return <span title={t.id}>{t.type}: {t.name || shortId(t.id)}{e.targets.length > 1 && <span className="text-[var(--soft-muted)]"> +{e.targets.length - 1}</span>}</span>
}

function Row({ label, value, mono }: { label: string; value?: React.ReactNode; mono?: boolean }) {
  if (value === undefined || value === null || value === '') return null
  return (
    <div className="grid grid-cols-[7rem_1fr] gap-3 py-2">
      <dt className="text-[13px] leading-5 text-[var(--soft-muted)]">{label}</dt>
      <dd className={`m-0 break-all text-[13px] leading-5 ${mono ? 'font-mono' : ''}`}>{value}</dd>
    </div>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section>
      <h3 className="m-0 mb-1 text-[15px] font-semibold leading-5">{title}</h3>
      <dl className="m-0 divide-y divide-[var(--soft-line)]">{children}</dl>
    </section>
  )
}

function EventDetails({ e }: { e: AuditEventRow }) {
  const ctx = e.context
  return (
    <div className="flex flex-col gap-5">
      <Section title="Event">
        <Row label="Key" value={e.key} mono />
        <Row label="Time" value={new Date(e.timestamp).toLocaleString('en-IN')} />
        <Row label="Result" value={e.result} />
        <Row label="Error" value={e.error} />
        <Row label="Event ID" value={e.id} mono />
        <Row label="Details" value={e.details} />
      </Section>
      <Section title="Actor">
        {e.actor ? (
          <>
            <Row label="Type" value={e.actor.type} />
            <Row label="Name" value={e.actor.name} />
            <Row label="ID" value={e.actor.id} mono />
          </>
        ) : <Row label="Actor" value="System (no actor recorded)" />}
      </Section>
      <Section title={`Targets (${e.targets.length})`}>
        {e.targets.length === 0 && <Row label="Targets" value="None" />}
        {e.targets.map((t, i) => (
          <Row key={`${t.id}-${i}`} label={t.type} value={<>{t.name && <span className="block">{t.name}</span>}<span className="font-mono">{t.id}</span></>} />
        ))}
        <Row label="Organization" value={e.organization_id} mono />
        <Row label="User" value={e.user_id} mono />
      </Section>
      <Section title="Context">
        <Row label="IP address" value={ctx.ip} mono />
        <Row label="User agent" value={ctx.user_agent} />
        <Row label="Request ID" value={ctx.request_id} mono />
        <Row label="Client ID" value={ctx.client_id} mono />
        <Row label="Session ID" value={ctx.session_id} mono />
        <Row label="Location" value={ctx.location ? JSON.stringify(ctx.location) : undefined} />
        {!ctx.ip && !ctx.user_agent && !ctx.request_id && !ctx.client_id && !ctx.session_id && !ctx.location && <Row label="Context" value="None recorded" />}
      </Section>
      <section>
        <h3 className="m-0 mb-1 text-[15px] font-semibold leading-5">Metadata</h3>
        {e.metadata
          ? <pre className="m-0 overflow-x-auto whitespace-pre-wrap break-all rounded-2xl bg-[var(--soft-tray)] p-3 font-mono text-[12px] leading-5">{JSON.stringify(e.metadata, null, 2)}</pre>
          : <p className="m-0 text-[13px] text-[var(--soft-muted)]">None</p>}
      </section>
      <Section title="Chain">
        <Row label="Hash" value={e.hash ?? 'Not chained (written before the chain existed)'} mono />
        <Row label="Previous hash" value={e.prev_hash} mono />
      </Section>
    </div>
  )
}

export default function AuditLogs() {
  const [{ user: me }] = useAuth()
  const capabilities = useConsoleCapabilities()
  // Reading the log is Support; exporting it is Admin.
  const canExport = can(me?.role, 'audit.export', capabilities)
  const [draft, setDraft] = useState<FilterDraft>(NO_FILTERS)
  const [applied, setApplied] = useState<AuditEventFilters>({})
  const [events, setEvents] = useState<AuditEventRow[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [moreLoading, setMoreLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<AuditEventRow | null>(null)
  const [exporting, setExporting] = useState<'csv' | 'json' | null>(null)
  const [exportNote, setExportNote] = useState<string | null>(null)
  const [verifying, setVerifying] = useState(false)
  const [report, setReport] = useState<{ report: ChainReportRow; window: string } | null>(null)

  const load = useCallback((filters: AuditEventFilters) => {
    setLoading(true)
    setError(null)
    listAuditEvents(filters)
      .then((page) => { setEvents(page.events); setCursor(page.next_cursor) })
      .catch((err) => { setEvents([]); setCursor(null); setError(adminErrorText(err)) })
      .finally(() => setLoading(false))
  }, [])
  useEffect(() => { load(applied) }, [applied, load])

  const apply = (e?: React.FormEvent) => {
    e?.preventDefault()
    setApplied(toFilters(draft))
  }
  const clear = () => { setDraft(NO_FILTERS); setApplied({}) }
  const set = (k: keyof FilterDraft, v: string) => setDraft((d) => ({ ...d, [k]: v }))
  const hasFilters = Object.values(applied).some(Boolean)

  const more = async () => {
    setMoreLoading(true)
    try {
      const page = await listAuditEvents(applied, cursor)
      setEvents((rows) => [...rows, ...page.events])
      setCursor(page.next_cursor)
    } catch (err) { setError(adminErrorText(err)) }
    setMoreLoading(false)
  }

  const exportFile = async (format: 'csv' | 'json') => {
    setExporting(format)
    setExportNote(null)
    setError(null)
    try {
      const truncated = await downloadAuditExport(applied, format)
      setExportNote(truncated ? 'The file holds the newest 10,000 matching events; more match. Narrow the date range and export again.' : null)
    } catch (err) { setError(adminErrorText(err)) }
    setExporting(null)
  }

  const verify = async () => {
    setVerifying(true)
    setReport(null)
    setError(null)
    try {
      const r = await verifyAuditChain(applied.since, applied.until)
      const window = applied.since || applied.until
        ? `${applied.since ? new Date(applied.since).toLocaleString('en-IN') : 'start of log'} to ${applied.until ? new Date(applied.until).toLocaleString('en-IN') : 'newest event'}`
        : 'whole log'
      setReport({ report: r, window })
    } catch (err) { setError(adminErrorText(err)) }
    setVerifying(false)
  }

  const filtersActive = hasFilters || Object.values(draft).some((v) => v)

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Audit logs"
        subtitle="What happened, who did it, and a chain that shows nothing was altered"
        actions={(
          <>
            <BusyButton variant="outline" onClick={verify} busy={verifying}><ShieldCheck /> Verify chain</BusyButton>
            {canExport && <BusyButton variant="outline" onClick={() => exportFile('csv')} busy={exporting === 'csv'}><Download /> Export CSV</BusyButton>}
            {canExport && <BusyButton variant="outline" onClick={() => exportFile('json')} busy={exporting === 'json'}><Download /> Export JSON</BusyButton>}
          </>
        )}
      />

      <SoftCard>
        <form onSubmit={apply} className="flex flex-col gap-4">
          <div className="grid grid-cols-2 gap-3 xl:grid-cols-3">
            <Field label="Event key prefix"><Input placeholder="Interaction.SignIn" value={draft.key_prefix} onChange={(e) => set('key_prefix', e.target.value)} /></Field>
            <Field label="Event type">
              <select
                value={draft.type}
                onChange={(e) => set('type', e.target.value)}
                className="h-10 w-full rounded-md border border-input bg-transparent px-3 text-[14px]"
              >
                <option value="">Every event</option>
                <option value="configuration">Configuration changes</option>
              </select>
            </Field>
            <Field label="Actor ID"><Input value={draft.actor_id} onChange={(e) => set('actor_id', e.target.value)} /></Field>
            <Field label="Target ID"><Input value={draft.target_id} onChange={(e) => set('target_id', e.target.value)} /></Field>
            <Field label="Organization ID"><Input value={draft.organization_id} onChange={(e) => set('organization_id', e.target.value)} /></Field>
            <Field label="Since"><Input type="datetime-local" value={draft.since} onChange={(e) => set('since', e.target.value)} /></Field>
            <Field label="Until"><Input type="datetime-local" value={draft.until} onChange={(e) => set('until', e.target.value)} /></Field>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit"><Search /> Apply filters</Button>
            <TextAction onClick={clear} disabled={!filtersActive} className="disabled:pointer-events-none disabled:opacity-50">Clear</TextAction>
          </div>
        </form>
      </SoftCard>

      <ErrorNote message={error} />
      {exportNote && <Notice tone="warning">{exportNote}</Notice>}

      {report && (
        <Notice tone={report.report.ok ? 'positive' : 'error'} title={report.report.ok ? 'Chain verified' : 'Chain broken'}>
          <span className="block">Window: {report.window}. {fmt.number(report.report.checked)} chained rows checked, {fmt.number(report.report.unchained)} without a hash (not verified).</span>
          {report.report.first_break && (
            <span className="mt-1 block">First break: <code className="text-[13px]">{report.report.first_break.reason}</code> at {new Date(report.report.first_break.timestamp).toLocaleString('en-IN')}, event <code className="text-[13px]">{report.report.first_break.id}</code>.</span>
          )}
          {report.report.head_matches !== null && (
            <span className="block">Newest row {report.report.head_matches ? 'matches' : 'does not match'} the stored chain head.</span>
          )}
          {report.report.truncated && <span className="block">Stopped at the row limit; narrow the date range to check the rest.</span>}
        </Notice>
      )}

      {loading ? <ListSkeleton rows={8} label="Loading audit events" /> :
        events.length === 0 ? <SoftEmpty title={error ? 'Could not load events' : 'No audit events match'}>{error ? 'See the message above.' : 'Widen the date range or clear a filter.'}</SoftEmpty> : (
          <div className="flex flex-col gap-3">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Time</TableHead>
                  <TableHead>Event</TableHead>
                  <TableHead>Result</TableHead>
                  <TableHead>Actor</TableHead>
                  <TableHead className="hidden lg:table-cell">Target</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {events.map((ev) => (
                  <TableRow key={ev.id} className="cursor-pointer" onClick={() => setSelected(ev)}>
                    <TableCell className="text-[14px]" title={new Date(ev.timestamp).toLocaleString('en-IN')}>{fmt.datetime(ev.timestamp)}</TableCell>
                    <TableCell>
                      <button type="button" className="cursor-pointer rounded-md text-left text-[15px] font-medium outline-none hover:text-[var(--primary-text)] focus-visible:ring-2 focus-visible:ring-[var(--primary-fill)]" onClick={(e) => { e.stopPropagation(); setSelected(ev) }}>{ev.key}</button>
                    </TableCell>
                    <TableCell>{resultChip(ev.result)}</TableCell>
                    <TableCell className="max-w-[14rem] truncate text-[14px]">{actorLabel(ev)}</TableCell>
                    <TableCell className="hidden max-w-[16rem] truncate text-[14px] lg:table-cell">{targetLabel(ev)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {cursor && (
              <div className="flex justify-center"><BusyButton variant="outline" onClick={more} busy={moreLoading}>Load more</BusyButton></div>
            )}
          </div>
        )}

      <Sheet open={!!selected} onOpenChange={(o) => { if (!o) setSelected(null) }}>
        <SheetContent className="w-full overflow-y-auto data-[side=right]:sm:max-w-md">
          <SheetHeader>
            <SheetTitle className="break-all pr-10 text-[18px] leading-6 font-semibold">{selected?.key ?? 'Event'}</SheetTitle>
          </SheetHeader>
          <div className="px-4">{selected && <EventDetails e={selected} />}</div>
          <SheetFooter className="flex-row items-center justify-between">
            {selected && <span className="flex items-center gap-1"><CopyButton text={JSON.stringify(selected, null, 2)} label="Copy event JSON" /><span className="text-[13px] text-[var(--soft-muted)]">Copy as JSON</span></span>}
            <Button variant="outline" onClick={() => setSelected(null)}>Close</Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </SoftPage>
  )
}
