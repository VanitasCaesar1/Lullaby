import { useCallback, useEffect, useRef, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { ChevronDown, ChevronUp, RotateCcw, ScanSearch } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import {
  CardTitleRow, EmptyState, Notice, Skeleton, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftRows, SoftSection, TextAction, TintTag,
} from '@/components/soft/soft-kit'
import { ConfirmDialog } from '@/components/dashboard/shared'
import {
  adminErrorText, AdminApiError, getAuthzOutbox, getReconcileRun, retryAuthzOutboxRow, startAuthzReconcile,
} from '@/lib/api-helpers'
import { can } from '@/lib/consoleRoles'
import { useConsoleCapabilities } from '@/lib/useConsoleCapabilities'
import { useAuth } from '@/lib/auth'
import { fmt } from '@/lib/utils'
import {
  DETAIL_ROWS_SHOWN, groupSentence, isNewRun, kindLabel, modeLabel, POLL_GIVE_UP_MS, POLL_INTERVAL_MS, READ_CAPABILITY,
  REPAIR_CAPABILITY, REPAIR_PURPOSE, runVerdict, shortId, sortGroups, WRITER_CHECKLIST,
  type FailedOutboxRow, type OutboxStatus, type ReconcileReport,
} from '@/lib/permissionsSync'

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))
const isNotFound = (err: unknown) => err instanceof AdminApiError && err.status === 404

/**
 * Permissions sync: the optional OpenFGA mirror of organizations, memberships and global roles. Shown only when
 * the server has it configured (otherwise it says so and asks for nothing more). Shows whether the writer is on and
 * whether a reconcile applies what it finds, the failed queue rows (each can be put back), and the report of the
 * latest reconcile: what turning the writer on would write and delete. The report-only check reads OpenFGA and
 * changes nothing. Both writes need Admin and a `console_authz_repair` step-up proof. The rules are in
 * `lib/permissionsSync.ts`; the order to turn the writer on is the checklist at the bottom.
 */
export default function PermissionsSync({ pollMs = POLL_INTERVAL_MS }: { pollMs?: number } = {}) {
  const [auth] = useAuth()
  const role = auth.user?.role
  const capabilities = useConsoleCapabilities()
  const allowed = can(role, READ_CAPABILITY, capabilities)
  const mayRepair = can(role, REPAIR_CAPABILITY, capabilities)

  const [status, setStatus] = useState<OutboxStatus | null>(null)
  const [report, setReport] = useState<ReconcileReport | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ tone: 'positive' | 'warning'; text: string } | null>(null)
  const [confirmCheck, setConfirmCheck] = useState(false)
  const [retrying, setRetrying] = useState<FailedOutboxRow | null>(null)
  const [busy, setBusy] = useState(false)
  const [dialogError, setDialogError] = useState<string | null>(null)
  const [checking, setChecking] = useState(false)
  const [showDetail, setShowDetail] = useState(false)
  const alive = useRef(true)
  // Set true again on mount: React StrictMode runs the cleanup once before the real mount.
  useEffect(() => { alive.current = true; return () => { alive.current = false } }, [])

  const load = useCallback(async () => {
    try {
      const [s, r] = await Promise.all([
        getAuthzOutbox(),
        getReconcileRun('latest').catch((err) => { if (isNotFound(err)) return null; throw err }),
      ])
      if (!alive.current) return
      setStatus(s); setReport(r); setLoadError(null)
    } catch (err) {
      if (alive.current) setLoadError(adminErrorText(err))
    }
  }, [])
  useEffect(() => { if (allowed) void load() }, [allowed, load])

  /** Ask for the latest run until one newer than `baseline` shows, or give up after two minutes. */
  const waitForRun = async (baseline: number | null) => {
    const deadline = Date.now() + POLL_GIVE_UP_MS
    while (alive.current && Date.now() < deadline) {
      await sleep(pollMs)
      if (!alive.current) return
      try {
        const latest = await getReconcileRun('latest')
        if (isNewRun(latest.run.id, baseline)) {
          setReport(latest)
          setChecking(false)
          setNotice({ tone: 'positive', text: 'The check finished. Nothing was changed.' })
          getAuthzOutbox().then((s) => alive.current && setStatus(s)).catch(() => {})
          return
        }
      } catch (err) {
        if (!isNotFound(err)) break
      }
    }
    if (alive.current) {
      setChecking(false)
      setNotice({ tone: 'warning', text: 'The check has not shown up yet. It may still be running; reload in a minute.' })
    }
  }

  const runCheck = async (proof?: string) => {
    setBusy(true); setDialogError(null)
    const baseline = report?.run.id ?? status?.reconcile.last?.id ?? null
    try {
      await startAuthzReconcile(true, proof)
      setConfirmCheck(false)
      setNotice(null)
      setChecking(true)
      void waitForRun(baseline)
    } catch (err) {
      setDialogError(adminErrorText(err))
    } finally { setBusy(false) }
  }

  const retry = async (proof?: string) => {
    if (!retrying) return
    setBusy(true); setDialogError(null)
    try {
      await retryAuthzOutboxRow(retrying.id, proof)
      setRetrying(null)
      setNotice({ tone: 'positive', text: `Row ${retrying.id} is queued again. The worker picks it up shortly.` })
      void load()
    } catch (err) {
      setDialogError(adminErrorText(err))
    } finally { setBusy(false) }
  }

  const header = (
    <SoftPageHeader
      title="Permissions sync"
      subtitle="The OpenFGA mirror: what is queued, what failed, and what a reconcile would change."
      actions={allowed && status?.configured && mayRepair ? (
        <Button onClick={() => { setDialogError(null); setConfirmCheck(true) }} disabled={checking}>
          <ScanSearch /> {checking ? 'Checking...' : 'Run report-only check'}
        </Button>
      ) : undefined}
    />
  )

  if (!capabilities) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <div role="status" aria-busy="true" aria-label="Loading permissions sync" className="flex flex-col gap-4">
          <Skeleton className="h-32" />
        </div>
      </SoftPage>
    )
  }
  if (!allowed) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <Notice tone="info" title="Not available for your role">Permissions sync is for console Admins and Owners.</Notice>
      </SoftPage>
    )
  }
  if (loadError) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <ErrorMessage error={`Couldn't load permissions sync: ${loadError}`} />
      </SoftPage>
    )
  }
  if (!status) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <div role="status" aria-busy="true" aria-label="Loading permissions sync" className="flex flex-col gap-4">
          <Skeleton className="h-40" />
          <Skeleton className="h-56" />
        </div>
      </SoftPage>
    )
  }

  if (!status.configured) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <Notice tone="info" title="OpenFGA mirror not configured">
          This server doesn't mirror to OpenFGA. Add an [openfga] section to its configuration to turn it on.
        </Notice>
      </SoftPage>
    )
  }

  const last = status.reconcile.last
  const groups = report ? sortGroups(report.groups) : []
  const tuples = report?.detail.tuples ?? []
  return (
    <SoftPage className="soft-skin">
      {header}

      {notice && <Notice tone={notice.tone}>{notice.text}</Notice>}
      {checking && <Notice tone="info" title="Checking">Reading OpenFGA. This takes a few seconds; the report appears below.</Notice>}

      <SoftSection title="Status" footnote="Writer on with apply off still sends explicit changes to OpenFGA; a reconcile then only records what it would write and delete.">
        <div className="grid gap-6 lg:grid-cols-2">
            <div className="min-w-0">
              <CardTitleRow title="Writer" subtitle="Whether this server writes to OpenFGA at all." />
              <SoftRows
                className="mt-2"
                rows={[
                  { label: 'Writer', value: <TintTag tone={status.writer_enabled ? 'positive' : 'neutral'}>{status.writer_enabled ? 'On' : 'Off'}</TintTag> },
                  {
                    label: 'Reconcile apply',
                    hint: status.reconcile_apply ? 'A reconcile queues what it finds, deletes included.' : 'A reconcile only reports.',
                    value: <TintTag tone={status.reconcile_apply ? 'warning' : 'neutral'}>{status.reconcile_apply ? 'On' : 'Off'}</TintTag>,
                  },
                  { label: 'Pending', value: fmt.number(status.pending) },
                  { label: 'Processing', value: fmt.number(status.processing) },
                  { label: 'Failed', value: status.failed > 0 ? <TintTag tone="error">{fmt.number(status.failed)}</TintTag> : fmt.number(status.failed) },
                ]}
              />
            </div>
            <div className="min-w-0">
              <CardTitleRow title="Last reconcile" subtitle="The newest run, scheduled or started here." />
              {last ? (
                <SoftRows
                  className="mt-2"
                  rows={[
                    { label: 'Mode', value: <TintTag tone={modeLabel(last.mode).tone}>{modeLabel(last.mode).label}</TintTag> },
                    { label: 'Finished', value: fmt.datetime(last.finished_at) },
                    { label: 'Keys checked', value: fmt.number(last.keys_checked) },
                    { label: 'Keys drifted', value: fmt.number(last.keys_drifted) },
                    { label: 'Last unclean run', value: status.reconcile.last_unclean_at ? fmt.datetime(status.reconcile.last_unclean_at) : 'Never' },
                    { label: 'First run', value: status.reconcile.first_run_at ? fmt.datetime(status.reconcile.first_run_at) : '-' },
                  ]}
                />
              ) : (
                <EmptyState compact className="mt-3" title="No reconcile has run yet" />
              )}
              {last?.error && <Notice tone="error" className="mt-3" title="The run failed">{last.error}</Notice>}
            </div>
        </div>
      </SoftSection>

      <SoftSection
        title="Failed rows"
        footnote={status.failed > status.failed_rows.length
          ? `Showing the newest ${status.failed_rows.length} of ${fmt.number(status.failed)}. A retry puts the row back in the queue once the cause is fixed.`
          : 'A retry puts the row back in the queue once the cause is fixed.'}
      >
        {status.failed_rows.length === 0 ? (
          <EmptyState compact title="Nothing has failed">Every queued change was written, or is waiting its turn.</EmptyState>
        ) : (
          <SoftList>
            {status.failed_rows.map((row) => (
              <SoftListRow
                key={row.id}
                className="min-h-14"
                title={`${kindLabel(row.kind)} · row ${row.id}`}
                subtitle={[
                  row.organization_id ? `org ${shortId(row.organization_id)}` : null,
                  row.user_id ? `user ${shortId(row.user_id)}` : null,
                  `${row.attempts} ${row.attempts === 1 ? 'attempt' : 'attempts'}`,
                  row.last_error,
                ].filter(Boolean).join(' · ')}
                trailing={mayRepair ? (
                  <Button
                    variant="outline"
                    aria-label={`Retry row ${row.id}`}
                    onClick={() => { setDialogError(null); setRetrying(row) }}
                  >
                    <RotateCcw /> Retry
                  </Button>
                ) : undefined}
              />
            ))}
          </SoftList>
        )}
      </SoftSection>

      <SoftSection
        title="Latest report"
        footnote="Counted over every drifted key. A delete is a tuple OpenFGA has and the tables don't; applying would remove it."
      >
        {!report ? (
          <EmptyState compact title="No report yet">Run the report-only check to see what OpenFGA and the tables disagree on.</EmptyState>
        ) : (
          <>
            <ReportSummary report={report} />
            {groups.length === 0 ? (
              <EmptyState compact title="No relation differs" />
            ) : (
              <SoftList aria-label="Drift by relation">
                {groups.map((g) => (
                  <SoftListRow
                    key={g.relation}
                    className="min-h-14"
                    title={<code className="font-mono text-body-sm">{g.relation}</code>}
                    subtitle={<span className={g.would_delete > 0 ? 'font-semibold text-[var(--lx-danger-fg)]' : undefined}>{groupSentence(g)}</span>}
                    trailing={g.would_delete > 0 ? <TintTag tone="error">{fmt.number(g.would_delete)} to delete</TintTag> : undefined}
                  />
                ))}
              </SoftList>
            )}
            {tuples.length > 0 && (
              <div className="flex flex-col gap-3">
                <div>
                  <TextAction aria-expanded={showDetail} onClick={() => setShowDetail((v) => !v)}>
                    {showDetail ? <ChevronUp className="size-4" /> : <ChevronDown className="size-4" />}
                    {showDetail ? 'Hide tuples' : `Show tuples (${fmt.number(Math.min(tuples.length, DETAIL_ROWS_SHOWN))} of ${fmt.number(tuples.length)})`}
                  </TextAction>
                </div>
                {showDetail && (
                  <>
                    <Table className="min-w-[44rem]">
                      <TableHeader>
                        <TableRow>
                          <TableHead>Action</TableHead>
                          <TableHead>Relation</TableHead>
                          <TableHead>Object</TableHead>
                          <TableHead>User</TableHead>
                          <TableHead>Org</TableHead>
                          <TableHead>Account</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {tuples.slice(0, DETAIL_ROWS_SHOWN).map((t, i) => (
                          <TableRow key={`${t.relation}-${t.object}-${t.user}-${t.action}-${i}`}>
                            <TableCell><TintTag tone={t.action === 'delete' ? 'error' : 'positive'}>{t.action}</TintTag></TableCell>
                            <TableCell><code className="text-label">{t.relation}</code></TableCell>
                            <TableCell><code className="text-label">{t.object}</code></TableCell>
                            <TableCell><code className="text-label">{t.user}</code></TableCell>
                            <TableCell><code className="text-label">{shortId(t.organization_id)}</code></TableCell>
                            <TableCell><code className="text-label">{shortId(t.user_id)}</code></TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                    <p className="m-0 px-1 text-label leading-5 text-[var(--lx-fg-muted)]">
                      {tuples.length > DETAIL_ROWS_SHOWN ? `First ${DETAIL_ROWS_SHOWN} of ${fmt.number(tuples.length)} stored tuples. ` : ''}
                      {report.detail.truncated ? `The run drifted on more than ${fmt.number(report.detail.key_cap)} keys, so the list is cut; the groups above count every key. ` : ''}
                      Ids only; kept 90 days.
                    </p>
                  </>
                )}
              </div>
            )}
          </>
        )}
      </SoftSection>

      <SoftSection title="Before turning the writer on" footnote="Read-only. The writer and apply switches are in the server's [openfga] configuration, changed outside this page.">
        <div>
          <ol className="m-0 flex list-none flex-col gap-3.5 p-0">
            {WRITER_CHECKLIST.map((step, i) => (
              <li key={step.title} className="flex items-start gap-3">
                <span aria-hidden className="grid size-7 shrink-0 place-items-center rounded-full bg-[var(--lx-tray)] text-label font-semibold tabular-nums">{i + 1}</span>
                <div className="min-w-0">
                  <p className="m-0 text-body font-semibold leading-6">{step.title}</p>
                  <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">{step.detail}</p>
                </div>
              </li>
            ))}
          </ol>
        </div>
      </SoftSection>

      <ConfirmDialog
        isOpen={confirmCheck}
        title="Run a report-only check"
        confirmLabel="Run check"
        stepUp={REPAIR_PURPOSE}
        danger={false}
        pending={busy}
        error={dialogError}
        onConfirm={runCheck}
        onCancel={() => setConfirmCheck(false)}
      >
        <p>This reads OpenFGA and compares it with this server's tables. It changes nothing in OpenFGA and queues nothing.</p>
        <p>The action is recorded in the audit log.</p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={!!retrying}
        title={retrying ? `Retry row ${retrying.id}` : 'Retry row'}
        confirmLabel="Retry"
        stepUp={REPAIR_PURPOSE}
        danger={false}
        pending={busy}
        error={dialogError}
        onConfirm={retry}
        onCancel={() => { if (!busy) setRetrying(null) }}
      >
        <p>The row goes back in the queue and the worker tries it again. Retry only after the cause (usually OpenFGA being unreachable) is fixed.</p>
        <p>The action is recorded in the audit log.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}

/** The headline of one run: mode, what it means, and the four counts. */
function ReportSummary({ report }: { report: ReconcileReport }) {
  const { run } = report
  const mode = modeLabel(run.mode)
  const verdict = runVerdict(run)
  return (
    <>
      <Notice tone={verdict.tone} title={`${mode.label} · ${fmt.datetime(run.finished_at)}`}>
        {mode.meaning} {verdict.text}
      </Notice>
      {/* Counts on the page ground, split by vertical rules; the outer clip hides the first column's rule. */}
      <div className="overflow-hidden">
        <div role="group" aria-label="Run counts" className="-ms-px grid grid-cols-2 gap-y-6 xl:grid-cols-4">
          <Count label="Keys checked" value={run.keys_checked} />
          <Count label="Keys drifted" value={run.keys_drifted} />
          <Count label="Tuples to write" value={run.tuples_to_write} />
          <Count label="Tuples to delete" value={run.tuples_to_delete} risk={run.tuples_to_delete > 0} />
        </div>
      </div>
    </>
  )
}

function Count({ label, value, risk }: { label: string; value: number; risk?: boolean }) {
  return (
    <div className="flex flex-col gap-1 border-s border-[var(--lx-border)] ps-5">
      <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">{label}</p>
      <p className={`m-0 text-heading font-semibold leading-9 tracking-tight tabular-nums ${risk ? 'text-[var(--lx-danger-fg)]' : 'text-[var(--lx-fg)]'}`}>{fmt.number(value)}</p>
    </div>
  )
}
