import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Checkbox } from '@/components/shadcn/checkbox'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Input } from '@/components/shadcn/input'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/shadcn/sheet'
import { Switch } from '@/components/shadcn/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { EmptyState, Notice, SoftPage, SoftPageHeader, type TagTone, TintTag } from '@/components/soft/soft-kit'
import { Plus, Trash2, Play, Pencil, KeyRound, RotateCcw, RefreshCw, ListChecks, PauseCircle, PlayCircle } from 'lucide-react'
import {
  adminErrorText, createHook, deleteHook, hookUpdateNeedsProof, listHookDeliveries, listHookEvents, listHooks, replayHookDelivery,
  rotateHookSecret, suspendOrgHook, testHook, updateHook,
  type HookDelivery, type HookEventInfo, type HookInput, type HookSubscription,
} from '@/lib/api-helpers'
import { ConfirmDialog, CopyValue, Field, FormDialog, ListSkeleton, ToggleRow, type MintProof } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'
import { describeError } from '@/lib/errors'
import { hookOwner, hooksIn, type OwnerFilter } from '@/lib/hookScope'

// ── Deliveries ──────────────────────────────────────────────────────

function statusTag(status: string) {
  const tone: TagTone = status === 'delivered' ? 'positive' : status === 'failed' ? 'error' : 'warning'
  return <TintTag tone={tone}>{status}</TintTag>
}

function Deliveries({ hook }: { hook: HookSubscription }) {
  const readOnly = hookOwner(hook) === 'organization'

  const [rows, setRows] = useState<HookDelivery[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [moreLoading, setMoreLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [replaying, setReplaying] = useState<string | null>(null)
  const [note, setNote] = useState<string | null>(null)

  const load = useCallback(() => {
    setLoading(true)
    listHookDeliveries(hook.id)
      .then((page) => { setRows(page.deliveries); setCursor(page.next_cursor); setError(null) })
      .catch((err) => setError(adminErrorText(err)))
      .finally(() => setLoading(false))
  }, [hook.id])
  useEffect(() => { load() }, [load])

  const more = async () => {
    setMoreLoading(true)
    try {
      const page = await listHookDeliveries(hook.id, cursor)
      setRows((r) => [...r, ...page.deliveries])
      setCursor(page.next_cursor)
    } catch (err) { setError(adminErrorText(err)) }
    setMoreLoading(false)
  }

  const replay = async (d: HookDelivery) => {
    setReplaying(d.id)
    setNote(null)
    try {
      await replayHookDelivery(hook.id, d.id)
      setNote('Replay queued. It is sent within a few seconds; refresh to see it.')
    } catch (err) { setError(adminErrorText(err)) }
    setReplaying(null)
  }

  return (
    <div className="flex flex-col gap-3 px-4 pb-4">
      <div className="flex items-center justify-between gap-3">
        <p className="m-0 break-all font-mono text-label text-[var(--lx-fg-muted)]">{hook.url}</p>
        <Button variant="outline" onClick={load} disabled={loading} aria-label="Refresh deliveries"><RefreshCw /> Refresh</Button>
      </div>
      <ErrorMessage error={error} />
      {note && <Notice tone="info">{note}</Notice>}
      {loading ? <ListSkeleton rows={4} label="Loading deliveries" /> :
        rows.length === 0 ? <EmptyState title="No deliveries yet">Events sent to this endpoint are listed here.</EmptyState> : (
          <Table className="min-w-[40rem]">
            <TableHeader>
              <TableRow>
                <TableHead>Event</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Attempts</TableHead>
                <TableHead>Response</TableHead>
                <TableHead>Next attempt</TableHead>
                <TableHead>Created</TableHead>
                <TableHead><span className="sr-only">Actions</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((d) => (
                <TableRow key={d.id}>
                  <TableCell>
                    <span className="text-body-sm">{d.event_type}</span>
                    {d.replay_of && <span className="ml-1 text-caption text-[var(--lx-fg-muted)]">replay</span>}
                    {d.last_error && d.status !== 'delivered' && <p className="m-0 max-w-[14rem] truncate text-caption text-[var(--lx-fg-muted)]" title={d.last_error}>{d.last_error}</p>}
                  </TableCell>
                  <TableCell>{statusTag(d.status)}</TableCell>
                  <TableCell className="tabular-nums">{d.attempts}</TableCell>
                  <TableCell><code className="text-label text-[var(--lx-fg-muted)]">{d.status_code ?? '-'}</code></TableCell>
                  <TableCell className="text-body-sm">{d.status === 'pending' && d.next_attempt_at ? fmt.datetime(d.next_attempt_at) : '-'}</TableCell>
                  <TableCell className="text-body-sm">{fmt.relative(d.created_at)}</TableCell>
                  <TableCell className="text-right">
                    {!readOnly && <Button variant="ghost" onClick={() => replay(d)} loading={replaying === d.id} aria-label={`Replay ${d.event_type}`}><RotateCcw /> Replay</Button>}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      {cursor && !loading && (
        <div className="flex justify-center"><Button variant="outline" onClick={more} loading={moreLoading}>Load more</Button></div>
      )}
    </div>
  )
}

// ── Page ────────────────────────────────────────────────────────────

interface FormState {
  id: string | null
  url: string
  description: string
  events: string[]
  include_pii: boolean
  enabled: boolean
}

const NEW_FORM: FormState = { id: null, url: '', description: '', events: [], include_pii: false, enabled: true }

export default function Webhooks() {
  const [catalogue, setCatalogue] = useState<HookEventInfo[]>([])
  const [eventsError, setEventsError] = useState<string | null>(null)
  const [hooks, setHooks] = useState<HookSubscription[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [form, setForm] = useState<FormState | null>(null)
  const [saving, setSaving] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [secret, setSecret] = useState<{ url: string; secret: string; created: boolean } | null>(null)
  const [viewing, setViewing] = useState<HookSubscription | null>(null)
  const [testing, setTesting] = useState<string | null>(null)
  const [testResult, setTestResult] = useState<{ id: string; ok: boolean; text: string } | null>(null)
  const [toRotate, setToRotate] = useState<HookSubscription | null>(null)
  const [toDelete, setToDelete] = useState<HookSubscription | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirmError, setConfirmError] = useState<string | null>(null)
  const [rowError, setRowError] = useState<string | null>(null)
  const [owner, setOwner] = useState<OwnerFilter>('all')
  const [toLift, setToLift] = useState<HookSubscription | null>(null)

  const refresh = useCallback(() => {
    setLoading(true)
    listHooks()
      .then((rows) => { setHooks(rows); setLoadError(null) })
      .catch((err) => setLoadError(adminErrorText(err)))
      .finally(() => setLoading(false))
  }, [])
  useEffect(() => { refresh() }, [refresh])
  const loadEvents = useCallback(() => {
    setEventsError(null)
    listHookEvents()
      .then((rows) => setCatalogue(rows))
      .catch((err) => setEventsError(describeError(err, 'Could not load the event list.')))
  }, [])
  useEffect(() => { loadEvents() }, [loadEvents])

  const openForm = (h?: HookSubscription) => {
    setFormError(null)
    setForm(h ? { id: h.id, url: h.url, description: h.description ?? '', events: h.events, include_pii: h.include_pii, enabled: h.enabled } : NEW_FORM)
  }
  const patch = (p: Partial<FormState>) => setForm((f) => (f ? { ...f, ...p } : f))
  const toggleEvent = (ev: string, on: boolean) =>
    setForm((f) => (f ? { ...f, events: on ? [...f.events, ev] : f.events.filter((e) => e !== ev) } : f))

  // An edit sends the URL and the personal-data switch only when they change: a new URL, or turning personal data on,
  // needs a `console_webhook_change` proof (as creating and deleting do); events, description and on/off need none.
  const original = form?.id ? hooks.find((h) => h.id === form.id) : undefined
  const updateBody: Partial<HookInput> | null = form?.id ? {
    events: form.events,
    enabled: form.enabled,
    description: form.description.trim(),
    ...(form.url.trim() !== original?.url ? { url: form.url.trim() } : {}),
    ...(form.include_pii !== original?.include_pii ? { include_pii: form.include_pii } : {}),
  } : null
  const formNeedsProof = !!form && (updateBody ? hookUpdateNeedsProof(updateBody) : true)

  const submit = async (mintProof: MintProof) => {
    if (!form) return
    setSaving(true)
    setFormError(null)
    const body: HookInput = {
      url: form.url.trim(), events: form.events, include_pii: form.include_pii, enabled: form.enabled,
      description: form.description.trim() || undefined,
    }
    try {
      const proof = formNeedsProof ? await mintProof() : undefined
      if (form.id && updateBody) {
        await updateHook(form.id, updateBody, proof)
      } else {
        const created = await createHook(body, proof)
        setSecret({ url: created.url, secret: created.secret, created: true })
      }
      setForm(null)
      refresh()
    } catch (err) {
      setFormError(adminErrorText(err))
    } finally {
      setSaving(false)
    }
  }

  const setEnabled = async (h: HookSubscription, enabled: boolean) => {
    setRowError(null)
    setHooks((rows) => rows.map((r) => (r.id === h.id ? { ...r, enabled } : r)))
    try { await updateHook(h.id, { enabled }) } catch (err) { setRowError(adminErrorText(err)); refresh() }
  }

  const test = async (h: HookSubscription) => {
    setTesting(h.id)
    setTestResult(null)
    try {
      const res = await testHook(h.id)
      const d = res.delivery
      const detail = d.status_code ? `HTTP ${d.status_code}` : d.last_error ?? 'no response'
      setTestResult({ id: h.id, ok: res.status === 'delivered', text: `Test event ${res.status}: ${detail}` })
    } catch (err) {
      setTestResult({ id: h.id, ok: false, text: adminErrorText(err) })
    }
    setTesting(null)
  }

  const rotate = async (proof?: string) => {
    if (!toRotate) return
    setBusy(true); setConfirmError(null)
    try {
      const res = await rotateHookSecret(toRotate.id, proof)
      setSecret({ url: toRotate.url, secret: res.secret, created: false })
      setToRotate(null)
    } catch (err) { setConfirmError(adminErrorText(err)) }
    setBusy(false)
  }

  const remove = async (proof?: string) => {
    if (!toDelete) return
    setBusy(true); setConfirmError(null)
    try {
      await deleteHook(toDelete.id, proof)
      if (viewing?.id === toDelete.id) setViewing(null)
      setToDelete(null)
      refresh()
    } catch (err) { setConfirmError(adminErrorText(err)) }
    setBusy(false)
  }

  const suspend = async (h: HookSubscription) => {
    setRowError(null)
    try { await suspendOrgHook(h.id, true); refresh() } catch (err) { setRowError(adminErrorText(err)) }
  }

  const lift = async (proof?: string) => {
    if (!toLift) return
    setBusy(true); setConfirmError(null)
    try { await suspendOrgHook(toLift.id, false, proof); setToLift(null); refresh() } catch (err) { setConfirmError(adminErrorText(err)) }
    setBusy(false)
  }

  const shown = hooksIn(hooks, owner)

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Webhooks"
        subtitle="Signed event notifications sent to your endpoints"
        actions={<Button onClick={() => openForm()}><Plus /> Add webhook</Button>}
      />

      <ErrorMessage error={loadError ?? rowError} />

      <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Show webhooks of">
        {([['all', 'All'], ['platform', 'Platform'], ['organization', 'Organizations']] as const).map(([id, label]) => (
          <Button key={id} variant={owner === id ? 'secondary' : 'outline'} aria-pressed={owner === id} onClick={() => setOwner(id)}>{label}</Button>
        ))}
      </div>

      {loading ? <ListSkeleton rows={3} label="Loading webhooks" /> :
        shown.length === 0 && !loadError ? (
          <EmptyState title="No webhooks configured" action={<Button onClick={() => openForm()}><Plus /> Add webhook</Button>}>
            Add an endpoint to be told when users sign up, fail to sign in or are suspended.
          </EmptyState>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-full">Endpoint</TableHead>
                <TableHead className="w-36">Organization</TableHead>
                <TableHead className="w-20">Enabled</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((hook) => (
                <TableRow key={hook.id} className="align-top">
                  <TableCell className="whitespace-normal py-3 align-top">
                    <div className="flex flex-wrap items-center gap-2">
                      <code className="break-all font-mono text-body-sm">{hook.url}</code>
                      {hook.include_pii && <TintTag tone="warning">Includes personal data</TintTag>}
                      {hook.url_masked && <TintTag>Path hidden</TintTag>}
                      {hook.suspended_at && <TintTag tone="error">{hook.suspended_by === 'system' ? 'Suspended automatically' : 'Suspended'}</TintTag>}
                    </div>
                    <p className="m-0 mt-0.5 text-label text-[var(--lx-fg-muted)]">{hook.description ? `${hook.description} · ` : ''}Created {fmt.date(hook.created_at)}</p>
                    <div className="mt-2 flex flex-wrap gap-1">
                      {hook.events.length === 0
                        ? <TintTag>All events</TintTag>
                        : hook.events.map((ev) => <TintTag key={ev} tone="blue">{ev}</TintTag>)}
                    </div>
                    <div className="-ml-3 mt-2 flex flex-wrap items-center gap-0.5">
                      {hookOwner(hook) === 'platform' && <Button variant="ghost" size="sm" onClick={() => test(hook)} loading={testing === hook.id}><Play /> Test</Button>}
                      <Button variant="ghost" size="sm" onClick={() => setViewing(hook)}><ListChecks /> Deliveries</Button>
                      {hookOwner(hook) === 'platform' && <Button variant="ghost" size="sm" onClick={() => openForm(hook)}><Pencil /> Edit</Button>}
                      {hookOwner(hook) === 'platform' && <Button variant="ghost" size="sm" onClick={() => { setConfirmError(null); setToRotate(hook) }}><KeyRound /> Rotate secret</Button>}
                      {hookOwner(hook) === 'organization' && (hook.suspended_at
                        ? <Button variant="ghost" size="sm" onClick={() => { setConfirmError(null); setToLift(hook) }}><PlayCircle /> Lift suspension</Button>
                        : <Button variant="ghost" size="sm" onClick={() => suspend(hook)}><PauseCircle /> Suspend</Button>)}
                      <Button variant="ghost" size="sm" className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]" onClick={() => { setConfirmError(null); setToDelete(hook) }}><Trash2 /> Delete</Button>
                    </div>
                    {testResult && testResult.id === hook.id && (
                      <Notice className="mt-2" tone={testResult.ok ? 'positive' : 'error'}>{testResult.text}</Notice>
                    )}
                  </TableCell>
                  <TableCell className="py-3 align-top text-label">
                    {hook.organization_id
                      ? hook.organization_name
                        ? <span title={hook.organization_id}>{hook.organization_name}</span>
                        : <code title={hook.organization_id} className="font-mono text-label">{hook.organization_id.slice(0, 8)}</code>
                      : <span className="text-[var(--lx-fg-muted)]">Platform</span>}
                  </TableCell>
                  <TableCell className="py-3 align-top">
                    <Switch aria-label={`${hook.enabled ? 'Disable' : 'Enable'} webhook`} checked={hook.enabled} disabled={hookOwner(hook) === 'organization'} onCheckedChange={(v) => setEnabled(hook, v)} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}

      <Sheet open={!!viewing} onOpenChange={(o) => { if (!o) setViewing(null) }}>
        <SheetContent className="w-full overflow-y-auto data-[side=right]:sm:max-w-3xl">
          <SheetHeader>
            <SheetTitle className="text-title-sm leading-6 font-semibold">Deliveries</SheetTitle>
            <SheetDescription>Recent attempts to reach this endpoint, newest first.</SheetDescription>
          </SheetHeader>
          {viewing && <Deliveries hook={viewing} />}
        </SheetContent>
      </Sheet>

      <FormDialog
        open={!!form}
        wide
        title={form?.id ? 'Edit webhook' : 'Add webhook'}
        formId="hook-form"
        submitLabel={form?.id ? 'Save changes' : 'Add webhook'}
        busy={saving}
        error={formError}
        stepUp={formNeedsProof ? 'console_webhook_change' : undefined}
        onSubmit={submit}
        onClose={() => setForm(null)}
      >
        {form && (
          <>
            <Field label="Endpoint URL" hint="https only. The URL is not written to the audit log.">
              <Input type="url" placeholder="https://example.com/webhook" value={form.url} onChange={(e) => patch({ url: e.target.value })} required />
            </Field>
            <Field label="Description (optional)">
              <Input aria-label="Description" maxLength={200} value={form.description} onChange={(e) => patch({ description: e.target.value })} />
            </Field>
            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <p className="m-0 text-body-sm font-medium leading-5">Events {form.events.length === 0 && <span className="font-normal text-[var(--lx-fg-muted)]">(none selected: every event is sent)</span>}</p>
                <div className="flex gap-1">
                  <Button type="button" variant="ghost" onClick={() => patch({ events: catalogue.map((c) => c.event) })} disabled={catalogue.length === 0}>Select all</Button>
                  <Button type="button" variant="ghost" onClick={() => patch({ events: [] })}>Clear</Button>
                </div>
              </div>
              {eventsError && (
                <div className="flex flex-col items-start gap-2">
                  <ErrorMessage error={eventsError} />
                  <Button type="button" variant="outline" onClick={loadEvents}><RefreshCw /> Try again</Button>
                </div>
              )}
              <div className="grid grid-cols-1 gap-x-4 gap-y-3 rounded-2xl bg-[var(--lx-bg-subtle)] p-3.5 sm:grid-cols-2">
                {catalogue.map(({ event: ev, description }) => (
                  <label key={ev} className="flex cursor-pointer items-start gap-2.5">
                    <Checkbox className="mt-0.5" checked={form.events.includes(ev)} onCheckedChange={(on) => toggleEvent(ev, on)} />
                    <span className="min-w-0">
                      <span className="block break-all text-body-sm leading-5">{ev}</span>
                      {description && <span className="block text-caption leading-4 text-[var(--lx-fg-muted)]">{description}</span>}
                    </span>
                  </label>
                ))}
              </div>
            </div>
            <div className="flex flex-col [&>*+*]:border-t [&>*+*]:border-[var(--lx-border)]">
              <ToggleRow label="Include personal data" hint="Adds names, IP addresses, user agents and identifying metadata to payloads. Off: they are removed." checked={form.include_pii} onChange={(v) => patch({ include_pii: v })} />
              <ToggleRow label="Enabled" checked={form.enabled} onChange={(v) => patch({ enabled: v })} />
            </div>
          </>
        )}
      </FormDialog>

      {/* Closed only with the button, so the secret is not dismissed by accident. */}
      <Dialog open={!!secret} onOpenChange={() => { /* closed only with the button */ }}>
        <DialogContent className="sm:max-w-lg" showCloseButton={false}>
          <DialogHeader>
            <DialogTitle className="text-title-sm leading-6 font-semibold">{secret?.created ? 'Webhook created' : 'New signing secret'}</DialogTitle>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            <Notice tone="warning">Copy the secret now. It is shown only once and cannot be read again.</Notice>
            <p className="m-0 break-all text-label text-[var(--lx-fg-muted)]">{secret?.url}</p>
            <CopyValue value={secret?.secret ?? ''} label="Copy secret" data-testid="hook-secret" />
            {!secret?.created && <p className="m-0 text-label text-[var(--lx-fg-muted)]">Deliveries already queued are signed with the new secret when they are next attempted. Update your receiver now.</p>}
          </div>
          <DialogFooter>
            <Button onClick={() => setSecret(null)}>I have copied it</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog isOpen={!!toRotate} title="Rotate signing secret" confirmLabel="Rotate" stepUp="console_secret_rotate" pending={busy} error={confirmError} danger={false} onConfirm={rotate} onCancel={() => setToRotate(null)}>
        <p>Generate a new secret for <span className="break-all font-mono text-label text-[var(--lx-fg)]">{toRotate?.url}</span>? The old secret stops working at once, so your receiver will reject events until it is updated.</p>
      </ConfirmDialog>

      <ConfirmDialog isOpen={!!toLift} title="Lift suspension" confirmLabel="Lift suspension" stepUp="console_webhook_change" pending={busy} error={confirmError} danger={false} onConfirm={lift} onCancel={() => setToLift(null)}>
        <p>Let <span className="break-all font-mono text-label text-[var(--lx-fg)]">{toLift?.url}</span> receive events again? It belongs to an organization, and its failure count starts again.</p>
      </ConfirmDialog>

      <ConfirmDialog isOpen={!!toDelete} title="Delete webhook" confirmLabel="Delete" stepUp="console_webhook_change" pending={busy} error={confirmError} onConfirm={remove} onCancel={() => setToDelete(null)}>
        <p>Delete <span className="break-all font-mono text-label text-[var(--lx-fg)]">{toDelete?.url}</span>? Its delivery history is deleted with it.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
