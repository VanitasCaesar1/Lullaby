import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { KeyRound, ListChecks, Pencil, Play, Plus, RefreshCw, RotateCcw, Trash2, Webhook } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Checkbox } from '@/components/shadcn/checkbox'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Input } from '@/components/shadcn/input'
import { EmptyState, ListSkeleton, Notice, SoftList, SoftListRow, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { ConfirmDialog, CopyValue, Field, FormDialog, ToggleRow, type MintProof } from '@/components/dashboard/shared'
import { ApiError } from '@/lib/api'
import { orgWebhooks, type HookDelivery } from '@/lib/api-helpers'
import { standing } from '@/lib/developerCredentials'
import {
  createRequest, deliveryTone, editBlock, formFrom, isSuspended, MAX_DESCRIPTION_CHARS, NEW_HOOK_FORM, ORG_WEBHOOK_PURPOSE,
  secretFromCreated, secretFromRotated, suspensionNote, testSummary, toggleEvent, updateRequest, webhookBlock,
  type HookForm, type OneTimeWebhookSecret, type OrgWebhook, type OrgWebhookList,
} from '@/lib/orgWebhooks'
import { useAuth } from '@/lib/auth'
import { fmt } from '@/lib/utils'
import { errText } from './orgShared'

/**
 * The organization's own webhooks: signed event notifications for this organization's members, invitations, roles, sign-in
 * and directory changes. Every write needs a fresh passkey or authenticator-app proof for this organization. The rules are
 * in `lib/orgWebhooks.ts`; the server is `handlers/org_webhooks.rs`.
 */

function Deliveries({ orgId, hook, canReplay, onReplay }: { orgId: string; hook: OrgWebhook; canReplay: boolean; onReplay: (d: HookDelivery) => void }) {
  const [rows, setRows] = useState<HookDelivery[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => {
    setLoading(true)
    orgWebhooks.deliveries(orgId, hook.id)
      .then((page) => { setRows(page.deliveries); setCursor(page.next_cursor); setError(null) })
      .catch((err) => setError(errText(err)))
      .finally(() => setLoading(false))
  }, [orgId, hook.id])
  useEffect(() => { load() }, [load])
  const more = async () => {
    try {
      const page = await orgWebhooks.deliveries(orgId, hook.id, cursor)
      setRows((r) => [...r, ...page.deliveries]); setCursor(page.next_cursor)
    } catch (err) { setError(errText(err)) }
  }
  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-3">
        <p className="m-0 break-all font-mono text-label text-[var(--lx-fg-muted)]">{hook.url}</p>
        <Button variant="outline" onClick={load} disabled={loading} aria-label="Refresh deliveries"><RefreshCw /> Refresh</Button>
      </div>
      <ErrorMessage error={error} />
      {!loading && rows.length === 0 ? <EmptyState title="No deliveries yet">Events sent to this endpoint are listed here.</EmptyState> : (
        <Tray>
          <SoftList>
            {rows.map((d) => (
              <SoftListRow
                key={d.id}
                title={<span className="text-body-sm">{d.event_type}{d.replay_of ? <span className="ml-1 text-caption text-[var(--lx-fg-muted)]">replay</span> : null}</span>}
                subtitle={<span>{fmt.relative(d.created_at)} · {d.attempts} attempt{d.attempts === 1 ? '' : 's'}{d.status_code ? ` · HTTP ${d.status_code}` : ''}{d.last_error && d.status !== 'delivered' ? ` · ${d.last_error}` : ''}</span>}
                trailing={(
                  <span className="flex items-center gap-2">
                    <TintTag tone={deliveryTone(d.status)}>{d.status}</TintTag>
                    {canReplay && <Button variant="ghost" size="sm" aria-label={`Replay ${d.event_type}`} onClick={() => onReplay(d)}><RotateCcw /> Replay</Button>}
                  </span>
                )}
              />
            ))}
          </SoftList>
        </Tray>
      )}
      {cursor && <div className="flex justify-center"><Button variant="outline" onClick={more}>Load more</Button></div>}
    </div>
  )
}

export function OrgWebhooksSection({ orgId, myScopes }: { orgId: string; myScopes: string[] }) {
  const [auth] = useAuth()
  const who = standing(myScopes, auth.isAdmin)
  const block = webhookBlock(who)
  const canWrite = who === 'seat'

  const [data, setData] = useState<OrgWebhookList | null>(null)
  const [loading, setLoading] = useState(true)
  const [refused, setRefused] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [secret, setSecret] = useState<OneTimeWebhookSecret | null>(null)

  const [form, setForm] = useState<{ id: string | null; values: HookForm } | null>(null)
  const [formError, setFormError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [rotate, setRotate] = useState<OrgWebhook | null>(null)
  const [remove, setRemove] = useState<OrgWebhook | null>(null)
  const [test, setTest] = useState<OrgWebhook | null>(null)
  const [viewing, setViewing] = useState<OrgWebhook | null>(null)
  const [replay, setReplay] = useState<{ hook: OrgWebhook; delivery: HookDelivery } | null>(null)
  const [confirmError, setConfirmError] = useState<string | null>(null)
  const [testResult, setTestResult] = useState<{ id: string; ok: boolean; text: string } | null>(null)

  const load = useCallback(() => {
    setError('')
    orgWebhooks.list(orgId)
      .then((d) => { setData(d); setRefused(false) })
      .catch((err) => {
        if (err instanceof ApiError && err.status === 403) setRefused(true)
        else setError(errText(err))
      })
      .finally(() => setLoading(false))
  }, [orgId])
  useEffect(() => { load() }, [load])

  const allowed = data?.allowed_events ?? []
  const canPersonal = data?.can_send_personal_data ?? false
  const hooks = data?.webhooks ?? []
  const atLimit = data ? hooks.length >= data.limit : false
  const editing = form?.id ? hooks.find((h) => h.id === form.id) : undefined
  const locked = editing ? editBlock(editing, canPersonal) : null

  const patch = (p: Partial<HookForm>) => setForm((f) => (f ? { ...f, values: { ...f.values, ...p } } : f))

  const submit = async (mintProof: MintProof) => {
    if (!form) return
    setFormError(null)
    const built = editing ? updateRequest(editing, form.values, allowed, canPersonal) : createRequest(form.values, allowed, canPersonal)
    if (!built.ok) { setFormError(built.error); return }
    setBusy(true)
    try {
      const proof = await mintProof()
      if (editing) {
        await orgWebhooks.update(orgId, editing.id, built.body, proof)
        setSuccess('Webhook saved.')
      } else {
        const created = await orgWebhooks.create(orgId, built.body as Parameters<typeof orgWebhooks.create>[1], proof)
        setSecret(secretFromCreated(created).secret)
      }
      setForm(null)
      load()
    } catch (err) { setFormError(errText(err)) } finally { setBusy(false) }
  }

  const doRotate = async (proof?: string) => {
    if (!rotate) return
    setBusy(true); setConfirmError(null)
    try {
      const res = await orgWebhooks.rotateSecret(orgId, rotate.id, proof)
      setSecret(secretFromRotated(rotate, res.secret)); setRotate(null)
    } catch (err) { setConfirmError(errText(err)) } finally { setBusy(false) }
  }

  const doRemove = async (proof?: string) => {
    if (!remove) return
    setBusy(true); setConfirmError(null)
    try {
      await orgWebhooks.remove(orgId, remove.id, proof)
      setSuccess('Webhook deleted. Its delivery history is deleted with it.')
      setRemove(null); load()
    } catch (err) { setConfirmError(errText(err)) } finally { setBusy(false) }
  }

  const doTest = async (proof?: string) => {
    if (!test) return
    setBusy(true); setConfirmError(null)
    try {
      const res = await orgWebhooks.test(orgId, test.id, proof)
      setTestResult({ id: test.id, ok: res.status === 'delivered', text: testSummary(res.status, res.delivery.status_code, res.delivery.last_error) })
      setTest(null)
    } catch (err) { setConfirmError(errText(err)) } finally { setBusy(false) }
  }

  const doReplay = async (proof?: string) => {
    if (!replay) return
    setBusy(true); setConfirmError(null)
    try {
      await orgWebhooks.replay(orgId, replay.hook.id, replay.delivery.id, proof)
      setSuccess('Replay queued. It is sent within a few seconds; refresh the deliveries to see it.')
      setReplay(null)
    } catch (err) { setConfirmError(errText(err)) } finally { setBusy(false) }
  }

  if (loading) return <ListSkeleton rows={3} />
  if (refused) {
    return (
      <Notice tone="info" title="Managed by a seat in this organization">
        Webhooks are managed by an Owner or Admin who holds a seat in this organization itself. A seat in a parent organization does not carry over.
      </Notice>
    )
  }

  return (
    <>
      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />
      <SoftSection
        title="Webhooks"
        footnote="Lullaby sends a signed HTTPS request to your endpoint when something changes in this organization: members, invitations, roles, sign-in and directory settings, and security notices for owners. A child organization's events reach its parent's webhooks, carrying the child's id."
      >
        {block && <Notice tone="info" className="mb-3">{block}</Notice>}
        <div className="mb-3 flex justify-end">
          <Button disabled={!canWrite || atLimit} title={block ?? (atLimit ? `An organization may have ${data?.limit} webhooks.` : undefined)} onClick={() => { setFormError(null); setForm({ id: null, values: NEW_HOOK_FORM }) }}>
            <Plus /> Add webhook
          </Button>
        </div>
        {hooks.length === 0 ? (
          <EmptyState title="No webhooks">Add an endpoint to hear about changes in this organization without polling.</EmptyState>
        ) : (
          <div className="flex flex-col gap-3">
            {hooks.map((h) => (
              <Tray key={h.id}>
                <div className="flex flex-col gap-2 p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <Webhook size={16} aria-hidden />
                    <code className="break-all font-mono text-body-sm">{h.url}</code>
                    {!h.enabled && <TintTag tone="neutral">Off</TintTag>}
                    {isSuspended(h) && <TintTag tone="error">Suspended</TintTag>}
                    {h.include_pii && <TintTag tone="warning">Includes personal data</TintTag>}
                    {h.url_masked && <TintTag>Path hidden</TintTag>}
                  </div>
                  {h.description && <p className="m-0 text-label text-[var(--lx-fg-muted)]">{h.description}</p>}
                  <div className="flex flex-wrap gap-1">{h.events.map((ev) => <TintTag key={ev} tone="blue">{ev}</TintTag>)}</div>
                  {suspensionNote(h) && <Notice tone="warning">{suspensionNote(h)}</Notice>}
                  {testResult?.id === h.id && <Notice tone={testResult.ok ? 'positive' : 'error'}>{testResult.text}</Notice>}
                  <div className="-ml-3 flex flex-wrap items-center gap-0.5">
                    <Button variant="ghost" size="sm" onClick={() => setViewing(h)}><ListChecks /> Deliveries</Button>
                    {canWrite && (
                      <>
                        <Button variant="ghost" size="sm" disabled={!h.enabled || isSuspended(h)} onClick={() => { setConfirmError(null); setTest(h) }}><Play /> Test</Button>
                        <Button variant="ghost" size="sm" onClick={() => { setFormError(null); setForm({ id: h.id, values: formFrom(h) }) }}><Pencil /> Edit</Button>
                        <Button variant="ghost" size="sm" onClick={() => { setConfirmError(null); setRotate(h) }}><KeyRound /> Rotate secret</Button>
                        <Button variant="ghost" size="sm" className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]" onClick={() => { setConfirmError(null); setRemove(h) }}><Trash2 /> Delete</Button>
                      </>
                    )}
                  </div>
                </div>
              </Tray>
            ))}
          </div>
        )}
      </SoftSection>

      <FormDialog
        open={!!form}
        wide
        title={editing ? 'Edit webhook' : 'Add webhook'}
        formId="org-webhook-form"
        submitLabel={editing ? 'Save changes' : 'Add webhook'}
        busy={busy}
        error={formError}
        stepUp={ORG_WEBHOOK_PURPOSE}
        stepUpOrganizationId={orgId}
        onSubmit={submit}
        onClose={() => setForm(null)}
      >
        {form && (
          <>
            {locked && <Notice tone="info">{locked}</Notice>}
            <Field label="Endpoint URL" hint="https only, and a public address. The URL is not written to the audit log.">
              <Input type="url" placeholder="https://example.com/webhook" value={form.values.url} disabled={!!locked} onChange={(e) => patch({ url: e.target.value })} required />
            </Field>
            <Field label="Description (optional)">
              <Input aria-label="Description" maxLength={MAX_DESCRIPTION_CHARS} value={form.values.description} onChange={(e) => patch({ description: e.target.value })} />
            </Field>
            <div className="flex flex-col gap-2">
              <p className="m-0 text-body-sm font-medium leading-5">Events <span className="font-normal text-[var(--lx-fg-muted)]">(choose at least one)</span></p>
              <div className="grid grid-cols-1 gap-x-4 gap-y-3 rounded-2xl bg-[var(--lx-bg-subtle)] p-3.5 sm:grid-cols-2">
                {allowed.map(({ event, description }) => (
                  <label key={event} className="flex cursor-pointer items-start gap-2.5">
                    <Checkbox className="mt-0.5" checked={form.values.events.includes(event)} onCheckedChange={() => patch({ events: toggleEvent(form.values.events, event) })} />
                    <span className="min-w-0">
                      <span className="block break-all text-body-sm leading-5">{event}</span>
                      {description && <span className="block text-caption leading-4 text-[var(--lx-fg-muted)]">{description}</span>}
                    </span>
                  </label>
                ))}
              </div>
            </div>
            <div className="flex flex-col [&>*+*]:border-t [&>*+*]:border-[var(--lx-border)]">
              {/* Only the primary owner may send personal data; nobody else is offered the switch. */}
              {canPersonal && (
                <ToggleRow label="Include personal data" hint="Adds names, e-mail addresses, IP addresses and user agents of the people in each event. Off: they are removed." checked={form.values.include_pii} onChange={(v) => patch({ include_pii: v })} />
              )}
              <ToggleRow label="Enabled" checked={form.values.enabled} onChange={(v) => patch({ enabled: v })} disabled={!!locked && !editing?.enabled} />
            </div>
          </>
        )}
      </FormDialog>

      <Dialog open={!!viewing} onOpenChange={(open) => { if (!open) setViewing(null) }}>
        <DialogContent className="sm:max-w-3xl">
          <DialogHeader><DialogTitle className="pr-8 text-title-sm leading-6 font-semibold">Deliveries</DialogTitle></DialogHeader>
          <div className="max-h-[60vh] overflow-y-auto">
            {viewing && <Deliveries orgId={orgId} hook={viewing} canReplay={canWrite && !isSuspended(viewing)} onReplay={(d) => { setConfirmError(null); setReplay({ hook: viewing, delivery: d }) }} />}
          </div>
        </DialogContent>
      </Dialog>

      <Dialog open={!!secret} onOpenChange={() => { /* closed only with the button */ }}>
        <DialogContent className="sm:max-w-lg" showCloseButton={false}>
          <DialogHeader><DialogTitle className="text-title-sm leading-6 font-semibold">{secret?.title}</DialogTitle></DialogHeader>
          <div className="flex flex-col gap-3 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
            <Notice tone="warning">Copy the secret now. It is shown only once and cannot be read again.</Notice>
            <p className="m-0 break-all text-label text-[var(--lx-fg-muted)]">{secret?.url}</p>
            <CopyValue value={secret?.value ?? ''} label="Copy secret" data-testid="org-hook-secret" />
            <p className="m-0">{secret?.howTo}</p>
          </div>
          <DialogFooter><Button onClick={() => { setSecret(null); load() }}>I have copied it</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog isOpen={!!rotate} title="Rotate signing secret" confirmLabel="Rotate" stepUp={ORG_WEBHOOK_PURPOSE} stepUpOrganizationId={orgId} pending={busy} error={confirmError} danger={false} onConfirm={doRotate} onCancel={() => setRotate(null)}>
        <p>Generate a new secret for <span className="break-all font-mono text-label text-[var(--lx-fg)]">{rotate?.url}</span>? The old secret stops working at once, so your receiver rejects events until it is updated.</p>
      </ConfirmDialog>
      <ConfirmDialog isOpen={!!remove} title="Delete webhook" confirmLabel="Delete" stepUp={ORG_WEBHOOK_PURPOSE} stepUpOrganizationId={orgId} pending={busy} error={confirmError} onConfirm={doRemove} onCancel={() => setRemove(null)}>
        <p>Delete <span className="break-all font-mono text-label text-[var(--lx-fg)]">{remove?.url}</span>? Its delivery history is deleted with it.</p>
      </ConfirmDialog>
      <ConfirmDialog isOpen={!!test} title="Send a test event" confirmLabel="Send test" stepUp={ORG_WEBHOOK_PURPOSE} stepUpOrganizationId={orgId} pending={busy} error={confirmError} danger={false} onConfirm={doTest} onCancel={() => setTest(null)}>
        <p>Send one signed <span className="font-mono text-label">Test</span> event to <span className="break-all font-mono text-label text-[var(--lx-fg)]">{test?.url}</span> now.</p>
      </ConfirmDialog>
      <ConfirmDialog isOpen={!!replay} title="Send this delivery again" confirmLabel="Replay" stepUp={ORG_WEBHOOK_PURPOSE} stepUpOrganizationId={orgId} pending={busy} error={confirmError} danger={false} onConfirm={doReplay} onCancel={() => setReplay(null)}>
        <p>Queue <span className="font-mono text-label">{replay?.delivery.event_type}</span> again with a new delivery id. The payload is built again with this webhook's current personal-data setting.</p>
      </ConfirmDialog>
    </>
  )
}
