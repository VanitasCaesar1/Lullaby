import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Pencil, Play, Plus, Power, Radio, Trash2 } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Input } from '@/components/shadcn/input'
import {
  EmptyState, Notice, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag,
} from '@/components/soft/soft-kit'
import {
  ConfirmDialog, CopyValue, Field, FormDialog, ListSkeleton, SelectField, ToggleRow, type MintProof,
} from '@/components/dashboard/shared'
import {
  adminErrorText, createLogStream, deleteLogStream, getLogStreams, testLogStream, updateLogStream,
} from '@/lib/api-helpers'
import { isOwnerRole } from '@/lib/consoleRoles'
import { useAuth } from '@/lib/auth'
import {
  CHANGE_PURPOSE, clearedForm, createRequest, DATADOG_SITES, emptyForm, formFromRow, kindLabel, secretField,
  secretShownOnce, streamRows, updateRequest, validateForm, writeBlock, type LogStreamRow, type ShownSecret,
  type StreamForm, type StreamKind,
} from '@/lib/logStreams'

const KINDS: { id: StreamKind; label: string }[] = [
  { id: 'datadog', label: 'Datadog' },
  { id: 'splunk_hec', label: 'Splunk HEC' },
  { id: 'https', label: 'HTTPS endpoint' },
]

/**
 * Log streams: the audit log sent to Datadog, Splunk or an HTTPS endpoint as it is written. Every change
 * needs the Owner role and a step-up proof, because the log names people and leaves Lullaby. A secret is typed once
 * and never shown again; an HTTPS stream's signing key is made by the server and shown once, after saving. The rules
 * (what the form accepts and sends, what a row says) are in `lib/logStreams.ts`.
 */
export default function LogStreams() {
  const [auth] = useAuth()
  const isOwner = isOwnerRole(auth.user?.role)
  const block = writeBlock(isOwner)
  const [streams, setStreams] = useState<LogStreamRow[] | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ tone: 'positive' | 'error'; text: string } | null>(null)
  const [form, setForm] = useState<{ id: string | null; values: StreamForm } | null>(null)
  const [saving, setSaving] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [shown, setShown] = useState<ShownSecret | null>(null)
  const [toTest, setToTest] = useState<LogStreamRow | null>(null)
  const [toToggle, setToToggle] = useState<LogStreamRow | null>(null)
  const [toDelete, setToDelete] = useState<LogStreamRow | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirmError, setConfirmError] = useState<string | null>(null)

  const load = useCallback(() => {
    getLogStreams()
      .then((d) => { setStreams(d.streams); setLoadError(null) })
      .catch((err) => setLoadError(adminErrorText(err)))
  }, [])
  useEffect(() => { load() }, [load])

  const original = form?.id ? streams?.find((s) => s.id === form.id) : undefined
  const editing = !!form?.id
  const patch = (p: Partial<StreamForm>) => setForm((f) => (f ? { ...f, values: { ...f.values, ...p } } : f))
  const openNew = () => { setFormError(null); setForm({ id: null, values: emptyForm() }) }
  const openEdit = (row: LogStreamRow) => { setFormError(null); setForm({ id: row.id, values: formFromRow(row) }) }
  const changeKind = (kind: StreamKind) => patch({ kind, endpoint: kind === 'datadog' ? DATADOG_SITES[0] : '', secret: '' })

  const submit = async (mintProof: MintProof) => {
    if (!form) return
    const invalid = validateForm(form.values, editing, original?.endpoint)
    if (invalid) { setFormError(invalid); return }
    if (editing && original && Object.keys(updateRequest(original, form.values)).length === 0) { setForm(null); return }
    setSaving(true); setFormError(null)
    try {
      const proof = await mintProof()
      const answer = form.id && original
        ? await updateLogStream(form.id, updateRequest(original, form.values), proof)
        : await createLogStream(createRequest(form.values), proof)
      // The key a person typed is gone from the page as soon as it is saved.
      setForm((f) => (f ? { ...f, values: clearedForm(f.values) } : f))
      setForm(null)
      setShown(secretShownOnce(answer))
      setNotice({ tone: 'positive', text: form.id ? 'Stream saved.' : 'Stream created. It sends events written from now on.' })
      load()
    } catch (err) {
      setFormError(adminErrorText(err))
    } finally { setSaving(false) }
  }

  const test = async (proof?: string) => {
    if (!toTest) return
    setBusy(true); setConfirmError(null)
    try {
      const res = await testLogStream(toTest.id, proof)
      setNotice(res.ok
        ? { tone: 'positive', text: `${toTest.name} accepted the test event.` }
        : { tone: 'error', text: `${toTest.name} refused the test event: ${res.error ?? 'no answer'}.` })
      setToTest(null)
    } catch (err) { setConfirmError(adminErrorText(err)) } finally { setBusy(false) }
  }

  const toggle = async (proof?: string) => {
    if (!toToggle) return
    setBusy(true); setConfirmError(null)
    try {
      await updateLogStream(toToggle.id, { status: toToggle.status === 'disabled' ? 'active' : 'disabled' }, proof)
      setNotice({ tone: 'positive', text: toToggle.status === 'disabled' ? 'Stream turned on.' : 'Stream turned off.' })
      setToToggle(null)
      load()
    } catch (err) { setConfirmError(adminErrorText(err)) } finally { setBusy(false) }
  }

  const remove = async (proof?: string) => {
    if (!toDelete) return
    setBusy(true); setConfirmError(null)
    try {
      await deleteLogStream(toDelete.id, proof)
      setNotice({ tone: 'positive', text: 'Stream deleted.' })
      setToDelete(null)
      load()
    } catch (err) { setConfirmError(adminErrorText(err)) } finally { setBusy(false) }
  }

  const header = (
    <SoftPageHeader
      title="Log streams"
      subtitle="Send the audit log to Datadog, Splunk or your own endpoint as it is written."
      actions={streams ? <Button onClick={openNew} disabled={!!block} title={block ?? undefined}><Plus /> Add stream</Button> : undefined}
    />
  )

  if (loadError) {
    return <SoftPage className="soft-skin">{header}<ErrorMessage error={`Could not load the log streams: ${loadError}`} /></SoftPage>
  }
  if (!streams) {
    return <SoftPage className="soft-skin">{header}<ListSkeleton rows={3} label="Loading log streams" /></SoftPage>
  }

  const rows = streamRows(streams)
  const fields = form ? secretField(form.values.kind, editing) : null
  return (
    <SoftPage className="soft-skin">
      {header}
      {notice && <Notice tone={notice.tone}>{notice.text}</Notice>}
      {block && <Notice tone="info">{block}</Notice>}

      {rows.length === 0 ? (
        <EmptyState title="No log streams" action={<Button onClick={openNew} disabled={!!block} title={block ?? undefined}><Plus /> Add stream</Button>}>
          A stream starts at the newest event and sends every event after it, in order. Nothing older is sent.
        </EmptyState>
      ) : (
        <SoftSection
          title="Streams"
          footnote="A stream that cannot reach its receiver keeps trying, at most five minutes apart, and says so here. Events are sent at least once, in order."
        >
          <SoftList>
            {rows.map((row, i) => {
              const stream = streams[i]
              return (
                <SoftListRow
                  key={row.id}
                  className="min-h-14"
                  leading={<Radio />}
                  title={<span className="flex flex-wrap items-center gap-2">{row.name}<TintTag>{row.kindLabel}</TintTag></span>}
                  subtitle={
                    <>
                      <span className="block break-all">{row.destination} · {row.extra}</span>
                      <span className="block">{row.detail}</span>
                      {row.note && <span className="block">{row.note}</span>}
                    </>
                  }
                  trailing={(
                    <span className="flex flex-wrap items-center justify-end gap-1">
                      <TintTag tone={row.tag.tone}>{row.tag.label}</TintTag>
                      <Button variant="ghost" size="sm" disabled={!!block} title={block ?? undefined} aria-label={`Send a test event to ${row.name}`} onClick={() => { setConfirmError(null); setToTest(stream) }}><Play /> Test</Button>
                      <Button variant="ghost" size="sm" disabled={!!block} title={block ?? undefined} aria-label={`Edit ${row.name}`} onClick={() => openEdit(stream)}><Pencil /> Edit</Button>
                      <Button variant="ghost" size="sm" disabled={!!block} title={block ?? undefined} aria-label={`${stream.status === 'disabled' ? 'Turn on' : 'Turn off'} ${row.name}`} onClick={() => { setConfirmError(null); setToToggle(stream) }}><Power /> {stream.status === 'disabled' ? 'Turn on' : 'Turn off'}</Button>
                      <Button variant="ghost" size="sm" className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]" disabled={!!block} title={block ?? undefined} aria-label={`Delete ${row.name}`} onClick={() => { setConfirmError(null); setToDelete(stream) }}><Trash2 /> Delete</Button>
                    </span>
                  )}
                />
              )
            })}
          </SoftList>
        </SoftSection>
      )}

      <FormDialog
        open={!!form}
        wide
        title={editing ? 'Edit log stream' : 'Add log stream'}
        formId="log-stream-form"
        submitLabel={editing ? 'Save changes' : 'Add stream'}
        busy={saving}
        error={formError}
        stepUp={CHANGE_PURPOSE}
        onSubmit={submit}
        onClose={() => setForm(null)}
      >
        {form && fields && (
          <>
            {editing ? (
              <p className="m-0 text-body text-[var(--lx-fg-muted)]">{kindLabel(form.values.kind)} stream. The kind cannot be changed.</p>
            ) : (
              <SelectField label="Where to send" value={form.values.kind} options={KINDS} onChange={changeKind} />
            )}
            <Field label="Name"><Input aria-label="Name" maxLength={100} value={form.values.name} onChange={(e) => patch({ name: e.target.value })} required /></Field>
            {form.values.kind === 'datadog' ? (
              <SelectField label="Datadog site" value={form.values.endpoint} options={DATADOG_SITES.map((s) => ({ id: s, label: s }))} onChange={(endpoint) => patch({ endpoint })} />
            ) : (
              <Field label="Endpoint URL" hint={editing ? 'https only. A new URL replaces the saved one, query string included.' : 'https only. A public address; private and internal addresses are refused.'}>
                <Input type="url" placeholder="https://example.com/ingest" value={form.values.endpoint} onChange={(e) => patch({ endpoint: e.target.value })} required />
              </Field>
            )}
            {fields.shown ? (
              <Field label={fields.label} hint={fields.hint}>
                <Input
                  type="password"
                  autoComplete="off"
                  aria-label={fields.label}
                  placeholder={fields.placeholder}
                  value={form.values.secret}
                  onChange={(e) => patch({ secret: e.target.value })}
                  required={fields.required}
                />
              </Field>
            ) : (
              <>
                <Notice tone="info">{fields.hint}</Notice>
                {editing && (
                  <ToggleRow label="Make a new signing key" hint="The old key stops working at once, so your receiver rejects batches until it has the new one." checked={form.values.rotate} onChange={(rotate) => patch({ rotate })} />
                )}
              </>
            )}
            {form.values.kind === 'splunk_hec' && (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <Field label="Index (optional)"><Input aria-label="Index" maxLength={100} value={form.values.index} onChange={(e) => patch({ index: e.target.value })} /></Field>
                <Field label="Sourcetype (optional)" hint="Default: lullaby:audit"><Input aria-label="Sourcetype" maxLength={100} value={form.values.sourcetype} onChange={(e) => patch({ sourcetype: e.target.value })} /></Field>
              </div>
            )}
            <Field label="Only these events (optional)" hint="Key prefixes such as User. or Organization.Sso, separated by commas. Empty sends every event.">
              <Input aria-label="Key prefixes" value={form.values.prefixes} onChange={(e) => patch({ prefixes: e.target.value })} />
            </Field>
          </>
        )}
      </FormDialog>

      {/* Closed only with the button, so the key is not dismissed by accident. */}
      <Dialog open={!!shown} onOpenChange={() => { /* closed only with the button */ }}>
        <DialogContent className="sm:max-w-lg" showCloseButton={false}>
          <DialogHeader>
            <DialogTitle className="text-title-sm leading-6 font-semibold">{shown?.title}</DialogTitle>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            <Notice tone="warning">Copy the key now. It is shown only once and cannot be read again.</Notice>
            <CopyValue value={shown?.value ?? ''} label="Copy signing key" data-testid="stream-secret" />
            <p className="m-0 text-label text-[var(--lx-fg-muted)]">Each batch is signed like a webhook (webhook-id, webhook-timestamp, webhook-signature) with this key. Your receiver checks the signature with it.</p>
          </div>
          <DialogFooter>
            <Button onClick={() => setShown(null)}>I have copied it</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog isOpen={!!toTest} title="Send a test event" confirmLabel="Send" stepUp={CHANGE_PURPOSE} danger={false} pending={busy} error={confirmError} onConfirm={test} onCancel={() => setToTest(null)}>
        <p>Send one marked test event to <span className="font-medium text-[var(--lx-fg)]">{toTest?.name}</span>? It leaves Lullaby, so it needs your confirmation. It is not written to the audit log and does not move the stream.</p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={!!toToggle}
        title={toToggle?.status === 'disabled' ? 'Turn the stream on' : 'Turn the stream off'}
        confirmLabel={toToggle?.status === 'disabled' ? 'Turn on' : 'Turn off'}
        stepUp={CHANGE_PURPOSE}
        danger={false}
        pending={busy}
        error={confirmError}
        onConfirm={toggle}
        onCancel={() => setToToggle(null)}
      >
        <p>{toToggle?.status === 'disabled'
          ? <>Turn <span className="font-medium text-[var(--lx-fg)]">{toToggle?.name}</span> on? It starts again where it stopped and sends what was written since.</>
          : <>Turn <span className="font-medium text-[var(--lx-fg)]">{toToggle?.name}</span> off? Nothing is sent until it is turned on again; it keeps its place in the log.</>}</p>
      </ConfirmDialog>

      <ConfirmDialog isOpen={!!toDelete} title="Delete log stream" confirmLabel="Delete" stepUp={CHANGE_PURPOSE} pending={busy} error={confirmError} onConfirm={remove} onCancel={() => setToDelete(null)}>
        <p>Delete <span className="font-medium text-[var(--lx-fg)]">{toDelete?.name}</span>? It stops sending and forgets its place and its key. Events already sent stay with the receiver.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
