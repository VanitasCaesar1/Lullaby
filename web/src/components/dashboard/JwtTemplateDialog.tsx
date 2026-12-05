/**
 * The JWT template editor of one application: the claims that application's access tokens carry under
 * `lullaby.custom`. Opens from the Applications page. Every claim is a row (a name, then a source or a fixed value);
 * the checks and the document live in `lib/jwtTemplate.ts`. Saving and deleting need a `console_client_change`
 * proof; the preview needs none, reads one person's public metadata and is audited by the server.
 */
import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { jwtTemplateApi, type OAuthClient } from '@/lib/api'
import { describeError } from '@/lib/errors'
import { ApiError } from '@/lib/api'
import {
  docFromRows, newRow, previewBody, problems, rowsFromResponse, SOURCES, templateErrorText, TEMPLATE_PURPOSE, UUID,
  type ClaimRow, type PreviewResponse, type SourceKind, type TemplateResponse, type ValueType,
} from '@/lib/jwtTemplate'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Notice, RowActions, TintTag } from '@/components/soft/soft-kit'
import { ChoiceSelect, ConfirmDialog, Field, FormDialog, ListSkeleton, type MintProof } from '@/components/dashboard/shared'
import { Plus, Trash2 } from 'lucide-react'

const TYPES: { id: ValueType; label: string }[] = [
  { id: 'text', label: 'Text' },
  { id: 'number', label: 'Number' },
  { id: 'boolean', label: 'True or false' },
]

const MODES: { id: ClaimRow['mode']; label: string }[] = [
  { id: 'from', label: 'Read from a source' },
  { id: 'literal', label: 'A fixed value' },
]

/** The server's text for a template error body, else the usual one. */
function failure(err: unknown, fallback: string): string {
  return (err instanceof ApiError ? templateErrorText(err.body) : undefined) ?? describeError(err, fallback)
}

export function JwtTemplateDialog({ client, onClose }: { client: OAuthClient | null; onClose: () => void }) {
  const open = !!client
  const clientId = client?.client_id ?? ''
  const [loaded, setLoaded] = useState<TemplateResponse | null>(null)
  const [rows, setRows] = useState<ClaimRow[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [shown, setShown] = useState<{ row: string; message: string }[]>([])

  const [personId, setPersonId] = useState('')
  const [orgId, setOrgId] = useState('')
  const [preview, setPreview] = useState<PreviewResponse | null>(null)
  const [previewing, setPreviewing] = useState(false)
  const [previewError, setPreviewError] = useState('')

  const [confirmDelete, setConfirmDelete] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [deleteError, setDeleteError] = useState('')

  const load = useCallback(() => {
    if (!clientId) return
    setLoading(true); setError('')
    jwtTemplateApi.get(clientId)
      .then((res) => { setLoaded(res); setRows(rowsFromResponse(res)) })
      .catch((e) => setError(failure(e, "Couldn't load the template.")))
      .finally(() => setLoading(false))
  }, [clientId])

  useEffect(() => {
    setLoaded(null); setRows([]); setShown([]); setPreview(null); setPreviewError(''); setPersonId(''); setOrgId('')
    setConfirmDelete(false); setDeleteError('')
    load()
  }, [load])

  const limits = loaded?.limits
  const update = (key: string, patch: Partial<ClaimRow>) =>
    setRows((rs) => rs.map((r) => (r.key === key ? { ...r, ...patch } : r)))
  const messageFor = (key: string) => shown.filter((p) => p.row === key).map((p) => p.message).join(' ')

  const save = async (mintProof: MintProof) => {
    if (!loaded || !limits) return
    const found = problems(rows, limits)
    setShown(found)
    if (found.length > 0) { setError('Fix the highlighted claims first.'); return }
    setSaving(true); setError('')
    try {
      const proof = await mintProof()
      const res = await jwtTemplateApi.put(clientId, docFromRows(rows).claims, loaded.version, proof)
      setLoaded(res); setRows(rowsFromResponse(res)); setPreview(null)
      onClose()
    } catch (err) {
      setError(failure(err, "Couldn't save the template."))
    } finally { setSaving(false) }
  }

  const remove = async (proof?: string) => {
    if (!loaded) return
    setDeleting(true); setDeleteError('')
    try {
      await jwtTemplateApi.delete(clientId, loaded.version, proof)
      setConfirmDelete(false)
      onClose()
    } catch (err) {
      setDeleteError(failure(err, "Couldn't delete the template."))
    } finally { setDeleting(false) }
  }

  const runPreview = async () => {
    if (!limits) return
    setPreviewError(''); setPreview(null)
    const found = problems(rows, limits)
    setShown(found)
    if (found.length > 0) { setPreviewError('Fix the highlighted claims first.'); return }
    if (!UUID.test(personId.trim())) { setPreviewError("Paste the person's user ID."); return }
    if (orgId.trim() && !UUID.test(orgId.trim())) { setPreviewError("The organization ID isn't an ID."); return }
    setPreviewing(true)
    try {
      setPreview(await jwtTemplateApi.preview(clientId, previewBody(rows, personId, orgId)))
    } catch (err) {
      setPreviewError(failure(err, "Couldn't preview the template."))
    } finally { setPreviewing(false) }
  }

  const atMax = !!limits && rows.length >= limits.max_claims

  return (
    <>
      <FormDialog
        open={open && !confirmDelete}
        wide
        title={`Token claims for ${client?.client_name ?? ''}`}
        formId="jwt-template-form"
        submitLabel="Save claims"
        busy={saving}
        error={error}
        stepUp={TEMPLATE_PURPOSE}
        onSubmit={save}
        onClose={onClose}
      >
        <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
          These claims go in this application's access tokens, under <code className="font-mono text-label">lullaby.custom</code>, and in no
          other app's. Private metadata, email, phone and name can't be read here.
        </p>
        {loading || !loaded ? (error ? null : <ListSkeleton rows={3} label="Loading claims" />) : (
          <>
            {rows.length === 0 && <Notice tone="info">No claims yet. Tokens for this app carry only the usual ones.</Notice>}
            {rows.map((r, i) => {
              const sourceHasPath = SOURCES.find((s) => s.kind === r.source)?.hasPath
              const message = messageFor(r.key)
              return (
                <fieldset key={r.key} className="m-0 flex flex-col gap-3 rounded-4 bg-[var(--lx-tray-strong)] p-3">
                  <legend className="sr-only">Claim {i + 1}</legend>
                  <div className="flex items-end gap-2">
                    <Field label="Claim name" className="min-w-0 flex-1">
                      <Input value={r.name} aria-label={`Claim ${i + 1} name`} onChange={(e) => update(r.key, { name: e.target.value })} className="font-mono text-label" />
                    </Field>
                    <RowActions
                      label={`claim ${r.name || i + 1}`}
                      qualifySingle
                      actions={[{ label: 'Remove', allowed: true, destructive: true, onSelect: () => setRows((rs) => rs.filter((x) => x.key !== r.key)) }]}
                    />
                  </div>
                  <ChoiceSelect label={`Claim ${i + 1} kind`} value={r.mode} options={MODES} onChange={(mode) => update(r.key, { mode })} />
                  {r.mode === 'from' ? (
                    <>
                      <ChoiceSelect label={`Claim ${i + 1} source`} value={r.source} options={SOURCES.map((s) => ({ id: s.kind, label: s.label }))} onChange={(source: SourceKind) => update(r.key, { source })} />
                      {sourceHasPath && (
                        <Field label="Path" hint="Up to 4 parts separated by dots. Empty reads the whole object.">
                          <Input value={r.path} className="font-mono text-label" onChange={(e) => update(r.key, { path: e.target.value })} />
                        </Field>
                      )}
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <Field label="Default" hint="Used when the source has nothing. Empty means leave the claim out.">
                          <Input value={r.defaultText} onChange={(e) => update(r.key, { defaultText: e.target.value })} />
                        </Field>
                        <ChoiceSelect label={`Claim ${i + 1} default type`} value={r.defaultType} options={TYPES} onChange={(defaultType) => update(r.key, { defaultType })} />
                      </div>
                    </>
                  ) : (
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <Field label="Value">
                        <Input value={r.literal} onChange={(e) => update(r.key, { literal: e.target.value })} />
                      </Field>
                      <ChoiceSelect label={`Claim ${i + 1} value type`} value={r.literalType} options={TYPES} onChange={(literalType) => update(r.key, { literalType })} />
                    </div>
                  )}
                  {message && <p role="alert" className="m-0 text-label leading-5 text-[var(--lx-danger-fg)]">{message}</p>}
                </fieldset>
              )
            })}
            <div className="flex flex-wrap items-center gap-2">
              <Button type="button" variant="outline" disabled={atMax} onClick={() => setRows((rs) => [...rs, newRow()])}><Plus /> Add claim</Button>
              {atMax && <span className="text-label text-[var(--lx-fg-muted)]">At most {limits?.max_claims} claims.</span>}
              {loaded.version > 0 && (
                <Button type="button" variant="ghost" className="ml-auto text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]" onClick={() => { setDeleteError(''); setConfirmDelete(true) }}>
                  <Trash2 /> Delete claims
                </Button>
              )}
            </div>

            <div className="flex flex-col gap-3 border-t border-[var(--lx-border)] pt-4">
              <p className="m-0 text-body font-medium">Preview</p>
              <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
                See what one person's token would carry. This reads their public metadata and is recorded in the audit log.
              </p>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Field label="User ID"><Input value={personId} className="font-mono text-label" onChange={(e) => setPersonId(e.target.value)} /></Field>
                <Field label="Organization ID (optional)"><Input value={orgId} className="font-mono text-label" onChange={(e) => setOrgId(e.target.value)} /></Field>
              </div>
              <div>
                <Button type="button" variant="outline" loading={previewing} onClick={runPreview}>Preview claims</Button>
              </div>
              <ErrorMessage error={previewError} />
              {preview && (
                <div className="flex flex-col gap-2">
                  <div className="flex flex-wrap gap-1">
                    <TintTag>{preview.template === 'draft' ? 'This draft' : 'Saved claims'}</TintTag>
                    <TintTag tone={preview.active_org ? 'positive' : 'neutral'}>{preview.active_org ? 'In the organization' : 'No active organization'}</TintTag>
                  </div>
                  {preview.custom_truncated && <Notice tone="warning">These claims would not fit the token for this person, so the token would carry none of them.</Notice>}
                  <pre className="m-0 overflow-x-auto rounded-4 bg-[var(--lx-tray-strong)] p-3 font-mono text-caption leading-5" aria-label="Rendered claims">{preview.custom ? JSON.stringify(preview.custom, null, 2) : 'No claims.'}</pre>
                </div>
              )}
            </div>
          </>
        )}
      </FormDialog>

      <ConfirmDialog
        isOpen={open && confirmDelete}
        title={`Delete the claims of ${client?.client_name ?? ''}?`}
        confirmLabel="Delete claims"
        stepUp={TEMPLATE_PURPOSE}
        pending={deleting}
        error={deleteError}
        onConfirm={remove}
        onCancel={() => setConfirmDelete(false)}
      >
        <p>Tokens minted from now on carry no custom claims. Tokens already issued keep theirs until they expire.</p>
      </ConfirmDialog>
    </>
  )
}
