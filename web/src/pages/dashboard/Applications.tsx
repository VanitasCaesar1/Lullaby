import { useState, useEffect, useCallback } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { clientApi, type ClientInput, type OAuthClient } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Input } from '@/components/shadcn/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { Textarea } from '@/components/shadcn/textarea'
import { EmptyState, Notice, SoftPage, SoftPageHeader, TintTag } from '@/components/soft/soft-kit'
import { ConfirmDialog, CopyButton, CopyValue, Field, FormDialog, ListSkeleton, SelectField, ToggleRow, splitList, type MintProof } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'
import { safeUrl } from '@/lib/safeUrl'
import { describeError } from '@/lib/errors'
import { JwtTemplateDialog } from '@/components/dashboard/JwtTemplateDialog'
import { Plus, Key, Trash2, RefreshCw, Pencil, Braces, Palette } from 'lucide-react'
import { useNavigate } from 'react-router'

const DEFAULT_SCOPES = 'openid profile email'

interface FormState {
  client_id: string
  name: string
  client_type: 'public' | 'confidential'
  redirect_uris: string
  scopes: string
  logo_url: string
  description: string
  privacy_policy_url: string
  terms_url: string
  first_party: boolean
  passwordless_sign_up: boolean
  post_logout_redirect_uris: string
}

const emptyForm: FormState = {
  client_id: '', name: '', client_type: 'public', redirect_uris: '', scopes: DEFAULT_SCOPES,
  logo_url: '', description: '', privacy_policy_url: '', terms_url: '', first_party: false,
  passwordless_sign_up: false, post_logout_redirect_uris: '',
}

const formFrom = (c: OAuthClient): FormState => ({
  client_id: c.client_id,
  name: c.client_name,
  client_type: c.client_type,
  redirect_uris: c.redirect_uris.join('\n'),
  scopes: c.scopes.join(' '),
  logo_url: c.logo_uri ?? '',
  description: c.description ?? '',
  privacy_policy_url: c.privacy_policy_url ?? '',
  terms_url: c.terms_url ?? '',
  first_party: c.first_party,
  passwordless_sign_up: c.passwordless_sign_up,
  post_logout_redirect_uris: c.post_logout_redirect_uris.join('\n'),
})

/** The body POST /clients and PUT /clients/:id take (clients.rs `CreateClientRequest`). */
const inputFrom = (f: FormState): ClientInput => ({
  name: f.name.trim(),
  client_type: f.client_type,
  redirect_uris: splitList(f.redirect_uris),
  scopes: splitList(f.scopes),
  logo_url: f.logo_url.trim() || undefined,
  description: f.description.trim() || undefined,
  privacy_policy_url: f.privacy_policy_url.trim() || undefined,
  terms_url: f.terms_url.trim() || undefined,
  first_party: f.first_party,
  passwordless_sign_up: f.passwordless_sign_up,
  post_logout_redirect_uris: splitList(f.post_logout_redirect_uris),
})

const slugify = (s: string) => s.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '')

type Secret = { client_id: string; client_secret: string; title: string }

export default function Applications() {
  const navigate = useNavigate()
  const [clients, setClients] = useState<OAuthClient[]>([])
  const [loading, setLoading] = useState(true)
  const [listError, setListError] = useState('')

  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [form, setForm] = useState<FormState>(emptyForm)
  const [idTouched, setIdTouched] = useState(false)
  const [saving, setSaving] = useState(false)
  const [formError, setFormError] = useState('')

  const [secret, setSecret] = useState<Secret | null>(null)
  const [toRotate, setToRotate] = useState<OAuthClient | null>(null)
  const [toDelete, setToDelete] = useState<OAuthClient | null>(null)
  const [claimsFor, setClaimsFor] = useState<OAuthClient | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirmError, setConfirmError] = useState('')

  const fetchClients = useCallback(() => {
    setLoading(true)
    clientApi.list()
      .then((list) => { setClients(list); setListError('') })
      .catch((e) => setListError(e?.message || 'Could not load applications.'))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => { fetchClients() }, [fetchClients])

  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => setForm((f) => ({ ...f, [k]: v }))

  const openCreate = () => {
    setEditingId(null); setForm(emptyForm); setIdTouched(false); setFormError(''); setFormOpen(true)
  }
  const openEdit = (c: OAuthClient) => {
    setEditingId(c.client_id); setForm(formFrom(c)); setIdTouched(true); setFormError(''); setFormOpen(true)
  }

  // Changing an application, or creating a first-party one (it skips consent), needs a `console_client_change` proof.
  const needsProof = !!editingId || form.first_party

  const submit = async (mintProof: MintProof) => {
    const input = inputFrom(form)
    if (!input.name) { setFormError('Give the application a name.'); return }
    if (input.redirect_uris.length === 0) { setFormError('Add at least one redirect URI.'); return }
    if (input.scopes.length === 0) { setFormError('Add at least one scope.'); return }
    const clientId = form.client_id.trim()
    if (!editingId && !clientId) { setFormError('Give the application a client ID.'); return }
    setSaving(true); setFormError('')
    try {
      const proof = needsProof ? await mintProof() : undefined
      if (editingId) {
        await clientApi.update(editingId, input, proof)
      } else {
        const { client, clientSecret } = await clientApi.create({ ...input, client_id: clientId }, proof)
        if (clientSecret) setSecret({ client_id: client.client_id, client_secret: clientSecret, title: 'Application created' })
      }
      setFormOpen(false)
      fetchClients()
    } catch (err: any) {
      setFormError(editingId && (err?.status === 404 || err?.status === 405)
        ? 'The server cannot edit applications yet (PUT /clients/:id).'
        : describeError(err, 'Could not save the application.'))
    } finally { setSaving(false) }
  }

  const rotate = async (proof?: string) => {
    if (!toRotate) return
    setBusy(true); setConfirmError('')
    try {
      const res = await clientApi.rotateSecret(toRotate.client_id, proof)
      setToRotate(null)
      setSecret({ client_id: res.client_id, client_secret: res.client_secret, title: 'New client secret' })
      fetchClients()
    } catch (err: any) {
      setConfirmError(describeError(err, 'Could not rotate the secret.'))
    } finally { setBusy(false) }
  }

  const remove = async (proof?: string) => {
    if (!toDelete) return
    setBusy(true); setConfirmError('')
    try {
      await clientApi.delete(toDelete.client_id, proof)
      setToDelete(null)
      fetchClients()
    } catch (err: any) {
      setConfirmError(describeError(err, 'Could not delete the application.'))
    } finally { setBusy(false) }
  }

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Applications"
        subtitle="OAuth 2.0 / OIDC client applications"
        actions={<Button onClick={openCreate}><Plus /> New application</Button>}
      />

      <ErrorMessage error={listError} />

      {loading && clients.length === 0 ? <ListSkeleton rows={4} label="Loading applications" /> :
        clients.length === 0 ? (listError ? null : (
          <EmptyState title="No applications yet" action={<Button onClick={openCreate}><Plus /> New application</Button>}>
            Register an app to let it sign people in.
          </EmptyState>
        )) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Application</TableHead>
                <TableHead className="min-w-[17rem]">Redirect URIs</TableHead>
                <TableHead className="hidden xl:table-cell">Scopes</TableHead>
                <TableHead className="hidden xl:table-cell">Created</TableHead>
                <TableHead><span className="sr-only">Actions</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {clients.map((client) => (
                <TableRow key={client.client_id} className="align-top">
                  <TableCell className="max-w-[18rem] py-3 align-top">
                    <div className="flex items-start gap-3">
                      <span aria-hidden className="grid size-9 shrink-0 place-items-center rounded-full bg-[var(--lx-info-soft)] text-[var(--lx-accent-fg)] [&_svg]:size-[18px]">
                        <AppLogo src={client.logo_uri} />
                      </span>
                      <div className="min-w-0">
                        <p className="m-0 truncate text-body font-medium leading-5">{client.client_name}</p>
                        <div className="my-0.5 flex flex-wrap gap-1">
                          <TintTag>{client.client_type}</TintTag>
                          {client.first_party && <TintTag tone="blue">first party</TintTag>}
                        </div>
                        <div className="flex items-center">
                          <code className="truncate font-mono text-caption text-[var(--lx-fg-muted)]" title={client.client_id}>{client.client_id}</code>
                          <CopyButton text={client.client_id} label={`Copy client ID ${client.client_id}`} />
                        </div>
                        {client.description && <p className="m-0 line-clamp-2 whitespace-normal text-label leading-5 text-[var(--lx-fg-muted)]">{client.description}</p>}
                      </div>
                    </div>
                  </TableCell>
                  <TableCell className="min-w-[17rem] max-w-[26rem] whitespace-normal py-3 align-top">
                    {client.redirect_uris.map((uri) => <p key={uri} className="m-0 break-all font-mono text-caption leading-5 text-[var(--lx-fg-muted)]">{uri}</p>)}
                  </TableCell>
                  <TableCell className="hidden max-w-[14rem] whitespace-normal py-3 align-top xl:table-cell">
                    <div className="flex flex-wrap gap-1">{client.scopes.map((s) => <TintTag key={s}>{s}</TintTag>)}</div>
                  </TableCell>
                  <TableCell className="hidden py-3 text-body-sm text-[var(--lx-fg-muted)] align-top xl:table-cell">{client.created_at ? fmt.date(client.created_at) : '—'}</TableCell>
                  <TableCell className="w-[11rem] py-3 align-top">
                    <div className="flex items-center justify-end gap-0.5">
                      <Button variant="ghost" size="icon-sm" onClick={() => openEdit(client)} aria-label={`Edit ${client.client_name}`} title="Edit"><Pencil /></Button>
                      <Button variant="ghost" size="icon-sm" onClick={() => setClaimsFor(client)} aria-label={`Token claims of ${client.client_name}`} title="Token claims"><Braces /></Button>
                      <Button variant="ghost" size="icon-sm" onClick={() => navigate(`/dashboard/branding?app=${encodeURIComponent(client.client_id)}`)} aria-label={`Branding of ${client.client_name}`} title="Branding"><Palette /></Button>
                      {client.client_type === 'confidential' ? (
                        <Button variant="ghost" size="icon-sm" onClick={() => { setConfirmError(''); setToRotate(client) }} aria-label={`Rotate secret of ${client.client_name}`} title="Rotate secret"><RefreshCw /></Button>
                      ) : <span aria-hidden className="size-10 shrink-0" />}
                      <Button variant="ghost" size="icon-sm" onClick={() => { setConfirmError(''); setToDelete(client) }} aria-label={`Delete ${client.client_name}`} title="Delete" className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]"><Trash2 /></Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}

      <FormDialog
        open={formOpen}
        wide
        title={editingId ? 'Edit application' : 'New application'}
        formId="client-form"
        submitLabel={editingId ? 'Save' : 'Create'}
        busy={saving}
        error={formError}
        stepUp={needsProof ? 'console_client_change' : undefined}
        onSubmit={submit}
        onClose={() => setFormOpen(false)}
      >
        <Field label="Name">
          <Input value={form.name} onChange={(e) => {
            const name = e.target.value
            setForm((f) => ({ ...f, name, client_id: !editingId && !idTouched ? slugify(name) : f.client_id }))
          }} required />
        </Field>
        <Field label="Client ID" hint={editingId ? 'The client ID cannot change.' : 'Used by the app in every OAuth request. Cannot change later.'}>
          <Input value={form.client_id} disabled={!!editingId} onChange={(e) => { setIdTouched(true); set('client_id', e.target.value) }} required />
        </Field>
        <SelectField
          label="Client type"
          value={form.client_type}
          onChange={(v) => set('client_type', v)}
          options={[
            { id: 'public', label: 'Public (mobile, single-page app; uses PKCE)' },
            { id: 'confidential', label: 'Confidential (server; has a secret)' },
          ]}
          hint={editingId ? undefined : 'A confidential client gets its secret once, right after it is created.'}
        />
        <Field label="Redirect URIs" hint="One per line.">
          <Textarea className="font-mono text-label" rows={3} value={form.redirect_uris} onChange={(e) => set('redirect_uris', e.target.value)} />
        </Field>
        <Field label="Scopes" hint="Separated by spaces.">
          <Input value={form.scopes} onChange={(e) => set('scopes', e.target.value)} />
        </Field>
        <Field label="Description">
          <Input value={form.description} onChange={(e) => set('description', e.target.value)} />
        </Field>
        <Field label="Logo URL">
          <Input type="url" value={form.logo_url} onChange={(e) => set('logo_url', e.target.value)} />
        </Field>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Privacy policy URL">
            <Input type="url" value={form.privacy_policy_url} onChange={(e) => set('privacy_policy_url', e.target.value)} />
          </Field>
          <Field label="Terms URL">
            <Input type="url" value={form.terms_url} onChange={(e) => set('terms_url', e.target.value)} />
          </Field>
        </div>
        <ToggleRow label="First-party app" hint="Your own apps: people are not asked to consent." checked={form.first_party} onChange={(v) => set('first_party', v)} />
        <ToggleRow
          label="Let an email code create the account"
          hint="Someone new can sign up with just the code sent to their address; they give their name after it. Off: an unknown address is refused."
          checked={form.passwordless_sign_up}
          onChange={(v) => set('passwordless_sign_up', v)}
        />
        <Field label="After sign-out, return to" hint="One per line. Where /oauth/end-session may send people back after signing out; checked like redirect URIs.">
          <Textarea className="font-mono text-label" rows={2} value={form.post_logout_redirect_uris} onChange={(e) => set('post_logout_redirect_uris', e.target.value)} />
        </Field>
      </FormDialog>

      <JwtTemplateDialog client={claimsFor} onClose={() => setClaimsFor(null)} />

      <Dialog open={!!secret} onOpenChange={(o) => { if (!o) setSecret(null) }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="pr-8 text-title-sm leading-6 font-semibold">{secret?.title}</DialogTitle>
          </DialogHeader>
          {secret && (
            <div className="flex flex-col gap-4">
              <Notice tone="warning">Copy the secret now. It is not shown again.</Notice>
              <div>
                <p className="m-0 mb-1 text-label text-[var(--lx-fg-muted)]">Client ID</p>
                <code className="font-mono text-body-sm">{secret.client_id}</code>
              </div>
              <div>
                <p className="m-0 mb-1 text-label text-[var(--lx-fg-muted)]">Client secret</p>
                <CopyValue value={secret.client_secret} label="Copy secret" />
              </div>
            </div>
          )}
          <DialogFooter>
            <Button onClick={() => setSecret(null)}>Done</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        isOpen={!!toRotate}
        title={`Rotate the secret of ${toRotate?.client_name ?? ''}?`}
        confirmLabel="Rotate secret"
        stepUp="console_secret_rotate"
        pending={busy}
        error={confirmError}
        onConfirm={rotate}
        onCancel={() => setToRotate(null)}
      >
        <p>The current secret stops working at once. Put the new one in the app's server before it next talks to Lullaby.</p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={!!toDelete}
        title={`Delete ${toDelete?.client_name ?? ''}?`}
        confirmLabel="Delete application"
        stepUp="console_client_delete"
        pending={busy}
        error={confirmError}
        onConfirm={remove}
        onCancel={() => setToDelete(null)}
      >
        <p>The app can no longer sign anyone in. People who connected it keep their accounts. This cannot be undone.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}

/** The app's logo when its address passes `safeUrl`, else the key mark. */
function AppLogo({ src }: { src: string | undefined }) {
  const logo = safeUrl(src)
  return logo ? <img src={logo} className="size-5 rounded" alt="" /> : <Key />
}
