import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { EmptyState, SoftPage, SoftPageHeader, SoftSection, StatusDot, TintTag } from '@/components/soft/soft-kit'
import { Plus, Pencil, Trash2 } from 'lucide-react'
import {
  adminErrorText, deleteUpstreamProvider, listUpstreamProviders, putUpstreamProvider,
  type UpstreamProviderView,
} from '@/lib/api-helpers'
import { ConfirmDialog, CopyButton, Field, FormDialog, ListSkeleton, ToggleRow, splitList, type MintProof } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'

interface Draft {
  id: string
  display_name: string
  issuer: string
  client_id: string
  client_secret_ref: string
  scopes: string
  use_pkce: boolean
  auto_link: boolean
  auto_onboarding: boolean
  trust_email: boolean
  allowed_domains: string
  enabled: boolean
}

const EMPTY: Draft = {
  id: '', display_name: '', issuer: '', client_id: '', client_secret_ref: '',
  scopes: 'openid profile email', use_pkce: true, auto_link: false, auto_onboarding: true,
  trust_email: false, allowed_domains: '', enabled: true,
}

function toDraft(p: UpstreamProviderView): Draft {
  return {
    id: p.id, display_name: p.display_name, issuer: p.issuer, client_id: p.client_id,
    client_secret_ref: p.client_secret_ref ?? '', scopes: p.scopes.join(' '),
    use_pkce: p.use_pkce, auto_link: p.auto_link, auto_onboarding: p.auto_onboarding,
    trust_email: p.trust_email, allowed_domains: (p.allowed_domains ?? []).join(', '), enabled: p.enabled,
  }
}

export default function Providers() {
  const [providers, setProviders] = useState<UpstreamProviderView[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [editing, setEditing] = useState(false)
  const [saving, setSaving] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [toDelete, setToDelete] = useState<UpstreamProviderView | null>(null)
  const [deleting, setDeleting] = useState(false)
  const [deleteError, setDeleteError] = useState<string | null>(null)

  const refresh = useCallback(() => {
    setLoading(true)
    listUpstreamProviders()
      .then((rows) => { setProviders(rows); setLoadError(null) })
      .catch((err) => setLoadError(adminErrorText(err)))
      .finally(() => setLoading(false))
  }, [])
  useEffect(() => { refresh() }, [refresh])

  const open = (p?: UpstreamProviderView) => {
    setEditing(!!p)
    setDraft(p ? toDraft(p) : EMPTY)
    setFormError(null)
  }
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setDraft((d) => (d ? { ...d, [k]: v } : d))

  // Adding, changing and deleting a provider need a `console_upstream_change` proof (auto_link links accounts by email).
  const save = async (mintProof: MintProof) => {
    if (!draft) return
    setSaving(true)
    setFormError(null)
    try {
      const domains = splitList(draft.allowed_domains)
      const proof = await mintProof()
      await putUpstreamProvider(draft.id.trim(), {
        display_name: draft.display_name,
        issuer: draft.issuer,
        client_id: draft.client_id,
        client_secret_ref: draft.client_secret_ref.trim() || null,
        scopes: splitList(draft.scopes),
        use_pkce: draft.use_pkce,
        auto_link: draft.auto_link,
        auto_onboarding: draft.auto_onboarding,
        trust_email: draft.trust_email,
        allowed_domains: domains.length ? domains : null,
        enabled: draft.enabled,
      }, proof)
      setDraft(null)
      refresh()
    } catch (err) {
      setFormError(adminErrorText(err))
    } finally {
      setSaving(false)
    }
  }

  const remove = async (proof?: string) => {
    if (!toDelete) return
    setDeleting(true)
    setDeleteError(null)
    try {
      await deleteUpstreamProvider(toDelete.id, proof)
      setToDelete(null)
      refresh()
    } catch (err) {
      setDeleteError(adminErrorText(err))
    } finally {
      setDeleting(false)
    }
  }

  const detail = (label: string, value: React.ReactNode) => (
    <div className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-2 py-0.5">
      <dt className="text-label leading-5 text-[var(--lx-fg-muted)]">{label}</dt>
      <dd className="m-0 min-w-0 break-all font-mono text-caption leading-5">{value}</dd>
    </div>
  )

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Providers"
        subtitle="Upstream OpenID Connect providers users can sign in with"
        actions={<Button onClick={() => open()}><Plus /> Add provider</Button>}
      />

      <ErrorMessage error={loadError} />

      {loading ? <ListSkeleton rows={3} label="Loading providers" /> :
        providers.length === 0 && !loadError ? (
          <EmptyState title="No upstream providers configured" action={<Button onClick={() => open()}><Plus /> Add provider</Button>}>
            Add a provider so people can sign in with a work account.
          </EmptyState>
        ) : (
          <SoftSection footnote="Register each redirect URI with its provider before it is enabled.">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Provider</TableHead>
                  <TableHead>Connection</TableHead>
                  <TableHead className="hidden xl:table-cell">Rules</TableHead>
                  <TableHead><span className="sr-only">Actions</span></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {providers.map((p) => (
                  <TableRow key={p.id} className="align-top">
                    <TableCell className="py-3 align-top">
                      <p className="m-0 text-body font-medium leading-5">{p.display_name}</p>
                      <code className="text-caption text-[var(--lx-fg-muted)]">{p.id}</code>
                      <div className="mt-1.5 flex flex-col gap-0.5">
                        <StatusDot tone={p.enabled ? 'positive' : 'neutral'} label={p.enabled ? 'Enabled' : 'Disabled'} className="text-label" />
                        <StatusDot tone={p.client_secret_configured ? 'positive' : 'warning'} label={p.client_secret_configured ? 'Secret configured' : 'Secret not configured'} className="text-label" />
                      </div>
                      <p className="m-0 mt-1.5 text-caption text-[var(--lx-fg-muted)]">Updated {fmt.date(p.updated_at)}</p>
                    </TableCell>
                    <TableCell className="max-w-[28rem] whitespace-normal py-3 align-top">
                      <dl className="m-0">
                        {detail('Issuer', p.issuer)}
                        {detail('Client ID', p.client_id)}
                        {detail('Secret variable', p.client_secret_ref ?? 'none (public client)')}
                        {detail('Redirect URI', <span className="inline-flex items-start gap-1"><span>{p.redirect_uri}</span><CopyButton text={p.redirect_uri} label="Copy redirect URI" /></span>)}
                      </dl>
                    </TableCell>
                    <TableCell className="hidden max-w-[14rem] whitespace-normal py-3 align-top xl:table-cell">
                      <div className="flex flex-wrap gap-1">
                        {p.scopes.map((s) => <TintTag key={s}>{s}</TintTag>)}
                        {p.use_pkce && <TintTag tone="blue">PKCE</TintTag>}
                        {p.auto_link && <TintTag tone="blue">Auto-link</TintTag>}
                        {p.auto_onboarding && <TintTag tone="blue">Auto-onboarding</TintTag>}
                        {p.trust_email && <TintTag tone="warning">Trusts email</TintTag>}
                        {(p.allowed_domains ?? []).map((d) => <TintTag key={d}>@{d}</TintTag>)}
                      </div>
                    </TableCell>
                    <TableCell className="py-3 align-top">
                      <div className="flex items-center justify-end gap-0.5">
                        <Button variant="ghost" size="icon-sm" onClick={() => open(p)} aria-label={`Edit ${p.display_name}`} title="Edit"><Pencil /></Button>
                        <Button variant="ghost" size="icon-sm" onClick={() => { setDeleteError(null); setToDelete(p) }} aria-label={`Delete ${p.display_name}`} title="Delete" className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]"><Trash2 /></Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </SoftSection>
        )}

      <FormDialog
        open={!!draft}
        wide
        title={editing ? `Edit ${draft?.display_name || draft?.id}` : 'Add upstream provider'}
        formId="provider-form"
        submitLabel={editing ? 'Save changes' : 'Add provider'}
        busy={saving}
        error={formError}
        stepUp="console_upstream_change"
        onSubmit={save}
        onClose={() => setDraft(null)}
      >
        {draft && (
          <>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Field label="ID" hint="Lowercase letters, digits and dashes. Not google or apple.">
                <Input placeholder="microsoft-work" value={draft.id} disabled={editing} onChange={(e) => set('id', e.target.value)} required />
              </Field>
              <Field label="Display name">
                <Input placeholder="Microsoft work account" value={draft.display_name} onChange={(e) => set('display_name', e.target.value)} required />
              </Field>
            </div>
            <Field label="Issuer" hint="https URL. Saving reads the provider's OpenID configuration.">
              <Input type="url" placeholder="https://login.microsoftonline.com/<tenant>/v2.0" value={draft.issuer} onChange={(e) => set('issuer', e.target.value)} required />
            </Field>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Field label="Client ID">
                <Input value={draft.client_id} onChange={(e) => set('client_id', e.target.value)} required />
              </Field>
              <Field label="Client secret variable" hint="Name of the server environment variable that holds the secret. The secret is never entered here.">
                <Input placeholder="UPSTREAM_SECRET_MICROSOFT" value={draft.client_secret_ref} onChange={(e) => set('client_secret_ref', e.target.value)} />
              </Field>
            </div>
            <Field label="Scopes" hint="Separated by spaces or commas. openid is always included.">
              <Input value={draft.scopes} onChange={(e) => set('scopes', e.target.value)} />
            </Field>
            <Field label="Allowed email domains" hint="Leave empty to allow any domain.">
              <Input placeholder="example.com, example.org" value={draft.allowed_domains} onChange={(e) => set('allowed_domains', e.target.value)} />
            </Field>
            <div className="flex flex-col [&>*+*]:border-t [&>*+*]:border-[var(--lx-border)]">
              <ToggleRow label="Enabled" checked={draft.enabled} onChange={(v) => set('enabled', v)} />
              <ToggleRow label="Use PKCE" checked={draft.use_pkce} onChange={(v) => set('use_pkce', v)} />
              <ToggleRow label="Auto-link by email" hint="Link to an existing account that has the same verified email" checked={draft.auto_link} onChange={(v) => set('auto_link', v)} />
              <ToggleRow label="Auto-onboarding" hint="Create an account for a new, verified email. Off: unknown people are refused." checked={draft.auto_onboarding} onChange={(v) => set('auto_onboarding', v)} />
              <ToggleRow label="Trust provider's email" hint="For providers that never send email_verified (Entra). Refused for multi-tenant issuers." checked={draft.trust_email} onChange={(v) => set('trust_email', v)} />
            </div>
          </>
        )}
      </FormDialog>

      <ConfirmDialog
        isOpen={!!toDelete}
        title="Delete provider"
        confirmLabel="Delete"
        stepUp="console_upstream_change"
        pending={deleting}
        error={deleteError}
        onConfirm={remove}
        onCancel={() => setToDelete(null)}
      >
        <p>Delete <span className="font-semibold text-[var(--lx-fg)]">{toDelete?.display_name}</span> ({toDelete?.id})? People can no longer sign in with it. If it is listed under Settings, Social sign-in, switch it off there too.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
