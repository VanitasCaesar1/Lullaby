import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Plus, RotateCcw, Tag } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { EmptyState, Notice, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag } from '@/components/soft/soft-kit'
import { ConfirmDialog, Field, FormDialog, ListSkeleton, type MintProof } from '@/components/dashboard/shared'
import {
  adminErrorText, createDeveloperScope, listDeveloperScopes, updateDeveloperScope,
} from '@/lib/api-helpers'
import { scopeNameProblem, type DeveloperScope } from '@/lib/developerCredentials'

/**
 * The developer scope registry: what an organization's API keys and machine apps may hold. Lullaby does not
 * know the scopes of the services that verify keys (your own services); a platform administrator registers them here. Retiring a
 * scope stops new credentials from holding it, and every use leaves it out; credentials that already hold it keep the name.
 * A scope is never removed.
 */
export default function DeveloperScopes() {
  const [scopes, setScopes] = useState<DeveloperScope[] | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [form, setForm] = useState<{ name: string; description: string } | null>(null)
  const [formError, setFormError] = useState<string | null>(null)
  const [retiring, setRetiring] = useState<DeveloperScope | null>(null)
  const [busy, setBusy] = useState(false)
  const [restoring, setRestoring] = useState<DeveloperScope | null>(null)

  const load = useCallback(() => {
    listDeveloperScopes()
      .then((r) => { setScopes(r.scopes); setLoadError(null) })
      .catch((err) => setLoadError(adminErrorText(err)))
  }, [])
  useEffect(() => { load() }, [load])

  const create = async (mintProof: MintProof) => {
    if (!form) return
    const problem = scopeNameProblem(form.name)
    if (problem) { setFormError(problem); return }
    setBusy(true); setFormError(null)
    try {
      const proof = await mintProof()
      await createDeveloperScope({ name: form.name.trim(), description: form.description.trim() }, proof)
      setNotice(`Scope ${form.name.trim()} is registered. Organizations can put it on new keys and apps.`)
      setForm(null)
      load()
    } catch (err) { setFormError(adminErrorText(err)) } finally { setBusy(false) }
  }

  const retire = async (proof?: string) => {
    if (!retiring) return
    setBusy(true); setFormError(null)
    try {
      await updateDeveloperScope(retiring.name, { retired: true }, proof)
      setNotice(`Scope ${retiring.name} is retired. New credentials can't hold it and existing ones stop getting it.`)
      setRetiring(null)
      load()
    } catch (err) { setFormError(adminErrorText(err)) } finally { setBusy(false) }
  }

  const restore = async (proof?: string) => {
    if (!restoring) return
    setBusy(true); setFormError(null)
    try {
      await updateDeveloperScope(restoring.name, { retired: false }, proof)
      setNotice(`Scope ${restoring.name} is registered again.`)
      setRestoring(null)
      load()
    } catch (err) { setFormError(adminErrorText(err)) } finally { setBusy(false) }
  }

  const header = (
    <SoftPageHeader
      title="Developer scopes"
      subtitle="What an organization's API keys and machine apps may be allowed to do"
      actions={<Button onClick={() => { setFormError(null); setForm({ name: '', description: '' }) }}><Plus /> Register scope</Button>}
    />
  )

  if (loadError) {
    return <SoftPage className="soft-skin">{header}<ErrorMessage error={`Couldn't load the scopes: ${loadError}`} /></SoftPage>
  }
  if (!scopes) {
    return <SoftPage className="soft-skin">{header}<ListSkeleton rows={3} label="Loading scopes" /></SoftPage>
  }

  const live = scopes.filter((s) => !s.retired_at)
  const retired = scopes.filter((s) => !!s.retired_at)
  return (
    <SoftPage className="soft-skin">
      {header}
      {notice && <Notice tone="positive">{notice}</Notice>}

      <SoftSection title="Registered" footnote="Lullaby's own scopes ship with it. Register a scope here when a service that verifies keys, such as the backend, starts to check it.">
        {live.length === 0 ? (
          <EmptyState compact title="No scopes are registered">No key or app can be created without one.</EmptyState>
        ) : (
          <SoftList>
            {live.map((s) => (
              <SoftListRow
                key={s.name}
                leading={<Tag />}
                title={<code className="font-mono text-body-sm">{s.name}</code>}
                subtitle={s.description || 'No description'}
                trailing={<Button variant="outline" onClick={() => { setFormError(null); setRetiring(s) }} aria-label={`Retire scope ${s.name}`}>Retire</Button>}
              />
            ))}
          </SoftList>
        )}
      </SoftSection>

      {retired.length > 0 && (
        <SoftSection title="Retired" footnote="Credentials that already hold a retired scope keep the name, but it's left out of what they are granted.">
          <SoftList>
            {retired.map((s) => (
              <SoftListRow
                key={s.name}
                leading={<Tag />}
                title={<code className="font-mono text-body-sm">{s.name}</code>}
                subtitle={s.description || 'No description'}
                trailing={(
                  <span className="flex items-center gap-2">
                    <TintTag tone="neutral">Retired</TintTag>
                    <Button variant="outline" onClick={() => { setFormError(null); setRestoring(s) }} aria-label={`Register scope ${s.name} again`}><RotateCcw /> Register again</Button>
                  </span>
                )}
              />
            ))}
          </SoftList>
        </SoftSection>
      )}

      <FormDialog
        open={!!form}
        title="Register a scope"
        formId="register-developer-scope"
        submitLabel="Register scope"
        stepUp="console_developer_scope_change"
        busy={busy}
        error={formError}
        onSubmit={create}
        onClose={() => setForm(null)}
      >
        {form && (
          <>
            <Field label="Name" hint="Lowercase words joined by colons, such as events:read.">
              <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="font-mono" required />
            </Field>
            <Field label="Description" hint="Shown to the people who pick it.">
              <Input value={form.description} maxLength={300} onChange={(e) => setForm({ ...form, description: e.target.value })} />
            </Field>
          </>
        )}
      </FormDialog>

      <ConfirmDialog
        isOpen={!!retiring}
        title="Retire this scope?"
        confirmLabel="Retire scope"
        stepUp="console_developer_scope_change"
        pending={busy}
        error={formError}
        onConfirm={retire}
        onCancel={() => setRetiring(null)}
      >
        <p>{retiring ? `${retiring.name} can no longer be put on new keys or apps, and the keys and apps that hold it stop being granted it. You can register it again later.` : ''}</p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={!!restoring}
        title="Register this scope again?"
        confirmLabel="Register scope"
        danger={false}
        stepUp="console_developer_scope_change"
        pending={busy}
        error={formError}
        onConfirm={restore}
        onCancel={() => setRestoring(null)}
      >
        <p>{restoring ? `${restoring.name} can be put on new keys and apps again.` : ''}</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
