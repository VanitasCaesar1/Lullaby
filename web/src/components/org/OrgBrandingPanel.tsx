import { useEffect, useRef, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Notice, SoftSection } from '@/components/soft/soft-kit'
import { ConfirmDialog, Field, FormDialog, ListSkeleton, type MintProof } from '@/components/dashboard/shared'
import { BrandPreview } from '@/components/dashboard/BrandPreview'
import { parseBrand } from '@/lib/branding'
import type { StepUpPurpose } from '@/lib/api/console'
import { formOf, ORG_FIELDS, orgBrandingRequest, type OrgBrandingView, type OrgBrandSettings } from '@/lib/orgBranding'

/**
 * An organization's branding: the logo, icon, colours, line above the card, help link and name its sign-ins show
 * (an `organization` sign-in, an invitation, the organization's SSO), over the app's and the deployment's. The console
 * and the account center both use it; the console's saves ask the person to confirm it is them (`stepUp`).
 */
export function OrgBrandingPanel({
  load, save, reset, stepUp, errorText,
}: {
  load: () => Promise<OrgBrandingView>
  save: (settings: OrgBrandSettings, proof?: string) => Promise<OrgBrandingView>
  reset: (proof?: string) => Promise<OrgBrandingView>
  stepUp?: StepUpPurpose
  errorText: (err: unknown) => string
}) {
  const [view, setView] = useState<OrgBrandingView | null>(null)
  const [form, setForm] = useState<Record<string, string>>(formOf(undefined))
  const [loadError, setLoadError] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirmSave, setConfirmSave] = useState(false)
  const [confirmReset, setConfirmReset] = useState(false)

  const show = (v: OrgBrandingView) => { setView(v); setForm(formOf(v.settings)) }
  // The callers pass new functions on every render: read once, on mount (`key` the panel per organization).
  const first = useRef({ load, errorText })
  useEffect(() => {
    const { load: read, errorText: say } = first.current
    read().then((v) => { show(v); setLoadError(null) }).catch((err) => setLoadError(say(err)))
  }, [])

  const doSave = async (mintProof?: MintProof) => {
    const request = orgBrandingRequest(form)
    if (!request.ok) { setError(request.error); return }
    setBusy(true); setError(null)
    try {
      const proof = mintProof ? await mintProof() : undefined
      show(await save(request.settings, proof))
      setConfirmSave(false)
      setNotice('Saved. Sign-ins for this organization show it now.')
    } catch (err) {
      setError(errorText(err))
    } finally { setBusy(false) }
  }

  const doReset = async (proof?: string) => {
    setBusy(true); setError(null)
    try {
      show(await reset(proof))
      setConfirmReset(false)
      setNotice('Reset. Sign-ins for this organization show the app\'s and the deployment\'s brand.')
    } catch (err) {
      setError(errorText(err))
    } finally { setBusy(false) }
  }

  if (loadError) return <ErrorMessage error={`Could not load the branding: ${loadError}`} />
  if (!view) return <ListSkeleton rows={4} label="Loading branding" />
  const resolved = parseBrand(view.resolved)
  const fields = (
    <div className="grid gap-3 sm:grid-cols-2">
      {ORG_FIELDS.map((f) => (
        <Field key={f.key} label={f.label} hint={f.hint || undefined} className={f.key === 'login_message' ? 'sm:col-span-2' : undefined}>
          <Input
            value={form[f.key] ?? ''}
            placeholder={f.kind === 'color' ? '#1d4ed8' : f.kind === 'url' ? 'https://' : undefined} // design-allow: hex (an example placeholder)
            inputMode={f.kind === 'url' ? 'url' : undefined}
            spellCheck={f.kind === 'text'}
            onChange={(e) => setForm({ ...form, [f.key]: e.target.value })}
          />
        </Field>
      ))}
    </div>
  )

  return (
    <div className="flex flex-col gap-5">
      {notice && <Notice tone="positive">{notice}</Notice>}
      <SoftSection
        title="Branding"
        footnote="Sign-ins for this organization (an organization sign-in link, an invitation, its single sign-on) show these over the app's and the deployment's brand. An empty field shows what is underneath. Stylesheets, fonts, layout and wording stay the deployment's."
      >
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => { e.preventDefault(); setError(null); if (stepUp) setConfirmSave(true); else void doSave() }}
        >
          {fields}
          {error && !confirmSave && !confirmReset && <ErrorMessage error={error} />}
          <div className="flex flex-wrap gap-2">
            <Button type="submit" className="h-11" disabled={busy}>Save branding</Button>
            <Button type="button" variant="outline" className="h-11" disabled={busy} onClick={() => { setError(null); if (stepUp) setConfirmReset(true); else void doReset() }}>
              Reset
            </Button>
          </div>
        </form>
      </SoftSection>
      {resolved && (
        <SoftSection title="Preview" footnote="A sign-in for this organization with no app named, as saved.">
          <BrandPreview brand={resolved} dark={false} width="desktop" />
        </SoftSection>
      )}

      {stepUp && (
        <FormDialog
          open={confirmSave}
          title="Save the organization's branding"
          formId="save-org-branding"
          submitLabel="Save"
          busy={busy}
          error={error}
          stepUp={stepUp}
          onSubmit={(mint) => void doSave(mint)}
          onClose={() => { if (!busy) setConfirmSave(false) }}
        >
          <p className="m-0 text-body">Every sign-in for this organization shows it at once.</p>
        </FormDialog>
      )}
      {stepUp && (
        <ConfirmDialog
          isOpen={confirmReset}
          title="Reset the organization's branding?"
          confirmLabel="Reset"
          stepUp={stepUp}
          pending={busy}
          error={error}
          onConfirm={(proof) => doReset(proof)}
          onCancel={() => setConfirmReset(false)}
        >
          <p>Sign-ins for this organization go back to the app's and the deployment's brand.</p>
        </ConfirmDialog>
      )}
    </div>
  )
}
