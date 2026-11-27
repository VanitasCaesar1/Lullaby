import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { CATALOGUES, LOCALE_NAMES, LOCALES, type Locale } from '@/lib/i18n'
import { useNavigate, useSearchParams } from 'react-router'
import { ImageUp, RotateCcw, Trash2, Upload } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Switch } from '@/components/shadcn/switch'
import { Textarea } from '@/components/shadcn/textarea'
import {
  Notice, SegmentedPill, SoftCard, SoftPage, SoftPageHeader, SoftSection,
} from '@/components/soft/soft-kit'
import {
  BusyButton, ChoiceSelect, ConfirmDialog, ErrorNote, Field, ListSkeleton, SelectField,
} from '@/components/dashboard/shared'
import { BrandPreview, type PreviewWidth } from '@/components/dashboard/BrandPreview'
import {
  adminErrorText, getAppBranding, getBranding, resetAppBranding, resetBranding, saveAppBranding, saveBranding,
  uploadBrandAsset,
} from '@/lib/api-helpers'
import { clientApi } from '@/lib/api'
import { contrastWarnings, safeColor, safeImageUrl, type FontId } from '@/lib/branding'
import {
  BUTTONS, CHANGE_PURPOSE, CORNERS, LAYOUTS, SCHEMES, draftOf, draftProblems, groupedKeys, isDirty, previewApp,
  previewDeployment, saveBody, type AppBrandingView, type BrandSettings, type DeploymentBrandingView, type Draft,
  type TextField,
} from '@/lib/brandEditor'
import { toast } from '@/lib/toast'
import { safeUrl } from '@/lib/safeUrl'

type Scope = { kind: 'deployment' } | { kind: 'app'; clientId: string }

/** A colour: the system picker beside a hex field. Empty inherits. */
function ColorField({ label, value, placeholder, error, hint, onChange }: {
  label: string
  value: string
  placeholder: string
  error?: string
  hint?: string
  onChange: (v: string) => void
}) {
  const swatch = safeColor(value) ?? safeColor(placeholder) ?? '#5b5bd6'
  return (
    <Field label={label} error={error} hint={hint}>
      <div className="flex items-center gap-2">
        <input
          type="color"
          aria-label={`${label}: pick`}
          value={swatch}
          onChange={(e) => onChange(e.target.value)}
          className="size-11 shrink-0 cursor-pointer rounded-[12px] border border-[var(--line-default)] bg-transparent p-1 [corner-shape:squircle]"
        />
        <Input
          value={value}
          placeholder={placeholder}
          spellCheck={false}
          className="min-w-0 flex-1 font-mono tabular-nums"
          onChange={(e) => onChange(e.target.value)}
          aria-invalid={error ? true : undefined}
        />
      </div>
    </Field>
  )
}

/** An image or font: an uploaded file or an https address. Empty inherits. */
function AssetField({ label, value, placeholder, error, hint, accept, dark, onChange }: {
  label: string
  /** Show the thumbnail on the dark theme's tray (a logo for dark pages). */
  dark?: boolean
  value: string
  placeholder?: string
  error?: string
  hint?: string
  accept: string
  onChange: (v: string) => void
}) {
  const file = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState(false)
  const [uploadError, setUploadError] = useState<string | null>(null)
  const image = accept.startsWith('image') ? safeUrl(safeImageUrl(value)) : null
  const upload = async (f: File) => {
    setBusy(true); setUploadError(null)
    try {
      const asset = await uploadBrandAsset(f)
      onChange(asset.url)
    } catch (err) {
      setUploadError(adminErrorText(err))
    } finally {
      setBusy(false)
      if (file.current) file.current.value = ''
    }
  }
  return (
    <Field label={label} error={uploadError ?? error} hint={hint}>
      <div className="flex items-center gap-2">
        <span className={`${dark ? 'dark ' : ''}grid size-11 shrink-0 place-items-center overflow-hidden rounded-[12px] bg-[var(--soft-tray)] [corner-shape:squircle]`}>
          {image ? <img src={image} alt="" className="max-h-9 max-w-9 object-contain" referrerPolicy="no-referrer" /> : <ImageUp aria-hidden className="size-5 text-[var(--soft-muted)]" />}
        </span>
        <Input
          className="min-w-0 flex-1"
          value={value}
          placeholder={placeholder ?? 'https://… or upload'}
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
          aria-invalid={error ? true : undefined}
        />
        <input ref={file} type="file" accept={accept} hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f) }} />
        <BusyButton type="button" variant="outline" size="sm" busy={busy} aria-label={`Upload ${label.toLowerCase()}`} onClick={() => file.current?.click()}>
          <Upload aria-hidden /> <span className="max-sm:sr-only">Upload</span>
        </BusyButton>
        {value ? (
          <Button type="button" variant="ghost" size="icon-sm" aria-label={`Remove ${label.toLowerCase()}`} onClick={() => onChange('')}>
            <Trash2 aria-hidden />
          </Button>
        ) : null}
      </div>
    </Field>
  )
}

/** A row of choices that scrolls sideways on a narrow screen instead of overflowing the card. */
function Choices({ children }: { children: ReactNode }) {
  return <div className="-mx-1 max-w-[calc(100%+0.5rem)] overflow-x-auto px-1 py-0.5 [scrollbar-width:none] [&>*]:w-max [&_button]:whitespace-nowrap">{children}</div>
}

function Group({ title, children, footnote }: { title: string; children: ReactNode; footnote?: ReactNode }) {
  return (
    <SoftSection title={title} footnote={footnote}>
      <SoftCard className="flex flex-col gap-4">{children}</SoftCard>
    </SoftSection>
  )
}

/**
 * Branding: how the hosted sign-in pages, the emails and the console look and what they say, for the whole deployment
 * or for one app, with a live preview of the sign-in page (light or dark, desktop or phone) that follows every edit.
 * Publishing asks the person to confirm it is them (`console_branding_change`); it takes effect at once on this
 * server and within ten seconds on the others. The rules are in `lib/brandEditor.ts`.
 */
export default function Branding() {
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const appId = params.get('app') ?? ''
  const scope: Scope = appId ? { kind: 'app', clientId: appId } : { kind: 'deployment' }

  const [deployment, setDeployment] = useState<DeploymentBrandingView | null>(null)
  const [app, setApp] = useState<AppBrandingView | null>(null)
  const [apps, setApps] = useState<{ id: string; label: string }[]>([])
  const [draft, setDraft] = useState<Draft | null>(null)
  // The language whose words the editor shows and saves (the rest of the brand is one for every language).
  const [textLocale, setTextLocale] = useState<Locale>('en')
  const [loadError, setLoadError] = useState<string | null>(null)
  const [dark, setDark] = useState(false)
  const [width, setWidth] = useState<PreviewWidth>('desktop')
  const [publishing, setPublishing] = useState(false)
  const [confirmPublish, setConfirmPublish] = useState(false)
  const [confirmReset, setConfirmReset] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)

  const load = useCallback(() => {
    setLoadError(null)
    setDraft(null)
    const deploymentRead = getBranding().then((d) => { setDeployment(d); return d })
    if (appId) {
      Promise.all([deploymentRead, getAppBranding(appId)])
        .then(([, a]) => { setApp(a); setDraft(draftOf(a.settings)) })
        .catch((err) => setLoadError(adminErrorText(err)))
    } else {
      deploymentRead
        .then((d) => { setApp(null); setDraft(draftOf(d.settings, d.texts, textLocale)) })
        .catch((err) => setLoadError(adminErrorText(err)))
    }
  }, [appId])
  useEffect(() => { load() }, [load])
  useEffect(() => {
    clientApi.list()
      .then((list) => setApps(list.map((c) => ({ id: c.client_id, label: c.client_name || c.client_id }))))
      .catch(() => setApps([]))
  }, [])

  const set = <K extends TextField>(field: K, value: BrandSettings[K]) =>
    setDraft((d) => (d ? { ...d, settings: { ...d.settings, [field]: value } } : d))
  const setText = (key: string, value: string) => setDraft((d) => (d ? { ...d, texts: { ...d.texts, [key]: value } } : d))

  const preview = useMemo(() => {
    if (!draft) return null
    if (scope.kind === 'app') return app ? previewApp(app, draft) : null
    return deployment ? previewDeployment(deployment, draft) : null
  }, [draft, app, deployment, scope.kind])

  const problems = draft ? draftProblems(draft) : {}
  const warnings = preview ? contrastWarnings(preview) : []
  const dirty = !!draft && (scope.kind === 'app'
    ? !!app && isDirty(draft, app.settings)
    : !!deployment && isDirty(draft, deployment.settings, deployment.texts, textLocale))
  const hasProblems = Object.keys(problems).length > 0

  const publish = async (proof?: string) => {
    if (!draft) return
    setPublishing(true); setActionError(null)
    try {
      if (scope.kind === 'app') {
        const saved = await saveAppBranding(scope.clientId, saveBody(draft).settings, proof)
        setApp(saved); setDraft(draftOf(saved.settings))
      } else {
        const saved = await saveBranding(saveBody(draft, deployment?.texts, textLocale), proof)
        setDeployment(saved); setDraft(draftOf(saved.settings, saved.texts, textLocale))
      }
      setConfirmPublish(false)
      toast.success('Branding published. Sign-in pages show it now.')
    } catch (err) {
      setActionError(adminErrorText(err))
    } finally { setPublishing(false) }
  }

  const reset = async (proof?: string) => {
    setPublishing(true); setActionError(null)
    try {
      if (scope.kind === 'app') {
        const saved = await resetAppBranding(scope.clientId, proof)
        setApp(saved); setDraft(draftOf(saved.settings))
      } else {
        const saved = await resetBranding(proof)
        setDeployment(saved); setDraft(draftOf(saved.settings, saved.texts, textLocale))
      }
      setConfirmReset(false)
      toast.success(scope.kind === 'app' ? 'The app uses the deployment’s branding again.' : 'Branding is back to the defaults.')
    } catch (err) {
      setActionError(adminErrorText(err))
    } finally { setPublishing(false) }
  }

  const scopeOptions = [{ id: '', label: 'Every sign-in page' }, ...apps.map((a) => ({ id: a.id, label: a.label }))]
  const header = (
    <SoftPageHeader
      title="Branding"
      onBack={scope.kind === 'app' ? () => navigate('/dashboard/applications') : undefined}
      subtitle={scope.kind === 'app' && app ? `${app.app_name}’s sign-in pages, over the deployment’s brand.` : 'Sign-in pages, emails and the console.'}
      actions={(
        <div className="w-64 max-sm:w-full">
          <ChoiceSelect
            label="Branding for"
            value={appId}
            options={scopeOptions}
            onChange={(id: string) => setParams(id ? { app: id } : {})}
          />
        </div>
      )}
    />
  )

  if (loadError) return <SoftPage>{header}<ErrorNote message={`Could not load the branding: ${loadError}`} /></SoftPage>
  if (!draft || !preview || !deployment) return <SoftPage>{header}<ListSkeleton rows={5} label="Loading branding" /></SoftPage>

  const s = draft.settings
  const under = scope.kind === 'app' && app ? previewApp(app, draftOf({})) : previewDeployment(deployment, draftOf({}))
  const str = (f: TextField) => (typeof s[f] === 'string' ? (s[f] as string) : '')
  const fonts = deployment.fonts.map((f) => ({ id: f.id, label: f.label }))
  const savedAt = scope.kind === 'app' ? app?.updated_at : deployment.updated_at
  const hasSaved = scope.kind === 'app' ? Object.keys(app?.settings ?? {}).length > 0 : Object.keys(deployment.settings).length > 0 || Object.keys(deployment.texts).length > 0

  return (
    <SoftPage>
      {header}

      <div className="grid grid-cols-1 gap-7 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
        <div className="flex min-w-0 flex-col gap-7">
          <Group title={scope.kind === 'app' ? 'Name and logo' : 'Product name and logo'}>
            <Field
              label={scope.kind === 'app' ? 'Name on its pages' : 'Product name'}
              error={problems.product_name}
              hint={scope.kind === 'app' ? undefined : 'In tab titles, emails, SMS codes, authenticator apps and passkey prompts.'}
            >
              <Input value={str('product_name')} placeholder={under.name} maxLength={64} onChange={(e) => set('product_name', e.target.value)} />
            </Field>
            <AssetField label="Logo" accept="image/*" value={str('logo_url')} placeholder={under.logoUrl ?? undefined} error={problems.logo_url} hint="Above the card. SVG or PNG, at most 512 KB." onChange={(v) => set('logo_url', v)} />
            <AssetField label="Logo on dark" dark accept="image/*" value={str('logo_dark_url')} placeholder={under.logoDarkUrl ?? undefined} error={problems.logo_dark_url} onChange={(v) => set('logo_dark_url', v)} />
            <AssetField label="Icon" accept="image/*" value={str('icon_url')} placeholder={under.iconUrl ?? undefined} error={problems.icon_url} hint="Square: the browser tab and the console." onChange={(v) => set('icon_url', v)} />
          </Group>

          <Group title="Colours">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <ColorField label="Primary" value={str('primary_color')} placeholder={under.colors.primary} error={problems.primary_color} onChange={(v) => set('primary_color', v)} />
              <ColorField label="Primary on dark" value={str('primary_color_dark')} placeholder={preview.colors.primaryDark} error={problems.primary_color_dark} hint="Empty: lightened from the primary" onChange={(v) => set('primary_color_dark', v)} />
              <ColorField label="Page background" value={str('background_color')} placeholder={under.colors.background ?? '#f7f7f9'} error={problems.background_color} onChange={(v) => set('background_color', v)} />
              <ColorField label="Page background on dark" value={str('background_color_dark')} placeholder={under.colors.backgroundDark ?? '#111115'} error={problems.background_color_dark} onChange={(v) => set('background_color_dark', v)} />
              <ColorField label="Glow behind the card" value={str('accent_color')} placeholder={under.colors.accent ?? preview.colors.primary} error={problems.accent_color} onChange={(v) => set('accent_color', v)} />
            </div>
            {warnings.length > 0 ? (
              <Notice tone="warning" title="Hard to read">
                <ul className="m-0 list-none p-0">{warnings.map((w) => <li key={w.message}>{w.message}</li>)}</ul>
              </Notice>
            ) : null}
          </Group>

          <Group title="Layout and type">
            <Field label="Layout">
              <Choices><SegmentedPill label="Layout" items={LAYOUTS} value={s.layout ?? under.layout} onChange={(v) => set('layout', v)} /></Choices>
            </Field>
            {(s.layout ?? under.layout) !== 'centered' ? (
              <AssetField label="Background image" accept="image/*" value={str('background_image_url')} placeholder={under.backgroundImageUrl ?? undefined} error={problems.background_image_url} hint={(s.layout ?? under.layout) === 'split' ? 'The panel beside the card. Without one, the primary colour.' : 'Behind the whole page.'} onChange={(v) => set('background_image_url', v)} />
            ) : null}
            <Field label="Corners">
              <Choices><SegmentedPill label="Corners" items={CORNERS} value={s.corners ?? under.corners} onChange={(v) => set('corners', v)} /></Choices>
            </Field>
            <Field label="Buttons">
              <Choices><SegmentedPill label="Buttons" items={BUTTONS} value={s.button_style ?? under.buttonStyle} onChange={(v) => set('button_style', v)} /></Choices>
            </Field>
            <SelectField label="Typeface" value={(s.font ?? under.font) as FontId} options={fonts} hint="System fonts or the bundled Manrope; nothing is loaded from another site." onChange={(v) => set('font', v)} />
            {(s.font ?? under.font) === 'custom' ? (
              <AssetField label="Font file" accept=".woff2,.woff,font/woff2,font/woff" value={str('custom_font_url')} error={problems.custom_font_url} hint="WOFF2 or WOFF, at most 1 MB, served by this server." onChange={(v) => set('custom_font_url', v)} />
            ) : null}
            <Field label="Light or dark">
              <Choices><SegmentedPill label="Light or dark" items={SCHEMES} value={s.color_scheme ?? under.colorScheme} onChange={(v) => set('color_scheme', v)} /></Choices>
            </Field>
          </Group>

          <Group title="Words">
            {scope.kind === 'deployment' ? (
              <Field label="Language" hint={dirty ? 'Save or discard this language\'s changes before you switch.' : 'The hosted pages show the words of the language each person reads them in; an empty field shows Lullaby\'s own text in that language.'}>
                <Choices>
                  <SegmentedPill
                    label="Language"
                    items={LOCALES.map((l) => ({ value: l, label: LOCALE_NAMES[l] }))}
                    value={textLocale}
                    onChange={(l) => {
                      if (dirty || !deployment) return
                      setTextLocale(l)
                      setDraft(draftOf(deployment.settings, deployment.texts, l))
                    }}
                  />
                </Choices>
              </Field>
            ) : null}
            <Field label="Line above the card" error={problems.login_message}>
              <Input value={str('login_message')} placeholder={under.loginMessage ?? 'None'} maxLength={280} onChange={(e) => set('login_message', e.target.value)} />
            </Field>
            {scope.kind === 'deployment' ? (
              <>
                {groupedKeys(deployment.text_keys).map(([group, keys]) => (
                  <details key={group} className="group rounded-[16px] bg-[var(--soft-tray)] px-4 py-3 [corner-shape:squircle]">
                    <summary className="cursor-pointer text-[15px] font-semibold text-[var(--soft-ink)] outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary-fill)]">
                      {group}
                      {keys.some((k) => draft.texts[k.key]?.trim()) ? <span className="ms-2 text-[13px] font-medium text-[var(--primary-text)]">Changed</span> : null}
                    </summary>
                    <div className="mt-3 flex flex-col gap-3">
                      {keys.map((k) => (
                        <Field key={k.key} label={k.label} hint={k.placeholders.length ? `Can use ${k.placeholders.join(' and ')}` : undefined}>
                          <Input value={draft.texts[k.key] ?? ''} lang={textLocale} placeholder={(textLocale === 'en' ? k.default : CATALOGUES[textLocale][k.key]) || k.default || 'None'} maxLength={300} onChange={(e) => setText(k.key, e.target.value)} />
                        </Field>
                      ))}
                    </div>
                  </details>
                ))}
                <ErrorNote message={problems.texts} />
              </>
            ) : null}
          </Group>

          <Group title="Links">
            <Field label="Privacy policy" error={problems.privacy_url}>
              <Input type="url" value={str('privacy_url')} placeholder={under.privacyUrl ?? 'https://'} onChange={(e) => set('privacy_url', e.target.value)} />
            </Field>
            <Field label="Terms" error={problems.terms_url}>
              <Input type="url" value={str('terms_url')} placeholder={under.termsUrl ?? 'https://'} onChange={(e) => set('terms_url', e.target.value)} />
            </Field>
            <Field label="Help" error={problems.support_url}>
              <Input type="url" value={str('support_url')} placeholder={under.supportUrl ?? 'https://'} onChange={(e) => set('support_url', e.target.value)} />
            </Field>
            <label className="flex items-center justify-between gap-4 text-[15px] text-[var(--soft-ink)]">
              Show “Powered by Lullaby”
              <Switch checked={s.show_powered_by ?? under.showPoweredBy} onCheckedChange={(on) => set('show_powered_by', on)} />
            </label>
          </Group>

          <Group
            title="Custom CSS"
            footnote="Sign-in pages only. url() takes uploaded files only and @import is refused. Hooks: .sf[data-layout], [data-brand-part=card], [data-brand-part=panel]."
          >
            <Field label="Stylesheet" error={problems.custom_css}>
              <Textarea
                value={str('custom_css')}
                spellCheck={false}
                placeholder=".sf__card { box-shadow: none; }"
                className="min-h-32 font-mono text-[13px]"
                onChange={(e) => set('custom_css', e.target.value)}
              />
            </Field>
          </Group>
        </div>

        <div className="min-w-0 lg:sticky lg:top-4 lg:self-start">
          <section className="flex min-w-0 flex-col gap-3" aria-label="Preview">
            <div className="flex min-h-9 flex-wrap items-center justify-between gap-2 px-1">
              <h2 className="m-0 text-[18px] font-semibold leading-6">Preview</h2>
              <div className="flex flex-wrap items-center gap-2">
                <SegmentedPill label="Theme" items={[{ value: 'light', label: 'Light' }, { value: 'dark', label: 'Dark' }]} value={dark ? 'dark' : 'light'} onChange={(v) => setDark(v === 'dark')} />
                <SegmentedPill label="Width" items={[{ value: 'desktop', label: 'Desktop' }, { value: 'phone', label: 'Phone' }]} value={width} onChange={setWidth} />
              </div>
            </div>
            <div className={width === 'phone' ? 'mx-auto w-full max-w-[300px]' : undefined}>
              <BrandPreview brand={preview} dark={dark} width={width} />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3 px-1">
              <p className="m-0 text-[13px] leading-5 text-[var(--soft-muted)]">
                {dirty ? 'Not published yet.' : savedAt ? `Published ${new Date(savedAt).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}.` : 'Nothing changed here yet.'}
              </p>
              <div className="flex flex-wrap items-center justify-end gap-2">
                {hasSaved ? (
                  <Button variant="ghost" onClick={() => { setActionError(null); setConfirmReset(true) }}>
                    <RotateCcw aria-hidden /> {scope.kind === 'app' ? 'Use deployment branding' : 'Reset'}
                  </Button>
                ) : null}
                {dirty ? <Button variant="outline" onClick={load}>Discard</Button> : null}
                <Button className="h-11" disabled={!dirty || hasProblems} onClick={() => { setActionError(null); setConfirmPublish(true) }}>
                  Publish
                </Button>
              </div>
            </div>
          </section>
        </div>
      </div>

      <ConfirmDialog
        isOpen={confirmPublish}
        title="Publish branding"
        confirmLabel="Publish"
        danger={false}
        stepUp={CHANGE_PURPOSE}
        pending={publishing}
        error={actionError}
        onConfirm={(proof) => void publish(proof)}
        onCancel={() => setConfirmPublish(false)}
      >
        <p>
          {scope.kind === 'app' && app
            ? `${app.app_name}’s sign-in pages change for everyone who opens them.`
            : 'Every sign-in page, email and the console change for everyone, within ten seconds on every server.'}
        </p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={confirmReset}
        title={scope.kind === 'app' ? 'Use the deployment’s branding' : 'Reset branding'}
        confirmLabel={scope.kind === 'app' ? 'Remove app branding' : 'Reset'}
        stepUp={CHANGE_PURPOSE}
        pending={publishing}
        error={actionError}
        onConfirm={(proof) => void reset(proof)}
        onCancel={() => setConfirmReset(false)}
      >
        <p>
          {scope.kind === 'app'
            ? 'The app’s own branding is removed; its pages show the deployment’s brand and its registration’s logo and links.'
            : 'Everything set here is removed; the pages go back to config.toml and the defaults. Uploaded files are kept.'}
        </p>
      </ConfirmDialog>

    </SoftPage>
  )
}
