import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { useLocation } from 'react-router'
import { CheckCircle, Globe, Trash2 } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { CopyButton } from '@/components/dashboard/shared'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Textarea } from '@/components/shadcn/textarea'
import { EmptyState, Notice, SegmentedControl, SoftField, TintTag } from '@/components/soft/soft-kit'
import { fingerprintDisplay, productName } from '@/lib/samlSp'
import { tr } from '@/lib/i18n'
import { OtpField, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import {
  setupApi, SetupError, type OidcInput, type SamlInput, type ScimDirectory, type SetupDomain, type SetupState,
} from '@/lib/api/setup'
import {
  otherTokensNote, parseSetupFragment, scimStepNote, scrubbedUrl, setupErrorText, stepsFor, testResultSummary, tokenSlots, type SetupStep,
} from '@/lib/setupLink'

/**
 * `/org-setup#t=<token>` (and `/org-setup/test` on the way back from the identity provider): the portal an
 * organization's IT contact reaches from an emailed link, with no account here. The
 * token is read from the fragment, dropped from the address bar at once and kept in memory only until the emailed
 * code is verified; after that the `__Host-lullaby_setup` cookie is the session and the page keeps nothing secret.
 *
 * Nothing here goes live. Everything the contact saves is a draft that an owner approves with a passkey or
 * authenticator app; the page says so where it matters.
 */

/** Each step's name in the step list, in the page's language. */
function stepLabel(step: SetupStep): string {
  return {
    code: tr('setup.step_code', "Code"),
    domain: tr('setup.step_domain', "Domain"),
    connection: tr('setup.step_connection', "Connection"),
    test: tr('setup.step_test', "Test"),
    submit: tr('setup.step_submit', "Send"),
    directory: tr('setup.step_directory', "Directory"),
    finish: tr('setup.step_finish', "Finish"),
  }[step]
}

function errorText(err: unknown): string {
  if (err instanceof SetupError) return setupErrorText(err.code)
  return setupErrorText(null)
}

type Phase = 'loading' | 'code' | 'wizard' | 'gone' | 'done'

export function OrgSetup() {
  const location = useLocation()
  // The token is read once, and the fragment is gone from the bar before anything else runs.
  const [token] = useState(() => parseSetupFragment(window.location.hash))
  const [phase, setPhase] = useState<Phase>('loading')
  const [st, setSt] = useState<SetupState | null>(null)
  const [step, setStep] = useState<SetupStep>('code')
  const scrubbed = useRef(false)

  useEffect(() => {
    if (scrubbed.current) return
    scrubbed.current = true
    window.history.replaceState(null, '', scrubbedUrl(window.location))
  }, [])

  const enter = useCallback((state: SetupState) => {
    setSt(state)
    const steps = stepsFor(state.intents)
    const back = location.pathname.endsWith('/test') && steps.includes('test')
    setStep(back ? 'test' : steps[1] ?? 'finish')
    setPhase('wizard')
  }, [location.pathname])

  const reload = useCallback(async () => {
    const state = await setupApi.state()
    setSt(state)
    return state
  }, [])

  // A reload, or the way back from the identity provider, already has the session cookie.
  useEffect(() => {
    let live = true
    setupApi.state().then((state) => { if (live) enter(state) }).catch((err) => {
      if (!live) return
      if (err instanceof SetupError && err.status === 401 && token) setPhase('code')
      else setPhase('gone')
    })
    return () => { live = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  if (phase === 'loading') {
    return <SignInFrame page="org-setup" size="wide"><StepHeader title={tr('setup.opening', "Opening the setup page…")} /></SignInFrame>
  }
  if (phase === 'gone') {
    return (
      <SignInFrame page="org-setup" size="wide">
        <StepHeader title={tr('setup.gone', "This setup link doesn't work")}>
          {tr('setup.gone_body', "Open the link from your email again. If it still doesn't work, ask the organization that sent it for a new link.")}
        </StepHeader>
      </SignInFrame>
    )
  }
  if (phase === 'done') {
    return (
      <SignInFrame page="org-setup" size="wide">
        <StepHeader title={tr('setup.done', "Setup finished")}>
          {tr('setup.done_body', "The owners of {org} have been told. Nothing is live until one of them approves it. This link no longer works, and you can close this page.", { org: st?.org.name ?? tr('common.the_organization', "the organization") })}
        </StepHeader>
      </SignInFrame>
    )
  }
  if (phase === 'code' && token) {
    return <CodeStep token={token} onSignedIn={async () => enter(await setupApi.state())} />
  }
  if (!st) return null

  const steps: SetupStep[] = stepsFor(st.intents).filter((s) => s !== 'code')
  const index = steps.indexOf(step)
  return (
    <SignInFrame page="org-setup" size="wide">
      <StepHeader title={tr('setup.title_org', "Set up single sign-on for {org}", { org: st.org.name })}>
        {tr('setup.nothing_live', "Nothing you save here goes live until an owner approves it.")}
      </StepHeader>
      <ol aria-label={tr('setup.steps', "Steps")} className="m-0 mb-6 flex list-none flex-wrap justify-center gap-2 p-0">
        {steps.map((s, i) => (
          <li key={s}>
            <TintTag tone={s === step ? 'blue' : i < index ? 'positive' : 'neutral'}>
              <span aria-current={s === step ? 'step' : undefined}>{i + 1}. {stepLabel(s)}</span>
            </TintTag>
          </li>
        ))}
      </ol>

      {step === 'domain' && <DomainStep st={st} reload={reload} />}
      {step === 'connection' && <ConnectionStep st={st} reload={reload} />}
      {step === 'test' && <TestStep st={st} reload={reload} />}
      {step === 'submit' && <SubmitStep st={st} reload={reload} />}
      {step === 'directory' && <DirectoryStep st={st} reload={reload} />}
      {step === 'finish' && <FinishStep st={st} onDone={() => setPhase('done')} />}

      <div className="mt-6 flex justify-between gap-3">
        <Button variant="ghost" disabled={index <= 0} onClick={() => setStep(steps[index - 1])}>{tr('parts.back', "Back")}</Button>
        {index < steps.length - 1 && <Button onClick={() => setStep(steps[index + 1])}>{tr('common.continue', "Continue")}</Button>}
      </div>
    </SignInFrame>
  )
}

// ── The code ─────────────────────────────────────────────────────────────────

function CodeStep({ token, onSignedIn }: { token: string; onSignedIn: () => Promise<void> }) {
  const [sent, setSent] = useState<{ requestId: string; masked: string } | null>(null)
  const [code, setCode] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')

  const send = async () => {
    setPending(true); setError('')
    try {
      const res = await setupApi.open(token)
      setSent({ requestId: res.request_id, masked: res.contact_masked }); setCode('')
    } catch (err) { setError(errorText(err)) } finally { setPending(false) }
  }

  const verify = async (value: string) => {
    if (!sent || value.length !== 6) return
    setPending(true); setError('')
    try {
      await setupApi.verify(token, sent.requestId, value)
      await onSignedIn()
    } catch (err) {
      setError(errorText(err)); setCode('')
    } finally { setPending(false) }
  }

  return (
    <SignInFrame page="org-setup">
      <StepHeader title={tr('setup.title', "Set up single sign-on")}>
        {sent
          ? tr('setup.code_sent', "We sent a code to {contact}. It expires soon.", { contact: sent.masked })
          : tr('setup.code_intro', "We'll email a one-time code to the address this link was sent to.")}
      </StepHeader>
      {sent ? (
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); void verify(code) }} className="flex flex-col gap-4">
          <OtpField value={code} onChange={setCode} onComplete={(c) => void verify(c)} />
          <ErrorMessage error={error} />
          <SubmitButton pending={pending} busy={tr('common.checking', "Checking…")} disabled={code.length !== 6}>{tr('common.continue', "Continue")}</SubmitButton>
          <Button type="button" variant="ghost" onClick={() => void send()} disabled={pending}>{tr('common.send_new_code', "Send a new code")}</Button>
        </form>
      ) : (
        <div className="flex flex-col gap-4">
          <ErrorMessage error={error} />
          <SubmitButton type="button" pending={pending} busy={tr('common.sending', "Sending…")} onClick={() => void send()}>{tr('ul.email_me_a_code', "Email me a code")}</SubmitButton>
        </div>
      )}
    </SignInFrame>
  )
}

// ── Domain ───────────────────────────────────────────────────────────────────

/** The ways to prove a domain, in the page's language. */
function methods(): { id: SetupDomain['verification_method']; label: string }[] {
  return [
    { id: 'dns_text', label: tr('setup.method_txt', "DNS TXT record") },
    { id: 'dns_cname', label: tr('setup.method_cname', "DNS CNAME record") },
    { id: 'http_file', label: tr('setup.method_file', "File on your website") },
  ]
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <h2 className="m-0 text-title-sm font-semibold leading-6">{title}</h2>
      {children}
    </section>
  )
}

function DomainStep({ st, reload }: { st: SetupState; reload: () => Promise<SetupState> }) {
  const [domain, setDomain] = useState('')
  const [method, setMethod] = useState<SetupDomain['verification_method']>('dns_text')
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState('')
  const [notes, setNotes] = useState<Record<string, string>>({})
  const rows = st.domains ?? []

  const run = async (key: string, action: () => Promise<void>) => {
    setBusy(key); setError('')
    try { await action(); await reload() } catch (err) { setError(errorText(err)) } finally { setBusy(null) }
  }

  return (
    <Section title={tr('setup.domains', "Your domains")}>
      <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
        {tr('setup.domains_body', "Prove the organization controls the domains its people sign in with. A verified domain still waits for an owner to approve it.")}
      </p>
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => { e.preventDefault(); const d = domain.trim(); if (d) void run('add', async () => { await setupApi.addDomain(d, method); setDomain('') }) }}
      >
        <SoftField label={tr('setup.domain', "Domain")} className="min-w-0 flex-1"><Input placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} /></SoftField>
        <SoftField label={tr('setup.proof_by', "Proof by")}>
          <select
            className="h-10 rounded-2xl bg-[var(--lx-bg-subtle)] px-3 text-body-sm"
            value={method}
            onChange={(e) => setMethod(e.target.value as SetupDomain['verification_method'])}
            aria-label={tr('setup.proof_by', "Proof by")}
          >
            {methods().map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}
          </select>
        </SoftField>
        <Button type="submit" disabled={busy === 'add' || !domain.trim()}>{tr('setup.add', "Add")}</Button>
      </form>
      <ErrorMessage error={error} />
      {rows.length === 0 ? <EmptyState compact title={tr('setup.no_domains', "No domains yet")} /> : (
        <ul className="m-0 flex list-none flex-col gap-3 p-0">
          {rows.map((d) => (
            <li key={d.id} className="rounded-2xl bg-[var(--lx-bg-subtle)] p-3.5">
              <div className="flex min-h-9 items-center justify-between gap-3">
                <span className="flex min-w-0 items-center gap-2"><Globe aria-hidden className="size-4 shrink-0 text-[var(--lx-fg-muted)]" /><span className="truncate text-body font-medium">{d.domain}</span></span>
                <span className="flex items-center gap-2">
                  {d.verified
                    ? <TintTag tone={d.approved ? 'positive' : 'warning'}><CheckCircle aria-hidden className="size-3" /> {d.approved ? tr('setup.verified_approved', "Verified and approved") : tr('setup.verified_waiting', "Verified, waiting for an owner")}</TintTag>
                    : <Button variant="outline" disabled={busy === d.id} onClick={() => void run(d.id, async () => {
                      const res = await setupApi.verifyDomain(d.id)
                      setNotes((n) => ({ ...n, [d.id]: res.verified ? '' : tr('setup.not_found_yet', "We didn't find it yet. DNS changes can take a few minutes to spread, so try again shortly.") }))
                    })}>{busy === d.id ? tr('common.checking', "Checking…") : tr('ul.verify', "Verify")}</Button>}
                  {d.removable && <Button variant="ghost" size="icon-sm" aria-label={tr('setup.remove_domain', "Remove {domain}", { domain: d.domain })} disabled={busy === d.id} onClick={() => void run(d.id, () => setupApi.removeDomain(d.id))}><Trash2 aria-hidden /></Button>}
                </span>
              </div>
              {!d.verified && d.verification_token && (
                <div className="mt-2 flex flex-col gap-1.5">
                  {d.instructions && <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">{d.instructions}</p>}
                  <div className="flex items-center gap-2"><code className="min-w-0 flex-1 truncate font-mono text-label">{d.verification_token}</code><CopyButton text={d.verification_token} label={tr('setup.copy_value', "Copy the verification value")} /></div>
                  {notes[d.id] && <Notice tone="warning">{notes[d.id]}</Notice>}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </Section>
  )
}

// ── Connection ───────────────────────────────────────────────────────────────

type Kind = 'saml' | 'oidc'
type SamlMode = 'url' | 'xml' | 'manual'

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center gap-2 rounded-2xl bg-[var(--lx-bg-subtle)] py-1.5 pl-3.5 pr-1.5">
      <div className="min-w-0 flex-1">
        <p className="m-0 text-caption leading-4 text-[var(--lx-fg-muted)]">{label}</p>
        <p className="m-0 truncate font-mono text-label leading-5" title={value}>{value}</p>
      </div>
      <CopyButton text={value} label={tr('setup.copy_named', "Copy {name}", { name: label })} />
    </div>
  )
}

function ConnectionStep({ st, reload }: { st: SetupState; reload: () => Promise<SetupState> }) {
  const sso = st.sso
  const [kind, setKind] = useState<Kind>('saml')
  const [mode, setMode] = useState<SamlMode>('url')
  const [saml, setSaml] = useState<Required<SamlInput>>({ metadata_url: '', metadata_xml: '', idp_entity_id: '', idp_sso_url: '', idp_certificate: '' })
  const [oidc, setOidc] = useState({ issuer: '', client_id: '', client_secret: '' })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  // The SAML metadata carries the connection's certificate only once its key exists: ask for it as the step opens.
  const keyStatus = sso?.sp.saml_sp_key?.status
  useEffect(() => {
    if (kind !== 'saml' || keyStatus !== 'none') return
    setupApi.prepareSaml().then(() => reload()).catch(() => undefined)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind, keyStatus])
  if (!sso) return null
  const draft = sso.draft

  const save = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setError(''); setSaved(false)
    try {
      const version = draft?.version
      if (kind === 'saml') {
        const input: SamlInput = mode === 'url' ? { metadata_url: saml.metadata_url.trim() }
          : mode === 'xml' ? { metadata_xml: saml.metadata_xml.trim() }
            : { idp_entity_id: saml.idp_entity_id.trim(), idp_sso_url: saml.idp_sso_url.trim(), idp_certificate: saml.idp_certificate.trim() }
        await setupApi.saveSaml(input, version)
      } else {
        const input: OidcInput = { issuer: oidc.issuer.trim(), client_id: oidc.client_id.trim(), ...(oidc.client_secret ? { client_secret: oidc.client_secret } : {}) }
        await setupApi.saveOidc(input, version)
      }
      setOidc((o) => ({ ...o, client_secret: '' }))
      await reload(); setSaved(true)
    } catch (err) { setError(errorText(err)) } finally { setBusy(false) }
  }

  return (
    <Section title={tr('setup.idp', "Your identity provider")}>
      <SegmentedControl
        label={tr('setup.protocol', "Protocol")}
        value={kind}
        onChange={(v) => setKind(v as Kind)}
        items={[{ value: 'saml', label: 'SAML' }, { value: 'oidc', label: 'OpenID Connect' }]}
      />
      <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">{tr('setup.enter_first', "Enter these in your identity provider first:")}</p>
      {kind === 'saml' ? (
        <div className="flex flex-col gap-2">
          <Fact label={tr('setup.entity_id', "Entity ID")} value={sso.sp.saml_entity_id} />
          <Fact label={tr('setup.acs_url', "ACS URL")} value={sso.sp.saml_acs_url} />
          <Fact label={tr('setup.metadata_url', "Metadata URL")} value={sso.sp.saml_metadata_url} />
          {sso.sp.saml_sp_key?.status === 'ready' && sso.sp.saml_sp_key.certificate_sha256 && (
            <Fact label={tr('setup.fingerprint', "Certificate fingerprint")} value={fingerprintDisplay(sso.sp.saml_sp_key.certificate_sha256)} />
          )}
          {/* The same words as samlSp's ENCRYPTION_NOTE, which the console shows in English. */}
          <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">{tr('setup.encryption_note', "Encrypted assertions: {product} decrypts AES-128 (CBC or GCM) with RSA-OAEP (SHA-1) only. In your identity provider sign the SAML response, and if you encrypt, choose AES-128.", { product: productName() })}</p>
        </div>
      ) : <Fact label={tr('setup.redirect_url', "Redirect URL")} value={sso.sp.oidc_callback_url} />}

      <form onSubmit={save} className="flex flex-col gap-3">
        {kind === 'saml' ? (
          <>
            <SegmentedControl
              label={tr('setup.how_to_give', "How to give us the settings")}
              value={mode}
              onChange={(v) => setMode(v as SamlMode)}
              items={[
                { value: 'url', label: tr('setup.metadata_url', "Metadata URL") },
                { value: 'xml', label: tr('setup.metadata_file', "Metadata file") },
                { value: 'manual', label: tr('setup.by_hand', "By hand") },
              ]}
            />
            {mode === 'url' && <SoftField label={tr('setup.metadata_url', "Metadata URL")}><Input type="url" placeholder="https://" value={saml.metadata_url} onChange={(e) => setSaml({ ...saml, metadata_url: e.target.value })} /></SoftField>}
            {mode === 'xml' && <SoftField label={tr('setup.metadata_xml', "Metadata XML")}><Textarea value={saml.metadata_xml} onChange={(e) => setSaml({ ...saml, metadata_xml: e.target.value })} /></SoftField>}
            {mode === 'manual' && (
              <>
                <SoftField label={tr('setup.idp_entity_id', "Identity provider entity ID")}><Input value={saml.idp_entity_id} onChange={(e) => setSaml({ ...saml, idp_entity_id: e.target.value })} /></SoftField>
                <SoftField label={tr('setup.sign_on_url', "Sign-on URL")}><Input type="url" value={saml.idp_sso_url} onChange={(e) => setSaml({ ...saml, idp_sso_url: e.target.value })} /></SoftField>
                <SoftField label={tr('setup.signing_cert', "Signing certificate (PEM)")}><Textarea value={saml.idp_certificate} onChange={(e) => setSaml({ ...saml, idp_certificate: e.target.value })} /></SoftField>
              </>
            )}
          </>
        ) : (
          <>
            <SoftField label={tr('setup.issuer_url', "Issuer URL")}><Input type="url" placeholder="https://" value={oidc.issuer} onChange={(e) => setOidc({ ...oidc, issuer: e.target.value })} /></SoftField>
            <SoftField label={tr('setup.client_id', "Client ID")}><Input value={oidc.client_id} onChange={(e) => setOidc({ ...oidc, client_id: e.target.value })} /></SoftField>
            <SoftField label={tr('setup.client_secret', "Client secret")} help={tr('setup.client_secret_help', "Stored encrypted. Leave it empty to keep the one already saved.")}><Input type="password" autoComplete="off" value={oidc.client_secret} onChange={(e) => setOidc({ ...oidc, client_secret: e.target.value })} /></SoftField>
          </>
        )}
        <ErrorMessage error={error} />
        {saved && <Notice tone="positive">{tr('setup.saved_draft', "Saved as a draft. Next, test it.")}</Notice>}
        {draft && !saved && <Notice tone="info">{tr('setup.draft_saved', "A draft is saved (version {version}). Saving again replaces it.", { version: draft.version })}</Notice>}
        <SubmitButton pending={busy} busy={tr('ul.saving', "Saving…")}>{tr('setup.save_settings', "Save settings")}</SubmitButton>
      </form>
    </Section>
  )
}

// ── Test ─────────────────────────────────────────────────────────────────────

function TestStep({ st, reload }: { st: SetupState; reload: () => Promise<SetupState> }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const draft = st.sso?.draft
  const last = st.sso?.tests[0]
  useEffect(() => { void reload().catch(() => undefined) }, [reload])

  const start = async () => {
    setBusy(true); setError('')
    try {
      const { redirect } = await setupApi.startTest()
      window.location.assign(redirect)
    } catch (err) { setError(errorText(err)); setBusy(false) }
  }

  return (
    <Section title={tr('setup.test_title', "Test the sign-in")}>
      {!draft ? <Notice tone="warning">{tr('setup.save_first', "Save your identity provider's settings first.")}</Notice> : (
        <>
          <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
            {tr('setup.test_body', "You'll sign in at your identity provider and come back here. The test signs nobody in.")}
          </p>
          <ErrorMessage error={error} />
          <SubmitButton type="button" pending={busy} busy={tr('ul.opening', "Opening…")} onClick={() => void start()}>
            {last ? tr('setup.test_again', "Run the test again") : tr('setup.test_start', "Start the test")}
          </SubmitButton>
        </>
      )}
      {last && (
        <Notice tone={last.status === 'verified' ? 'positive' : 'error'}>{testResultSummary(last)}</Notice>
      )}
    </Section>
  )
}

// ── Submit ───────────────────────────────────────────────────────────────────

function SubmitStep({ st, reload }: { st: SetupState; reload: () => Promise<SetupState> }) {
  const draft = st.sso?.draft
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [note, setNote] = useState('')

  const run = async (action: () => Promise<void>) => {
    setBusy(true); setError('')
    try { await action(); await reload() } catch (err) { setError(errorText(err)) } finally { setBusy(false) }
  }

  if (!draft) {
    return (
      <Section title={tr('setup.send_title', "Send it for approval")}>
        <Notice tone="warning">{tr('setup.nothing_to_send', "There's nothing to send yet. Save your settings first.")}</Notice>
      </Section>
    )
  }
  const submitted = draft.status === 'submitted'
  return (
    <Section title={tr('setup.send_title', "Send it for approval")}>
      {submitted ? (
        <Notice tone="positive" title={tr('setup.waiting_owner', "Waiting for an owner to approve")}>
          {tr('setup.owners_emailed', "The owners of {org} were emailed what changes. You can finish here.", { org: st.org.name })}
        </Notice>
      ) : (
        <>
          <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
            {tr('setup.send_body', "An owner reviews what changes and approves it with a passkey or authenticator app. Until then the organization's sign-in doesn't change.")}
          </p>
          {draft.diff.length > 0 && (
            <ul className="m-0 list-disc pl-5 text-label leading-5">
              {draft.diff.slice(0, 8).map((c) => <li key={c.field}>{c.secret ? tr('setup.field_changed', "{field} (changed)", { field: c.field }) : c.field}</li>)}
            </ul>
          )}
          {!draft.tested && <Notice tone="warning">{tr('setup.untested', "This version hasn't passed a test sign-in. You can still send it, but the owners will see that it wasn't tested.")}</Notice>}
          <ErrorMessage error={error} />
          {note && <Notice tone="info">{note}</Notice>}
          <SubmitButton type="button" pending={busy} busy={tr('common.sending', "Sending…")} onClick={() => void run(async () => {
            const res = await setupApi.submit(draft.version)
            setNote(res.owners_mailed ? '' : tr('setup.already_mailed', "The owners were emailed a moment ago, so no second email was sent."))
          })}>{tr('setup.send', "Send for approval")}</SubmitButton>
          <Button type="button" variant="ghost" disabled={busy} onClick={() => void run(() => setupApi.discard(draft.version))}>{tr('setup.discard', "Discard this draft")}</Button>
        </>
      )}
    </Section>
  )
}

// ── Directory sync ───────────────────────────────────────────────────────────

/** A new emailed code, asked for before a change to the directory (the page is only as sure of you as the last code). */
function FreshCode({ onFresh }: { onFresh: () => void }) {
  const [requestId, setRequestId] = useState<string | null>(null)
  const [code, setCode] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')

  const send = async () => {
    setPending(true); setError('')
    try { setRequestId((await setupApi.freshCode()).request_id); setCode('') } catch (err) { setError(errorText(err)) } finally { setPending(false) }
  }
  const verify = async (value: string) => {
    if (!requestId || value.length !== 6) return
    setPending(true); setError('')
    try { await setupApi.verifyFreshCode(requestId, value); onFresh() } catch (err) { setError(errorText(err)); setCode('') } finally { setPending(false) }
  }

  return (
    <div className="flex flex-col gap-3 rounded-2xl bg-[var(--lx-bg-subtle)] p-3.5">
      <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
        {tr('setup.fresh_code', "Making a token needs a new code from your email, so we know it's still you.")}
      </p>
      {requestId ? (
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); void verify(code) }} className="flex flex-col gap-3">
          <OtpField value={code} onChange={setCode} onComplete={(c) => void verify(c)} />
          <ErrorMessage error={error} />
          <SubmitButton pending={pending} busy={tr('common.checking', "Checking…")} disabled={code.length !== 6}>{tr('common.continue', "Continue")}</SubmitButton>
          <Button type="button" variant="ghost" onClick={() => void send()} disabled={pending}>{tr('common.send_new_code', "Send a new code")}</Button>
        </form>
      ) : (
        <>
          <ErrorMessage error={error} />
          <SubmitButton type="button" pending={pending} busy={tr('common.sending', "Sending…")} onClick={() => void send()}>{tr('ul.email_me_a_code', "Email me a code")}</SubmitButton>
        </>
      )}
    </div>
  )
}

function DirectoryStep({ st, reload }: { st: SetupState; reload: () => Promise<SetupState> }) {
  const scim = st.scim
  const [fresh, setFresh] = useState(st.fresh)
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState('')
  const [label, setLabel] = useState('')
  // The token is shown once, from this page's memory only.
  const [shown, setShown] = useState<{ token: string; label: string | null } | null>(null)
  if (!scim) return null
  const note = scimStepNote(scim)
  if (note || !scim.available) return <Section title={tr('setup.directory', "Directory sync")}><Notice tone="warning">{note}</Notice></Section>
  const directory: ScimDirectory | null = scim.directory
  const slots = directory ? tokenSlots(directory) : 2

  const run = async (key: string, action: () => Promise<void>) => {
    setBusy(key); setError('')
    try { await action(); await reload() } catch (err) {
      if (err instanceof SetupError && err.code === 'fresh_code_required') setFresh(false)
      setError(errorText(err))
    } finally { setBusy(null) }
  }
  const makeToken = () => run('make', async () => {
    if (!directory) {
      try { await setupApi.createDirectory() } catch (err) { if (!(err instanceof SetupError && err.code === 'directory_exists')) throw err }
    }
    const made = await setupApi.createScimToken(label.trim() || undefined)
    setShown({ token: made.token, label: made.label }); setLabel('')
  })

  return (
    <Section title={tr('setup.directory', "Directory sync")}>
      <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
        {tr('setup.directory_body', "Your identity provider can send your people to the organization. This step makes the token it needs. It only watches at first: nobody gains or loses access until an owner switches it on.")}
      </p>
      {directory && <Fact label={tr('setup.base_url', "Base URL for your identity provider")} value={directory.base_url} />}
      <ErrorMessage error={error} />
      {shown && (
        <Notice tone="positive" title={tr('setup.copy_now', "Copy this token now")}>
          <span className="block">{tr('setup.shown_once', "It's shown once. We keep only a scrambled copy, so nobody can show it to you again.")}</span>
          <span className="mt-2 flex items-center gap-2"><code className="min-w-0 flex-1 break-all font-mono text-label">{shown.token}</code><CopyButton text={shown.token} label={tr('setup.copy_token', "Copy the token")} /></span>
        </Notice>
      )}
      {!fresh ? <FreshCode onFresh={() => setFresh(true)} /> : (
        slots > 0 ? (
          <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); void makeToken() }}>
            <SoftField label={tr('setup.token_label', "Label (optional)")} className="min-w-0 flex-1"><Input placeholder="Entra" maxLength={80} value={label} onChange={(e) => setLabel(e.target.value)} /></SoftField>
            <Button type="submit" disabled={busy === 'make'}>{busy === 'make' ? tr('setup.making', "Making…") : directory ? tr('setup.make_token', "Make a token") : tr('setup.create_directory', "Create the directory and a token")}</Button>
          </form>
        ) : <Notice tone="info">{tr('setup.two_tokens', "A directory holds two tokens at most. Revoke one of yours to make another.")}</Notice>
      )}
      {directory && (
        <>
          <ul className="m-0 flex list-none flex-col gap-2 p-0">
            {directory.tokens.filter((t) => !t.revoked_at).map((t) => (
              <li key={t.id} className="flex min-h-9 items-center justify-between gap-3 rounded-2xl bg-[var(--lx-bg-subtle)] px-3.5 py-2">
                <span className="min-w-0 truncate text-body-sm">{t.label ?? tr('setup.token', "Token")} <span className="text-[var(--lx-fg-muted)]">{t.last_used_at ? tr('setup.used', "used") : tr('setup.not_used', "not used yet")}</span></span>
                <Button variant="ghost" size="icon-sm" aria-label={tr('setup.revoke', "Revoke {name}", { name: t.label ?? tr('setup.the_token', "the token") })} disabled={!fresh || busy === t.id} onClick={() => void run(t.id, () => setupApi.revokeScimToken(t.id))}><Trash2 aria-hidden /></Button>
              </li>
            ))}
          </ul>
          {otherTokensNote(directory.other_live_tokens) && <p className="m-0 text-label text-[var(--lx-fg-muted)]">{otherTokensNote(directory.other_live_tokens)}</p>}
          <p className="m-0 text-body-sm leading-5">{receivedSoFar(directory.counts.users, directory.counts.groups)}</p>
          {directory.last_errors.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <p className="m-0 text-label font-medium">{tr('setup.latest_errors', "Latest errors from your identity provider")}</p>
              <ul className="m-0 flex list-none flex-col gap-1 p-0 text-label leading-5 text-[var(--lx-fg-muted)]">
                {directory.last_errors.map((e, i) => <li key={`${e.at}-${i}`}>{e.method} {e.route}: {e.status}{e.scim_type ? ` ${e.scim_type}` : ''}{e.detail ? `, ${e.detail}` : ''}</li>)}
              </ul>
            </div>
          )}
        </>
      )}
    </Section>
  )
}

// ── Finish ───────────────────────────────────────────────────────────────────

/** "2 people and 1 group received so far." */
function receivedSoFar(users: number, groups: number): string {
  const people = users === 1 ? tr('setup.one_person', "1 person") : tr('setup.people', "{n} people", { n: users })
  const teams = groups === 1 ? tr('setup.one_group', "1 group") : tr('setup.groups', "{n} groups", { n: groups })
  return tr('setup.received', "{people} and {groups} received so far.", { people, groups: teams })
}

/** "1 token made", "2 tokens made". */
function tokensMade(n: number): string {
  return n === 1 ? tr('setup.one_token_made', "1 token made") : tr('setup.tokens_made', "{n} tokens made", { n })
}

function FinishStep({ st, onDone }: { st: SetupState; onDone: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const verified = (st.domains ?? []).filter((d) => d.verified).length
  const draft = st.sso?.draft
  return (
    <Section title={tr('setup.step_finish', "Finish")}>
      <ul className="m-0 list-disc pl-5 text-body-sm leading-6">
        {st.intents.includes('domain') && (
          <li>{verified === 1 ? tr('setup.one_domain_verified', "1 domain verified") : tr('setup.domains_verified', "{n} domains verified", { n: verified })}</li>
        )}
        {st.intents.includes('sso') && (
          <li>{tr('setup.sso_state', "Single sign-on: {state}", {
            state: draft
              ? (draft.status === 'submitted' ? tr('setup.state_sent', "sent for approval") : tr('setup.state_saved', "saved, not sent"))
              : tr('setup.state_none', "not set up"),
          })}</li>
        )}
        {st.intents.includes('scim') && st.scim?.available && (
          <li>{tr('setup.scim_state', "Directory sync: {state}", { state: st.scim.directory ? tokensMade(st.scim.directory.tokens.length) : tr('setup.state_none', "not set up") })}</li>
        )}
      </ul>
      <Notice tone="info">{tr('setup.finish_body', "Finishing ends this link. The owners get a summary, and an owner can send a new link if more is needed.")}</Notice>
      <ErrorMessage error={error} />
      <SubmitButton type="button" pending={busy} busy={tr('setup.finishing', "Finishing…")} onClick={async () => {
        setBusy(true); setError('')
        try { await setupApi.complete(); onDone() } catch (err) { setError(errorText(err)); setBusy(false) }
      }}>{tr('setup.finish', "Finish and end this link")}</SubmitButton>
    </Section>
  )
}

export default OrgSetup
