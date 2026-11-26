import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useLocation } from 'react-router'
import { CheckCircle, Globe, Trash2 } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { CopyButton } from '@/components/dashboard/shared'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Textarea } from '@/components/shadcn/textarea'
import { Notice, SegmentedPill, SoftField, TintTag } from '@/components/soft/soft-kit'
import { ENCRYPTION_NOTE, fingerprintDisplay } from '@/lib/samlSp'
import { FormError, OtpField, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import {
  setupApi, SetupError, type OidcInput, type SamlInput, type ScimDirectory, type SetupDomain, type SetupState,
} from '@/lib/api/setup'
import {
  otherTokensNote, parseSetupFragment, scimStepNote, scrubbedUrl, setupErrorText, stepsFor, testResultSummary, tokenSlots, type SetupStep,
} from '@/lib/setupLink'

/**
 * `/org-setup#t=<token>` (and `/org-setup/test` on the way back from the identity provider): the portal an
 * organization's IT contact reaches from an emailed link, with no Treato account (enterprise SSO phase D, D11). The
 * token is read from the fragment, dropped from the address bar at once and kept in memory only until the emailed
 * code is verified; after that the `__Host-lullaby_setup` cookie is the session and the page keeps nothing secret.
 *
 * Nothing here goes live. Everything the contact saves is a draft that an owner approves with a passkey or
 * authenticator app; the page says so where it matters.
 */

const STEP_LABEL: Record<SetupStep, string> = {
  code: 'Code', domain: 'Domain', connection: 'Connection', test: 'Test', submit: 'Submit', directory: 'Directory', finish: 'Finish',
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
    return <SignInFrame size="wide"><StepHeader title="Opening the setup page">One moment.</StepHeader></SignInFrame>
  }
  if (phase === 'gone') {
    return (
      <SignInFrame size="wide" maya={{ state: 'hello', line: 'This link does not work.' }}>
        <StepHeader title="This setup link is not available">
          Open the link from your email again. If it still does not work, ask the organization that sent it for a new link.
        </StepHeader>
      </SignInFrame>
    )
  }
  if (phase === 'done') {
    return (
      <SignInFrame size="wide" maya={{ state: 'hello', line: 'All done!' }}>
        <StepHeader title="Setup finished">
          The owners of {st?.org.name ?? 'the organization'} have been told. Nothing is live until one of them approves it. This link no longer works, and you can close this page.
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
    <SignInFrame size="wide" maya={{ state: 'hello' }}>
      <StepHeader title={`Set up single sign-on for ${st.org.name}`}>
        Nothing you save here goes live until an owner approves it.
      </StepHeader>
      <ol aria-label="Steps" className="m-0 mb-6 flex list-none flex-wrap justify-center gap-2 p-0">
        {steps.map((s, i) => (
          <li key={s}>
            <TintTag tone={s === step ? 'blue' : i < index ? 'positive' : 'neutral'}>
              <span aria-current={s === step ? 'step' : undefined}>{i + 1}. {STEP_LABEL[s]}</span>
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
        <Button variant="ghost" disabled={index <= 0} onClick={() => setStep(steps[index - 1])}>Back</Button>
        {index < steps.length - 1 && <Button onClick={() => setStep(steps[index + 1])}>Continue</Button>}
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
    <SignInFrame maya={{ state: 'hello', line: sent ? 'Check your email.' : undefined }}>
      <StepHeader title="Set up single sign-on">
        {sent ? `We sent a code to ${sent.masked}. It expires soon.` : 'We will email a one-time code to the address this link was sent to.'}
      </StepHeader>
      {sent ? (
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); void verify(code) }} className="flex flex-col gap-4">
          <OtpField value={code} onChange={setCode} onComplete={(c) => void verify(c)} />
          <FormError error={error} />
          <SubmitButton pending={pending} busy="Checking..." disabled={code.length !== 6}>Continue</SubmitButton>
          <Button type="button" variant="ghost" onClick={() => void send()} disabled={pending}>Send a new code</Button>
        </form>
      ) : (
        <div className="flex flex-col gap-4">
          <FormError error={error} />
          <SubmitButton type="button" pending={pending} busy="Sending..." onClick={() => void send()}>Send me a code</SubmitButton>
        </div>
      )}
    </SignInFrame>
  )
}

// ── Domain ───────────────────────────────────────────────────────────────────

const METHODS: { id: SetupDomain['verification_method']; label: string }[] = [
  { id: 'dns_text', label: 'DNS TXT record' },
  { id: 'dns_cname', label: 'DNS CNAME record' },
  { id: 'http_file', label: 'File on your website' },
]

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <h2 className="m-0 text-[18px] font-semibold leading-6">{title}</h2>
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
    <Section title="Your domains">
      <p className="m-0 text-[14px] leading-5 text-[var(--soft-ink-2)]">
        Prove the organization controls the domains its people sign in with. A verified domain still waits for an owner to approve it.
      </p>
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => { e.preventDefault(); const d = domain.trim(); if (d) void run('add', async () => { await setupApi.addDomain(d, method); setDomain('') }) }}
      >
        <SoftField label="Domain" className="min-w-0 flex-1"><Input placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} /></SoftField>
        <SoftField label="Proof by">
          <select
            className="h-10 rounded-2xl bg-[var(--soft-tray)] px-3 text-[14px]"
            value={method}
            onChange={(e) => setMethod(e.target.value as SetupDomain['verification_method'])}
            aria-label="Proof by"
          >
            {METHODS.map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}
          </select>
        </SoftField>
        <Button type="submit" disabled={busy === 'add' || !domain.trim()}>Add</Button>
      </form>
      <FormError error={error} />
      {rows.length === 0 ? <p className="m-0 text-[14px] text-[var(--soft-muted)]">No domains yet.</p> : (
        <ul className="m-0 flex list-none flex-col gap-3 p-0">
          {rows.map((d) => (
            <li key={d.id} className="rounded-2xl bg-[var(--soft-tray)] p-3.5">
              <div className="flex min-h-9 items-center justify-between gap-3">
                <span className="flex min-w-0 items-center gap-2"><Globe aria-hidden className="size-4 shrink-0 text-[var(--soft-muted)]" /><span className="truncate text-[15px] font-medium">{d.domain}</span></span>
                <span className="flex items-center gap-2">
                  {d.verified
                    ? <TintTag tone={d.approved ? 'positive' : 'warning'}><CheckCircle aria-hidden className="size-3" /> {d.approved ? 'Verified and approved' : 'Verified, waiting for an owner'}</TintTag>
                    : <Button variant="outline" disabled={busy === d.id} onClick={() => void run(d.id, async () => {
                      const res = await setupApi.verifyDomain(d.id)
                      setNotes((n) => ({ ...n, [d.id]: res.verified ? '' : 'We did not find it yet. DNS changes can take a few minutes to spread; try again shortly.' }))
                    })}>{busy === d.id ? 'Checking...' : 'Verify'}</Button>}
                  {d.removable && <Button variant="ghost" size="icon-sm" aria-label={`Remove ${d.domain}`} disabled={busy === d.id} onClick={() => void run(d.id, () => setupApi.removeDomain(d.id))}><Trash2 aria-hidden /></Button>}
                </span>
              </div>
              {!d.verified && d.verification_token && (
                <div className="mt-2 flex flex-col gap-1.5">
                  {d.instructions && <p className="m-0 text-[13px] leading-5 text-[var(--soft-ink-2)]">{d.instructions}</p>}
                  <div className="flex items-center gap-2"><code className="min-w-0 flex-1 truncate font-mono text-[13px]">{d.verification_token}</code><CopyButton text={d.verification_token} label="Copy the verification value" /></div>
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
    <div className="flex items-center gap-2 rounded-2xl bg-[var(--soft-tray)] py-1.5 pl-3.5 pr-1.5">
      <div className="min-w-0 flex-1">
        <p className="m-0 text-[12px] leading-4 text-[var(--soft-muted)]">{label}</p>
        <p className="m-0 truncate font-mono text-[13px] leading-5" title={value}>{value}</p>
      </div>
      <CopyButton text={value} label={`Copy ${label}`} />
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
    <Section title="Your identity provider">
      <SegmentedPill
        label="Protocol"
        value={kind}
        onChange={(v) => setKind(v as Kind)}
        items={[{ value: 'saml', label: 'SAML' }, { value: 'oidc', label: 'OpenID Connect' }]}
      />
      <p className="m-0 text-[14px] leading-5 text-[var(--soft-ink-2)]">Enter these in your identity provider first:</p>
      {kind === 'saml' ? (
        <div className="flex flex-col gap-2">
          <Fact label="Entity ID" value={sso.sp.saml_entity_id} />
          <Fact label="ACS URL" value={sso.sp.saml_acs_url} />
          <Fact label="Metadata URL" value={sso.sp.saml_metadata_url} />
          {sso.sp.saml_sp_key?.status === 'ready' && sso.sp.saml_sp_key.certificate_sha256 && (
            <Fact label="Certificate fingerprint" value={fingerprintDisplay(sso.sp.saml_sp_key.certificate_sha256)} />
          )}
          <p className="m-0 text-[13px] leading-5 text-[var(--soft-muted)]">{ENCRYPTION_NOTE}</p>
        </div>
      ) : <Fact label="Redirect URL" value={sso.sp.oidc_callback_url} />}

      <form onSubmit={save} className="flex flex-col gap-3">
        {kind === 'saml' ? (
          <>
            <SegmentedPill
              label="How to give us the settings"
              value={mode}
              onChange={(v) => setMode(v as SamlMode)}
              items={[{ value: 'url', label: 'Metadata URL' }, { value: 'xml', label: 'Metadata file' }, { value: 'manual', label: 'By hand' }]}
            />
            {mode === 'url' && <SoftField label="Metadata URL"><Input type="url" placeholder="https://" value={saml.metadata_url} onChange={(e) => setSaml({ ...saml, metadata_url: e.target.value })} /></SoftField>}
            {mode === 'xml' && <SoftField label="Metadata XML"><Textarea value={saml.metadata_xml} onChange={(e) => setSaml({ ...saml, metadata_xml: e.target.value })} /></SoftField>}
            {mode === 'manual' && (
              <>
                <SoftField label="Identity provider entity ID"><Input value={saml.idp_entity_id} onChange={(e) => setSaml({ ...saml, idp_entity_id: e.target.value })} /></SoftField>
                <SoftField label="Sign-on URL"><Input type="url" value={saml.idp_sso_url} onChange={(e) => setSaml({ ...saml, idp_sso_url: e.target.value })} /></SoftField>
                <SoftField label="Signing certificate (PEM)"><Textarea value={saml.idp_certificate} onChange={(e) => setSaml({ ...saml, idp_certificate: e.target.value })} /></SoftField>
              </>
            )}
          </>
        ) : (
          <>
            <SoftField label="Issuer URL"><Input type="url" placeholder="https://" value={oidc.issuer} onChange={(e) => setOidc({ ...oidc, issuer: e.target.value })} /></SoftField>
            <SoftField label="Client ID"><Input value={oidc.client_id} onChange={(e) => setOidc({ ...oidc, client_id: e.target.value })} /></SoftField>
            <SoftField label="Client secret" help="Stored encrypted. Leave it empty to keep the one already saved."><Input type="password" autoComplete="off" value={oidc.client_secret} onChange={(e) => setOidc({ ...oidc, client_secret: e.target.value })} /></SoftField>
          </>
        )}
        <FormError error={error} />
        {saved && <Notice tone="positive">Saved as a draft. Next, test it.</Notice>}
        {draft && !saved && <Notice tone="info">A draft is saved (version {draft.version}). Saving again replaces it.</Notice>}
        <SubmitButton pending={busy} busy="Saving...">Save settings</SubmitButton>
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
    <Section title="Test the sign-in">
      {!draft ? <Notice tone="warning">Save your identity provider's settings first.</Notice> : (
        <>
          <p className="m-0 text-[14px] leading-5 text-[var(--soft-ink-2)]">
            You will sign in at your identity provider and come back here. Nobody is signed in to Treato by the test.
          </p>
          <FormError error={error} />
          <SubmitButton type="button" pending={busy} busy="Opening..." onClick={() => void start()}>{last ? 'Run the test again' : 'Start the test'}</SubmitButton>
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

  if (!draft) return <Section title="Send it for approval"><Notice tone="warning">There is nothing to send yet. Save your settings first.</Notice></Section>
  const submitted = draft.status === 'submitted'
  return (
    <Section title="Send it for approval">
      {submitted ? (
        <Notice tone="positive" title="Waiting for an owner to approve">The owners of {st.org.name} were emailed what changes. You can finish here.</Notice>
      ) : (
        <>
          <p className="m-0 text-[14px] leading-5 text-[var(--soft-ink-2)]">
            An owner reviews what changes and approves it with a passkey or authenticator app. Until then the organization's sign-in does not change.
          </p>
          {draft.diff.length > 0 && (
            <ul className="m-0 list-disc pl-5 text-[13px] leading-5">
              {draft.diff.slice(0, 8).map((c) => <li key={c.field}>{c.secret ? `${c.field} (changed)` : c.field}</li>)}
            </ul>
          )}
          {!draft.tested && <Notice tone="warning">This version has not passed a test sign-in. You can still send it, but the owners will see that it was not tested.</Notice>}
          <FormError error={error} />
          {note && <Notice tone="info">{note}</Notice>}
          <SubmitButton type="button" pending={busy} busy="Sending..." onClick={() => void run(async () => {
            const res = await setupApi.submit(draft.version)
            setNote(res.owners_mailed ? '' : 'The owners were emailed a moment ago, so no second email was sent.')
          })}>Send for approval</SubmitButton>
          <Button type="button" variant="ghost" disabled={busy} onClick={() => void run(() => setupApi.discard(draft.version))}>Discard this draft</Button>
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
    <div className="flex flex-col gap-3 rounded-2xl bg-[var(--soft-tray)] p-3.5">
      <p className="m-0 text-[14px] leading-5 text-[var(--soft-ink-2)]">
        Making a token needs a new code from your email, so we know it is still you.
      </p>
      {requestId ? (
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); void verify(code) }} className="flex flex-col gap-3">
          <OtpField value={code} onChange={setCode} onComplete={(c) => void verify(c)} />
          <FormError error={error} />
          <SubmitButton pending={pending} busy="Checking..." disabled={code.length !== 6}>Continue</SubmitButton>
          <Button type="button" variant="ghost" onClick={() => void send()} disabled={pending}>Send a new code</Button>
        </form>
      ) : (
        <>
          <FormError error={error} />
          <SubmitButton type="button" pending={pending} busy="Sending..." onClick={() => void send()}>Email me a code</SubmitButton>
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
  if (note || !scim.available) return <Section title="Directory sync"><Notice tone="warning">{note}</Notice></Section>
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
    <Section title="Directory sync">
      <p className="m-0 text-[14px] leading-5 text-[var(--soft-ink-2)]">
        Your identity provider can send your people to the organization. This step makes the token it needs. It only watches at first:
        nobody gains or loses access until an owner switches it on.
      </p>
      {directory && <Fact label="Base URL for your identity provider" value={directory.base_url} />}
      <FormError error={error} />
      {shown && (
        <Notice tone="positive" title="Copy this token now">
          <span className="block">It is shown once. We keep only a scrambled copy, so nobody can show it to you again.</span>
          <span className="mt-2 flex items-center gap-2"><code className="min-w-0 flex-1 break-all font-mono text-[13px]">{shown.token}</code><CopyButton text={shown.token} label="Copy the token" /></span>
        </Notice>
      )}
      {!fresh ? <FreshCode onFresh={() => setFresh(true)} /> : (
        slots > 0 ? (
          <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); void makeToken() }}>
            <SoftField label="Label (optional)" className="min-w-0 flex-1"><Input placeholder="Entra" maxLength={80} value={label} onChange={(e) => setLabel(e.target.value)} /></SoftField>
            <Button type="submit" disabled={busy === 'make'}>{busy === 'make' ? 'Making...' : directory ? 'Make a token' : 'Create the directory and a token'}</Button>
          </form>
        ) : <Notice tone="info">A directory holds two tokens at most. Revoke one of yours to make another.</Notice>
      )}
      {directory && (
        <>
          <ul className="m-0 flex list-none flex-col gap-2 p-0">
            {directory.tokens.filter((t) => !t.revoked_at).map((t) => (
              <li key={t.id} className="flex min-h-9 items-center justify-between gap-3 rounded-2xl bg-[var(--soft-tray)] px-3.5 py-2">
                <span className="min-w-0 truncate text-[14px]">{t.label ?? 'Token'} <span className="text-[var(--soft-muted)]">{t.last_used_at ? 'used' : 'not used yet'}</span></span>
                <Button variant="ghost" size="icon-sm" aria-label={`Revoke ${t.label ?? 'the token'}`} disabled={!fresh || busy === t.id} onClick={() => void run(t.id, () => setupApi.revokeScimToken(t.id))}><Trash2 aria-hidden /></Button>
              </li>
            ))}
          </ul>
          {otherTokensNote(directory.other_live_tokens) && <p className="m-0 text-[13px] text-[var(--soft-muted)]">{otherTokensNote(directory.other_live_tokens)}</p>}
          <p className="m-0 text-[14px] leading-5">{directory.counts.users} {directory.counts.users === 1 ? 'person' : 'people'} and {directory.counts.groups} {directory.counts.groups === 1 ? 'group' : 'groups'} received so far.</p>
          {directory.last_errors.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <p className="m-0 text-[13px] font-medium">Latest errors from your identity provider</p>
              <ul className="m-0 flex list-none flex-col gap-1 p-0 text-[13px] leading-5 text-[var(--soft-ink-2)]">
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

function FinishStep({ st, onDone }: { st: SetupState; onDone: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const verified = (st.domains ?? []).filter((d) => d.verified).length
  const draft = st.sso?.draft
  return (
    <Section title="Finish">
      <ul className="m-0 list-disc pl-5 text-[14px] leading-6">
        {st.intents.includes('domain') && <li>{verified} {verified === 1 ? 'domain' : 'domains'} verified</li>}
        {st.intents.includes('sso') && <li>Single sign-on: {draft ? (draft.status === 'submitted' ? 'sent for approval' : 'saved, not sent') : 'not set up'}</li>}
        {st.intents.includes('scim') && st.scim?.available && <li>Directory sync: {st.scim.directory ? `${st.scim.directory.tokens.length} ${st.scim.directory.tokens.length === 1 ? 'token' : 'tokens'} made` : 'not set up'}</li>}
      </ul>
      <Notice tone="info">Finishing ends this link. The owners get a summary, and an owner can issue a new link if more is needed.</Notice>
      <FormError error={error} />
      <SubmitButton type="button" pending={busy} busy="Finishing..." onClick={async () => {
        setBusy(true); setError('')
        try { await setupApi.complete(); onDone() } catch (err) { setError(errorText(err)); setBusy(false) }
      }}>Finish and end this link</SubmitButton>
    </Section>
  )
}

export default OrgSetup
