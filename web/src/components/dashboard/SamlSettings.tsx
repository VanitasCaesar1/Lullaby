import { useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Textarea } from '@/components/shadcn/textarea'
import { Card, CardTitleRow, Notice, SegmentedControl, TintTag } from '@/components/soft/soft-kit'
import { clientApi, orgApi, type OAuthClient, type Organization, type SsoConfig } from '@/lib/api'
import { adminErrorText } from '@/lib/api-helpers'
import { fmt } from '@/lib/utils'
import {
  ENCRYPTION_NOTE, fingerprintDisplay, metadataFileName, nextKeyText, PREPARE_TEXT, PREPARE_TITLE, signRequestsNote,
  sloState, SLO_IDP_URL_MISSING_TEXT, SLO_NEEDS_KEY_TEXT, SLO_READY_TEXT, spKeyDialog, spKeyErrorText, spKeyPanel,
  UNAVAILABLE_TEXT, spKeyProofPurpose, type SpKeyAction, type SpKeyActor,
} from '@/lib/samlSp'
import { Download, KeyRound, Link, RefreshCw } from 'lucide-react'
import { ApiError } from '@/lib/api'
import { safeUrl } from '@/lib/safeUrl'
import { ConfirmDialog, CopyButton, Field, SelectField, ToggleRow } from './shared'

type SsoWrite = (proof?: string) => Promise<{ message: string; draft?: { version: number } }>

type Source = 'url' | 'xml'

const DAY_MS = 86_400_000

/** What the IdP administrator needs from this service. Before SAML is configured the values are
 * built from the page's own origin, which is the service that answers the SAML requests. */
function spValues(org: Organization, config: SsoConfig | null) {
  const base = `${window.location.origin}/sso/saml/${org.slug}`
  return [
    { label: 'Entity ID (Audience)', value: config?.entity_id ?? `${base}/metadata` },
    { label: 'ACS URL (Reply URL)', value: config?.acs_url ?? `${base}/acs` },
    { label: 'Metadata URL', value: config?.metadata_url ?? `${base}/metadata` },
    { label: 'Single logout URL', value: config?.slo_url ?? `${base}/slo` },
  ]
}

function CertificateExpiry({ at }: { at: string }) {
  const days = Math.floor((new Date(at).getTime() - Date.now()) / DAY_MS)
  if (days < 0) return <TintTag tone="error">Certificate expired</TintTag>
  return (
    <TintTag tone={days < 30 ? 'warning' : 'positive'}>
      Certificate expires {fmt.date(at)}
    </TintTag>
  )
}

export default function SamlSettings({
  org, config, draftVersion, needsProof, spKeyActor, onChanged,
}: {
  org: Organization
  config: SsoConfig | null
  /** The version of the pending draft, sent as `If-Match` once there is one. */
  draftVersion?: number
  /** The caller writes by platform-admin power: a save needs a `console_org_sso_change` proof. */
  needsProof?: boolean
  /** How the server says the caller changes the SP key (`sp_key.change_as`); it picks the proof of a key step. */
  spKeyActor?: SpKeyActor | null
  onChanged: () => void
}) {
  const saml = config?.type === 'saml' ? config : null
  const [source, setSource] = useState<Source>('url')
  const [metadataUrl, setMetadataUrl] = useState('')
  const [metadataXml, setMetadataXml] = useState('')
  const [idpInitiated, setIdpInitiated] = useState(false)
  const [clientId, setClientId] = useState('')
  const [clients, setClients] = useState<OAuthClient[] | null>(null)
  // The signing switch: sent only once the admin touches it, so a metadata save that turns it on by itself keeps its reason.
  const [signRequests, setSignRequests] = useState(false)
  const [signTouched, setSignTouched] = useState(false)
  const [notes, setNotes] = useState<string[]>([])
  const [spKey, setSpKey] = useState(config?.sp_key)
  // A key step waiting for its confirmation and proof.
  const [keyAction, setKeyAction] = useState<SpKeyAction | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)

  useEffect(() => { setSpKey(config?.sp_key) }, [config?.sp_key])
  useEffect(() => { setSignRequests(!!saml?.sign_requests); setSignTouched(false) }, [saml?.sign_requests])
  useEffect(() => {
    setIdpInitiated(!!saml?.allow_idp_initiated)
    setClientId(saml?.idp_initiated_client_id ?? '')
  }, [saml?.allow_idp_initiated, saml?.idp_initiated_client_id])

  useEffect(() => {
    // The client list is an admin endpoint; an organization admin who may not read it types the id.
    clientApi.list().then(setClients).catch(() => setClients(null))
  }, [])

  // A save waiting for its confirmation (`needsProof`): it runs with the proof the dialog mints.
  const [pendingSave, setPendingSave] = useState<SsoWrite | null>(null)

  const run = async (action: SsoWrite, proof?: string) => {
    setBusy(true); setError(null); setMessage(null)
    try {
      const res = await action(proof)
      setMessage(res.draft ? `Saved as draft v${res.draft.version}. Publish it to make it live.` : res.message)
      setNotes((res as { notes?: string[] }).notes ?? [])
      const sp = (res as { sp_key?: typeof spKey }).sp_key
      if (sp) setSpKey(sp)
      setMetadataXml('')
      onChanged()
    } catch (err) {
      setError(adminErrorText(err))
      // A draft that changed under this page (another admin saved, published or discarded): read it again.
      onChanged()
    } finally { setBusy(false); setPendingSave(null) }
  }

  const save = () => {
    const typed = source === 'url' ? metadataUrl.trim() : metadataXml.trim()
    // Saving only the IdP-initiated switch re-reads the metadata URL already on file.
    const known = saml?.idp_metadata_url ?? ''
    if (!typed && !known) { setError('Enter the IdP metadata URL or paste its XML.'); return }
    if (idpInitiated && !clientId.trim()) { setError('Choose the client IdP-initiated sign-in lands on.'); return }
    const body = {
      ...(typed
        ? (source === 'url' ? { metadata_url: typed } : { metadata_xml: typed })
        : { metadata_url: known }),
      allow_idp_initiated: idpInitiated,
      ...(idpInitiated ? { idp_initiated_client_id: clientId.trim() } : {}),
      ...(signTouched ? { sign_requests: signRequests } : {}),
    }
    const write: SsoWrite = (proof) => orgApi.configureSaml(org.id, body, proof, draftVersion)
    if (needsProof) setPendingSave(() => write)
    else void run(write)
  }

  const panel = spKeyPanel(spKey)
  // An owner seat or a platform admin; an admin sees the key but may not change it.
  const canChangeSpKey = !!spKeyActor
  const prepare = async () => {
    setBusy(true); setError(null); setMessage(null)
    try {
      const res = await orgApi.prepareSaml(org.id)
      setSpKey(res.sp_key)
      setMessage('The service-provider key is ready. Give your identity provider the new metadata.')
      onChanged()
    } catch (err) { setError(adminErrorText(err)) } finally { setBusy(false) }
  }

  const slo = sloState(panel, saml?.idp_slo_url)
  const runKeyAction = async (action: SpKeyAction, proof?: string) => {
    setBusy(true); setError(null); setMessage(null)
    try {
      const step = {
        rotate: orgApi.rotateSpKey,
        promote: orgApi.promoteSpKey,
        cancel: orgApi.cancelNextSpKey,
        revoke: orgApi.revokeSpKey,
      }[action]
      const res = await step(org.id, proof)
      setSpKey(res.sp_key)
      setMessage(
        action === 'revoke'
          ? 'The SP keys were revoked and a new one was made. Give your identity provider the new metadata.'
          : action === 'promote'
            ? 'The new SP key is in use. The old one is kept for seven days to decrypt, then wiped.'
            : action === 'rotate'
              ? 'A new SP key is published. Give your identity provider its certificate, then switch to it.'
              : 'The new SP key was dropped.',
      )
      setKeyAction(null)
      onChanged()
    } catch (err) {
      // The server's `error` is the machine code of the refusal (`retired_key_pending`, ...).
      const code = err instanceof ApiError ? err.message : ''
      setError(spKeyErrorText(code) ?? adminErrorText(err))
    } finally { setBusy(false) }
  }

  return (
    <Card>
      <CardTitleRow title="SAML 2.0" action={saml?.certificate_expires_at ? <CertificateExpiry at={saml.certificate_expires_at} /> : undefined} />

      <div className="mt-4 flex flex-col gap-4">
        <div>
          <p className="m-0 mb-1.5 text-body-sm font-medium leading-5">Give these to your identity provider</p>
          <div className="flex flex-col divide-y divide-[var(--lx-border)] rounded-2xl bg-[var(--lx-bg-subtle)]">
            {spValues(org, saml).map((row) => (
              <div key={row.label} className="flex items-center gap-2 py-1.5 pl-3.5 pr-1.5">
                <div className="min-w-0 flex-1">
                  <p className="m-0 text-caption leading-4 text-[var(--lx-fg-muted)]">{row.label}</p>
                  <p className="m-0 truncate font-mono text-label leading-5" title={row.value}>{row.value}</p>
                </div>
                <CopyButton text={row.value} label={`Copy ${row.label}`} />
              </div>
            ))}
          </div>
        </div>

        {panel === 'ready' && spKey?.certificate_sha256 && (
          <div className="rounded-2xl bg-[var(--lx-bg-subtle)] px-3.5 py-2.5" data-testid="sp-key-ready">
            <p className="m-0 text-body-sm font-medium leading-5">Service-provider certificate</p>
            <p className="m-0 mt-1 break-all font-mono text-caption leading-4" title="SHA-256 fingerprint">
              {fingerprintDisplay(spKey.certificate_sha256)}
            </p>
            <p className="m-0 mt-1 text-label leading-5 text-[var(--lx-fg-muted)]">
              {spKey.certificate_expires_at ? `Expires ${fmt.date(spKey.certificate_expires_at)}. ` : ''}
              Your identity provider reads it from the metadata.
            </p>
            <a
              className="mt-2 inline-flex h-9 items-center gap-1.5 rounded-full bg-[var(--lx-surface)] px-3.5 text-body-sm font-medium"
              href={safeUrl(spValues(org, saml)[2].value) ?? undefined}
              download={metadataFileName(org.slug)}
            >
              <Download className="size-4" aria-hidden /> Download metadata
            </a>
            {nextKeyText(spKey.next) && (
              <p className="m-0 mt-2 text-label leading-5">{nextKeyText(spKey.next)}</p>
            )}
            {/* The server refuses anyone else after a step-up ceremony, so they are not offered the buttons. */}
            {canChangeSpKey && (
              <div className="mt-2.5 flex flex-wrap gap-2" aria-label="SP key">
                {spKey.next ? (
                  <>
                    <Button variant="outline" disabled={busy} onClick={() => setKeyAction('promote')}>Switch to the new key</Button>
                    <Button variant="outline" disabled={busy} onClick={() => setKeyAction('cancel')}>Drop the new key</Button>
                  </>
                ) : (
                  <Button variant="outline" disabled={busy} onClick={() => setKeyAction('rotate')}>Publish a new key</Button>
                )}
                <Button variant="outline" disabled={busy} onClick={() => setKeyAction('revoke')}>Revoke keys</Button>
              </div>
            )}
            <p className="m-0 mt-1.5 text-caption leading-4 text-[var(--lx-fg-muted)]">Only an owner can change the SP key.</p>
          </div>
        )}
        {panel === 'prepare' && (
          <Notice
            tone="info"
            title={PREPARE_TITLE}
            action={<Button loading={busy} onClick={() => void prepare()}><KeyRound /> Prepare</Button>}
          >
            {PREPARE_TEXT}
          </Notice>
        )}
        {panel === 'unavailable' && <Notice tone="warning" title="No signing key on this server">{UNAVAILABLE_TEXT}</Notice>}

        <SegmentedControl
          label="IdP metadata source"
          value={source}
          onChange={setSource}
          items={[{ value: 'url', label: 'Metadata URL' }, { value: 'xml', label: 'Paste XML' }]}
          className="self-start"
        />

        {source === 'url' ? (
          <Field label="IdP metadata URL">
            <Input
              placeholder={saml?.idp_metadata_url ?? 'https://idp.example.com/metadata'}
              value={metadataUrl}
              onChange={(e) => setMetadataUrl(e.target.value)}
            />
          </Field>
        ) : (
          <Field label="IdP metadata XML">
            <Textarea
              placeholder="<md:EntityDescriptor ...>"
              value={metadataXml}
              onChange={(e) => setMetadataXml(e.target.value)}
              spellCheck={false}
              className="min-h-28 font-mono text-caption"
            />
          </Field>
        )}
        <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
          The URL is fetched once, now. Pasted XML is never fetched. Use Refresh to read the URL again.
        </p>

        <div className="rounded-2xl bg-[var(--lx-bg-subtle)] px-3.5 py-1">
          <ToggleRow
            label="Allow IdP-initiated sign-in"
            hint="Accept sign-ins that start at the identity provider. Off is safer: every sign-in then answers a request made here."
            checked={idpInitiated}
            disabled={busy}
            onChange={setIdpInitiated}
          />
          {idpInitiated && (
            <div className="pb-3">
              {clients ? (
                <SelectField
                  label="Lands on client"
                  value={clientId}
                  options={clients.map((c) => ({ id: c.client_id, label: c.client_name || c.client_id }))}
                  onChange={setClientId}
                  hint="The user is sent to this client's first registered redirect URI."
                />
              ) : (
                <Field label="Lands on client" hint="Client id. The user is sent to its first registered redirect URI.">
                  <Input aria-label="Client id" value={clientId} onChange={(e) => setClientId(e.target.value)} />
                </Field>
              )}
            </div>
          )}
        </div>

        <div data-testid="slo-state">
          {slo === 'needs_key' && <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">{SLO_NEEDS_KEY_TEXT}</p>}
          {slo === 'idp_url_missing' && <Notice tone="warning" title="IdP logout URL missing">{SLO_IDP_URL_MISSING_TEXT}</Notice>}
          {slo === 'ready' && <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">{SLO_READY_TEXT}</p>}
        </div>

        <div className="rounded-2xl bg-[var(--lx-bg-subtle)] px-3.5 py-1">
          <ToggleRow
            label="Sign requests"
            hint={signRequestsNote({ on: signRequests, idpAsked: notes.some((n) => /asks for them/.test(n)), keyPanel: panel })}
            checked={signRequests}
            disabled={busy || panel !== 'ready'}
            onChange={(v) => { setSignRequests(v); setSignTouched(true) }}
          />
        </div>
        <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">{ENCRYPTION_NOTE}</p>

        <ErrorMessage error={error} />
        {notes.map((n) => <Notice key={n} tone="info">{n}</Notice>)}
        {message && <Notice tone="positive">{message}</Notice>}

        <div className="flex flex-wrap items-center gap-2">
          <Button loading={busy} onClick={save}>
            <Link /> Save SAML draft
          </Button>
          {saml?.idp_metadata_url && (
            <Button variant="outline" disabled={busy} onClick={() => void run(() => orgApi.refreshSamlMetadata(org.id, draftVersion))}>
              <RefreshCw /> Refresh metadata
            </Button>
          )}
        </div>
        {saml?.metadata_fetched_at && (
          <p className="m-0 text-label text-[var(--lx-fg-muted)]">Metadata fetched {fmt.date(saml.metadata_fetched_at)}</p>
        )}
      </div>
      <ConfirmDialog
        isOpen={!!pendingSave}
        title={`Save a SAML draft for ${org.name}?`}
        confirmLabel="Save draft"
        danger={false}
        stepUp="console_org_sso_change"
        pending={busy}
        onConfirm={(proof) => { if (pendingSave) void run(pendingSave, proof) }}
        onCancel={() => setPendingSave(null)}
      >
        <p>The draft is not live until it is published. You are changing it as a platform administrator, not as a member of the organization.</p>
      </ConfirmDialog>
      <ConfirmDialog
        isOpen={!!keyAction}
        title={keyAction ? spKeyDialog(keyAction).title : ''}
        confirmLabel={keyAction ? spKeyDialog(keyAction).confirm : 'Confirm'}
        danger={keyAction ? spKeyDialog(keyAction).danger : false}
        stepUp={spKeyProofPurpose(spKeyActor ?? 'owner')}
        stepUpOrganizationId={org.id}
        pending={busy}
        error={error}
        onConfirm={(proof) => { if (keyAction) void runKeyAction(keyAction, proof) }}
        onCancel={() => setKeyAction(null)}
      >
        <p>{keyAction ? spKeyDialog(keyAction).body : ''}</p>
      </ConfirmDialog>
    </Card>
  )
}
