import { useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Card, CardTitleRow, Notice, TintTag } from '@/components/soft/soft-kit'
import { orgApi, type OidcClaimMapping, type Organization, type SsoConfig } from '@/lib/api'
import { adminErrorText } from '@/lib/api-helpers'
import { Link, RefreshCw } from 'lucide-react'
import { ConfirmDialog, CopyButton, Field } from './shared'

type SsoWrite = (proof?: string) => Promise<{ message: string; draft?: { version: number } }>

const DEFAULT_SCOPES = 'openid profile email'
const DEFAULT_MAPPING: OidcClaimMapping = { email: 'email', name: 'name', picture: 'picture', groups: 'groups' }

/** The redirect URI the IdP administrator registers. Before OIDC is configured the value is built
 * from the page's own origin, which is the service that answers the callback. */
function callbackUrl(org: Organization, config: SsoConfig | null) {
  return config?.callback_url ?? `${window.location.origin}/sso/oidc/${org.slug}/callback`
}

export default function OidcSettings({
  org, config, draftVersion, needsProof, onChanged,
}: {
  org: Organization
  config: SsoConfig | null
  /** The version of the pending draft, sent as `If-Match` once there is one. */
  draftVersion?: number
  /** The caller writes by platform-admin power: a save needs a `console_org_sso_change` proof. */
  needsProof?: boolean
  onChanged: () => void
}) {
  const oidc = config?.type === 'oidc' ? config : null
  const [issuer, setIssuer] = useState('')
  const [clientId, setClientId] = useState('')
  // Write-only: never filled from the server, cleared after every save.
  const [clientSecret, setClientSecret] = useState('')
  const [scopes, setScopes] = useState(DEFAULT_SCOPES)
  const [mapping, setMapping] = useState<OidcClaimMapping>(DEFAULT_MAPPING)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)

  useEffect(() => {
    setIssuer(oidc?.issuer ?? '')
    setClientId(oidc?.client_id ?? '')
    setScopes(oidc?.scopes?.join(' ') ?? DEFAULT_SCOPES)
    setMapping({ ...DEFAULT_MAPPING, ...oidc?.claim_mapping })
  }, [oidc?.issuer, oidc?.client_id, oidc?.scopes, oidc?.claim_mapping])

  // A save waiting for its confirmation (`needsProof`): it runs with the proof the dialog mints.
  const [pendingSave, setPendingSave] = useState<SsoWrite | null>(null)

  const run = async (action: SsoWrite, proof?: string) => {
    setBusy(true); setError(null); setMessage(null)
    try {
      const res = await action(proof)
      setMessage(res.draft ? `Saved as draft v${res.draft.version}. Publish it to make it live.` : res.message)
      setClientSecret('')
      onChanged()
    } catch (err) {
      setError(adminErrorText(err))
      // A draft that changed under this page (another admin saved, published or discarded): read it again.
      onChanged()
    } finally { setBusy(false); setPendingSave(null) }
  }

  const save = () => {
    const sameClient = !!oidc?.secret_set && oidc.issuer === issuer.trim() && oidc.client_id === clientId.trim()
    if (!issuer.trim() || !clientId.trim()) { setError('Enter the issuer URL and the client ID.'); return }
    if (!issuer.trim().startsWith('https://')) { setError('The issuer must be an https URL.'); return }
    if (!clientSecret && !sameClient) { setError('Enter the client secret.'); return }
    const name = (v?: string | null) => v?.trim() || undefined
    const write: SsoWrite = (proof) => orgApi.configureOidc(org.id, {
      issuer: issuer.trim(),
      client_id: clientId.trim(),
      ...(clientSecret ? { client_secret: clientSecret } : {}),
      scopes: scopes.split(/[\s,]+/).filter(Boolean),
      claim_mapping: {
        email: mapping.email.trim(),
        name: name(mapping.name),
        picture: name(mapping.picture),
        groups: name(mapping.groups),
      },
    }, proof, draftVersion)
    if (needsProof) setPendingSave(() => write)
    else void run(write)
  }

  const url = callbackUrl(org, oidc)
  const claim = (key: keyof OidcClaimMapping, label: string) => (
    <Field label={label}>
      <Input
        aria-label={`${label} claim`}
        value={mapping[key] ?? ''}
        onChange={(e) => setMapping({ ...mapping, [key]: e.target.value })}
      />
    </Field>
  )

  return (
    <Card>
      <CardTitleRow title="OpenID Connect" action={oidc ? <TintTag tone="positive">Configured</TintTag> : undefined} />

      <div className="mt-4 flex flex-col gap-4">
        <div>
          <p className="m-0 mb-1.5 text-body-sm font-medium leading-5">Register this redirect URI with your identity provider</p>
          <div className="flex items-center gap-2 rounded-2xl bg-[var(--lx-bg-subtle)] py-1.5 pl-3.5 pr-1.5">
            <p className="m-0 min-w-0 flex-1 truncate font-mono text-label leading-5" title={url}>{url}</p>
            <CopyButton text={url} label="Copy redirect URI" />
          </div>
        </div>

        <Field label="Issuer URL" hint="https only. Discovery runs when you save a draft; use Refresh discovery after the provider changes its keys or endpoints.">
          <Input
            placeholder="https://login.example.com"
            value={issuer}
            onChange={(e) => setIssuer(e.target.value)}
          />
        </Field>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Field label="Client ID">
            <Input value={clientId} onChange={(e) => setClientId(e.target.value)} />
          </Field>
          <Field
            label="Client secret"
            hint={oidc?.secret_set ? 'A secret is stored. Leave empty to keep it.' : undefined}
          >
            <Input
              type="password"
              autoComplete="new-password"
              placeholder={oidc?.secret_set ? '••••••••' : ''}
              value={clientSecret}
              onChange={(e) => setClientSecret(e.target.value)}
            />
          </Field>
        </div>

        <Field label="Scopes" hint="Separated by spaces. openid is always requested.">
          <Input value={scopes} onChange={(e) => setScopes(e.target.value)} />
        </Field>

        <div>
          <p className="m-0 mb-1.5 text-body-sm font-medium leading-5">Claim mapping</p>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            {claim('email', 'E-mail')}
            {claim('name', 'Name')}
            {claim('picture', 'Picture')}
            {claim('groups', 'Groups')}
          </div>
          <p className="m-0 mt-1.5 text-label leading-5 text-[var(--lx-fg-muted)]">
            The name of the claim in the ID token that holds each value. People are matched by the provider and subject, never by e-mail.
          </p>
        </div>

        <ErrorMessage error={error} />
        {message && <Notice tone="positive">{message}</Notice>}

        <div className="flex flex-wrap items-center gap-2">
          <Button loading={busy} onClick={save}>
            <Link /> Save OIDC draft
          </Button>
          {oidc && (
            <Button variant="outline" disabled={busy} onClick={() => void run(() => orgApi.refreshOidcDiscovery(org.id))}>
              <RefreshCw /> Refresh discovery
            </Button>
          )}
        </div>
      </div>
      <ConfirmDialog
        isOpen={!!pendingSave}
        title={`Save an OIDC draft for ${org.name}?`}
        confirmLabel="Save draft"
        danger={false}
        stepUp="console_org_sso_change"
        pending={busy}
        onConfirm={(proof) => { if (pendingSave) void run(pendingSave, proof) }}
        onCancel={() => setPendingSave(null)}
      >
        <p>The draft is not live until it is published. You are changing it as a platform administrator, not as a member of the organization.</p>
      </ConfirmDialog>
    </Card>
  )
}
