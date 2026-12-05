import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import {
  Notice, Skeleton, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, StatusDot, type TagTone, TintTag,
} from '@/components/soft/soft-kit'
import { RollingNumber } from '@/components/panelui/rolling-number'
import {
  adminErrorText, getSecretsStatus, rotateSecrets,
  type SecretsRotationRow, type SecretsStatusRow,
} from '@/lib/api-helpers'
import { ConfirmDialog } from '@/components/dashboard/shared'
import { fmt } from '@/lib/utils'
import { getLocale } from '@/lib/i18n'
import { RefreshCw } from 'lucide-react'

const STORE_LABEL: Record<string, string> = {
  'users.totp_secret': 'Authenticator secrets',
  'users.backup_codes': 'Backup codes',
  'webhooks.secret': 'Webhook signing secrets',
  'organizations.sso_config': 'Organization SSO settings',
  'sso_config_drafts.config': 'Organization SSO drafts',
  'signing_keys.private_sealed': 'Signing keys',
  'log_streams.secret': 'Log stream secrets',
}

/** One headline: a quiet label, the value (a number rolls, a word is a tag), and what it means. */
function Figure({ label, value, tag, sub }: { label: string; value?: number; tag?: { tone: TagTone; text: string } | string; sub?: string }) {
  return (
    <div className="flex min-h-24 flex-col gap-1.5 border-s border-[var(--lx-border)] ps-5">
      <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">{label}</p>
      <div className="flex min-h-9 items-center text-heading font-semibold leading-9 tracking-tight tabular-nums text-[var(--lx-fg)]">
        {typeof tag === 'object' ? <TintTag tone={tag.tone} className="h-7 text-body-sm">{tag.text}</TintTag>
          : typeof tag === 'string' ? <span className="truncate font-mono text-title-sm font-semibold">{tag}</span>
          : <RollingNumber value={value ?? 0} format={{ maximumFractionDigits: 0 }} locales={getLocale()} duration={500} />}
      </div>
      {sub && <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">{sub}</p>}
    </div>
  )
}

export default function Secrets() {
  const [status, setStatus] = useState<SecretsStatusRow | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [confirm, setConfirm] = useState(false)
  const [rotating, setRotating] = useState(false)
  const [rotateError, setRotateError] = useState<string | null>(null)
  const [result, setResult] = useState<SecretsRotationRow | null>(null)

  const load = useCallback(() => {
    getSecretsStatus()
      .then((s) => { setStatus(s); setLoadError(null) })
      .catch((err) => setLoadError(adminErrorText(err)))
  }, [])
  useEffect(() => { load() }, [load])

  const rotate = async (proof?: string) => {
    setRotating(true)
    setRotateError(null)
    try {
      const res = await rotateSecrets(proof)
      setResult(res)
      setStatus(res.status)
      setConfirm(false)
    } catch (err) {
      setRotateError(adminErrorText(err))
    } finally {
      setRotating(false)
    }
  }

  const header = (
    <SoftPageHeader
      title="Secrets"
      subtitle="Encryption of stored secrets and their key rotation. Only counts are shown, never values."
      actions={status ? (
        <Button onClick={() => { setRotateError(null); setConfirm(true) }} disabled={!status.enabled}><RefreshCw /> Rotate now</Button>
      ) : undefined}
    />
  )

  if (loadError) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <ErrorMessage error={`Couldn't load secrets status: ${loadError}`} />
      </SoftPage>
    )
  }
  if (!status) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <div role="status" aria-busy="true" aria-label="Loading secrets status" className="flex flex-col gap-4">
          <Skeleton className="h-32" />
          <Skeleton className="h-56" />
        </div>
      </SoftPage>
    )
  }

  return (
    <SoftPage className="soft-skin">
      {header}

      {!status.enabled && (
        <Notice tone="warning" title="Encryption is off">SECRETS_MASTER_KEYS isn't set, so secrets are stored as they are and there is nothing to rotate to.</Notice>
      )}

      {status.stores.some((s) => (s.untrusted ?? 0) > 0) && (
        <Notice tone="warning" title="A signing key isn't sealed">
          A row in the signing keys holds a value that isn't an encrypted key. It's never used or encrypted by a rotation; look at it. Old keys stay in SECRETS_MASTER_KEYS until it's gone.
        </Notice>
      )}

      {result && (
        <Notice tone={result.failed > 0 ? 'warning' : 'positive'} title="Rotation finished">
          {fmt.number(result.rotated)} rows rewritten under {result.active_kid}
          {result.failed > 0 ? `, ${fmt.number(result.failed)} couldn't be opened with any listed key and were left as they were.` : '.'}
        </Notice>
      )}

      {/* Figures on the page ground, split by vertical rules; the outer clip hides the first column's rule. */}
      <div className="overflow-hidden">
        <div role="group" aria-label="Encryption summary" className="-ms-px grid grid-cols-2 gap-y-6 xl:grid-cols-4">
          <Figure label="Encryption" tag={{ tone: status.enabled ? 'positive' : 'warning', text: status.enabled ? 'Enabled' : 'Off' }} />
          <Figure label="Active key" tag={status.active_kid ?? 'none'} sub={status.kids.length > 1 ? `${status.kids.length} keys listed` : status.kids.length === 1 ? '1 key listed' : undefined} />
          <Figure label="Stragglers" value={status.stragglers} sub="Rows not yet on the active key (plaintext or an older key)" />
          <Figure
            label="Old keys"
            tag={{ tone: status.safe_to_drop_old_keys ? 'positive' : 'neutral', text: status.safe_to_drop_old_keys ? 'Safe to remove' : 'Still needed' }}
            sub={status.safe_to_drop_old_keys ? 'Every row is on the active key' : 'Keep them in SECRETS_MASTER_KEYS until stragglers are 0'}
          />
        </div>
      </div>

      <SoftSection title="Stores" footnote="Plaintext and older-key rows are what a rotation rewrites.">
        <Table className="min-w-[30rem]">
          <TableHeader>
            <TableRow>
              <TableHead>Store</TableHead>
              <TableHead className="text-right">Secrets</TableHead>
              <TableHead className="text-right">Plaintext</TableHead>
              <TableHead className="text-right">Older key</TableHead>
              {result && <TableHead className="text-right">Last rotation</TableHead>}
            </TableRow>
          </TableHeader>
          <TableBody>
            {status.stores.map((s) => {
              const r = result?.stores.find((x) => x.store === s.store)
              return (
                <TableRow key={s.store}>
                  <TableCell>
                    <span className="block text-body">{STORE_LABEL[s.store] ?? s.store}</span>
                    <code className="text-caption text-[var(--lx-fg-muted)]">{s.store}</code>
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{fmt.number(s.total)}</TableCell>
                  <TableCell className="text-right tabular-nums">
                    {s.plaintext > 0 ? <StatusDot tone="warning" label={fmt.number(s.plaintext)} className="justify-end font-semibold text-[var(--lx-fg)]" /> : fmt.number(s.plaintext)}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {s.other_kid > 0 ? <StatusDot tone="warning" label={fmt.number(s.other_kid)} className="justify-end font-semibold text-[var(--lx-fg)]" /> : fmt.number(s.other_kid)}
                  </TableCell>
                  {result && <TableCell className="text-right text-label text-[var(--lx-fg-muted)]">{r ? `${r.rotated} rotated${r.failed ? `, ${r.failed} failed` : ''}${r.skipped ? `, ${r.skipped} skipped` : ''}` : '-'}</TableCell>}
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      </SoftSection>

      {status.key_versions.length > 0 && (
        <SoftSection title="Key history">
          <SoftList>
            {status.key_versions.map((k) => (
              <SoftListRow
                key={k.kid}
                className="min-h-12"
                title={<code className="font-mono text-body-sm">{k.kid}</code>}
                subtitle={`Activated ${fmt.date(k.activated_at)}${k.retired_at ? ` · retired ${fmt.date(k.retired_at)}` : ''}`}
                trailing={k.kid === status.active_kid ? <TintTag tone="positive">Active</TintTag> : undefined}
              />
            ))}
          </SoftList>
        </SoftSection>
      )}

      <ConfirmDialog isOpen={confirm} title="Rotate secrets" confirmLabel="Rotate" stepUp="console_secret_rotate" danger={false} pending={rotating} error={rotateError} onConfirm={rotate} onCancel={() => setConfirm(false)}>
        <p>Rewrite every stored secret under the active key{status.active_kid ? <> (<code className="text-label">{status.active_kid}</code>)</> : ''}. {fmt.number(status.stragglers)} {status.stragglers === 1 ? 'row is' : 'rows are'} not on it yet.</p>
        <p>Nothing changes for users. The action is recorded in the audit log.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
