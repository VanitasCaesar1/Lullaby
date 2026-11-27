import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Notice } from '@/components/soft/soft-kit'
import { orgApi, type Organization, type SsoDraft } from '@/lib/api'
import { adminErrorText } from '@/lib/api-helpers'
import { ConfirmDialog } from './shared'

/** Fields shown by name in the draft's change list; the server names a secret and never sends its value. */
function changeLine(change: SsoDraft['diff'][number]): string {
  if (change.secret) return `${change.field} (changed)`
  const show = (v: unknown) => (v === undefined || v === null ? 'none' : typeof v === 'string' ? v : JSON.stringify(v))
  return `${change.field}: ${show(change.old)} to ${show(change.new)}`
}

/**
 * A saved draft of the SSO connection. Saving the SAML or OIDC form writes a draft, not the live connection (members
 * keep signing in with the live settings); Publish makes it live. Until approval by an owner arrives this is the
 * interim route, with today's authority.
 */
export default function SsoDraftBar({
  org, draft, needsProof, onChanged,
}: {
  org: Organization
  draft: SsoDraft
  /** The caller acts by platform-admin power: publishing needs a `console_org_sso_change` proof. */
  needsProof?: boolean
  onChanged: () => void
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // The write waiting for its confirmation (and, for a platform admin acting by power, its proof).
  const [confirming, setConfirming] = useState<'publish' | 'discard' | null>(null)

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true); setError(null)
    try {
      await action()
      setConfirming(null)
    } catch (err) {
      setError(adminErrorText(err))
    } finally {
      setBusy(false)
      onChanged()
    }
  }

  return (
    <>
      <Notice
        tone="warning"
        title={draft.via_setup_link ? `Draft v${draft.version} from the IT setup link` : `Saved as draft v${draft.version}`}
        action={(
          <div className="flex gap-2">
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => (needsProof ? setConfirming('discard') : void run(() => orgApi.discardSsoDraft(org.id, draft.version)))}
            >
              Discard
            </Button>
            <Button loading={busy} onClick={() => setConfirming('publish')}>Publish</Button>
          </div>
        )}
      >
        Not live yet: members still sign in with the live settings.
        {draft.via_setup_link && ' It was written through the IT setup link by your IT contact, not by a person in this organization; check it before you publish it.'}
        {draft.diff.length > 0 && (
          <ul className="m-0 mt-1 list-disc pl-5 text-label">
            {draft.diff.slice(0, 8).map((c) => <li key={c.field}>{changeLine(c)}</li>)}
            {draft.diff.length > 8 && <li>and {draft.diff.length - 8} more</li>}
          </ul>
        )}
      </Notice>
      <ErrorMessage error={error} />
      <ConfirmDialog
        isOpen={confirming === 'publish'}
        title={`Publish draft v${draft.version} for ${org.name}?`}
        confirmLabel="Publish"
        danger={false}
        stepUp={needsProof ? 'console_org_sso_change' : undefined}
        pending={busy}
        error={error}
        onConfirm={(proof) => void run(() => orgApi.publishSsoDraft(org.id, draft.version, proof))}
        onCancel={() => setConfirming(null)}
      >
        <p>Members of {org.name} sign in with these settings from the next sign-in.</p>
      </ConfirmDialog>
      <ConfirmDialog
        isOpen={confirming === 'discard'}
        title={`Discard draft v${draft.version} for ${org.name}?`}
        confirmLabel="Discard"
        stepUp="console_org_sso_change"
        pending={busy}
        error={error}
        onConfirm={(proof) => void run(() => orgApi.discardSsoDraft(org.id, draft.version, proof))}
        onCancel={() => setConfirming(null)}
      >
        <p>The saved settings are deleted. The live connection is unchanged.</p>
      </ConfirmDialog>
    </>
  )
}
