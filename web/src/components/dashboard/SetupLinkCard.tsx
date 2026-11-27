import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Link2 } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Checkbox } from '@/components/shadcn/checkbox'
import { Input } from '@/components/shadcn/input'
import { Card, Notice, SoftSection, Tray } from '@/components/soft/soft-kit'
import { setupLinkApi } from '@/lib/api/setupLinks'
import { describeError } from '@/lib/errors'
import { expiryChoices, intentChoices, linkStatusCopy, setupLinkUrlHint, type SetupLinkStatus } from '@/lib/setupLinkAdmin'
import { ConfirmDialog, Field, FormDialog, ListSkeleton, SelectField } from './shared'

const FORM_ID = 'issue-setup-link'

/**
 * "IT setup link": an owner (or a platform admin acting by that power) invites one outside IT contact to set up the
 * organization's single sign-on without an account here. Issuing and revoking need an anchored passkey or
 * authenticator-app proof for this organization (never an emailed code). Nothing the contact enters goes live until an
 * owner approves it. The link itself is in the email to the contact: this card never has it.
 */
export default function SetupLinkCard({ orgId, orgName, canManage }: { orgId: string; orgName: string; canManage: boolean }) {
  const [link, setLink] = useState<SetupLinkStatus | null | undefined>(undefined)
  const [available, setAvailable] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)
  const [issuing, setIssuing] = useState(false)
  const [revoking, setRevoking] = useState(false)
  const [busy, setBusy] = useState(false)
  const [sentNote, setSentNote] = useState(false)

  const [contact, setContact] = useState('')
  const [intents, setIntents] = useState<string[]>([])
  const [days, setDays] = useState(String(expiryChoices().find((c) => c.default)?.days ?? 7))
  const [formError, setFormError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      const res = await setupLinkApi.get(orgId)
      setLink(res.link); setAvailable(res.available_intents)
    } catch (err) {
      setLink(null); setError(describeError(err, 'Could not load the setup link.'))
    }
  }, [orgId])

  useEffect(() => { setLink(undefined); setError(null); setSentNote(false); void load() }, [load])

  const choices = intentChoices(available)
  const openIssue = () => {
    setContact(''); setFormError(null); setIntents(choices.map((c) => c.id)); setIssuing(true)
  }

  const issue = async (mintProof: () => Promise<string | undefined>) => {
    const address = contact.trim()
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address)) { setFormError('Enter the IT contact\'s email address.'); return }
    if (intents.length === 0) { setFormError('Choose at least one step for the link.'); return }
    setBusy(true); setFormError(null)
    try {
      const proof = await mintProof()
      const res = await setupLinkApi.issue(orgId, { contact_email: address, intents, days: Number(days) }, proof)
      setLink(res); setIssuing(false); setSentNote(true)
      await load()
    } catch (err) {
      setFormError(describeError(err, 'Could not issue the link.'))
    } finally { setBusy(false) }
  }

  const revoke = async (proof?: string) => {
    setBusy(true); setError(null)
    try {
      await setupLinkApi.revoke(orgId, proof)
      setRevoking(false); setSentNote(false)
      await load()
    } catch (err) {
      setError(describeError(err, 'Could not revoke the link.'))
    } finally { setBusy(false) }
  }

  const copy = link ? linkStatusCopy(link) : null
  const active = link && (link.state === 'active' || link.state === 'locked')

  return (
    <SoftSection
      title="IT setup link"
      footnote="Invite the person who runs your identity provider to set up single sign-on without an account here. Everything they submit waits for an owner's approval with a passkey or authenticator app."
    >
      <Tray>
        <Card className="flex flex-col gap-3">
          <ErrorMessage error={error} />
          {link === undefined ? <ListSkeleton rows={1} label="Loading the setup link" /> : copy ? (
            <>
              <Notice tone={copy.tone} title={copy.title}>
                <p className="m-0">{copy.detail}</p>
                {copy.progress.length > 0 && (
                  <ul className="m-0 mt-1 list-disc pl-5 text-label">{copy.progress.map((p) => <li key={p}>{p}</li>)}</ul>
                )}
              </Notice>
              {sentNote && <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">{setupLinkUrlHint()}</p>}
            </>
          ) : (
            <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">No link is active. {canManage ? 'Issue one to invite your IT contact.' : 'An owner can issue one.'}</p>
          )}
          {canManage && (
            <div className="flex flex-wrap gap-2">
              <Button onClick={openIssue} disabled={choices.length === 0}><Link2 aria-hidden /> {active ? 'Replace the link' : 'Invite your IT contact'}</Button>
              {active && <Button variant="outline" onClick={() => { setError(null); setRevoking(true) }}>Revoke</Button>}
            </div>
          )}
        </Card>
      </Tray>

      <FormDialog
        open={issuing}
        title="Invite your IT contact"
        formId={FORM_ID}
        submitLabel="Send the link"
        busy={busy}
        error={formError}
        stepUp="setup_link_manage"
        stepUpOrganizationId={orgId}
        onSubmit={(mint) => void issue(mint)}
        onClose={() => setIssuing(false)}
      >
        <Field label="Their email address" hint="It can be outside your organization, such as an IT vendor. Every owner is emailed when the link is issued.">
          <Input type="email" autoComplete="off" placeholder="it@example.com" value={contact} onChange={(e) => setContact(e.target.value)} />
        </Field>
        <fieldset className="m-0 flex min-w-0 flex-col gap-2 border-0 p-0">
          <legend className="mb-1 p-0 text-body-sm font-medium">What they may do</legend>
          {choices.map((c) => (
            <label key={c.id} className="flex items-start gap-2.5 text-body-sm leading-5">
              <Checkbox
                checked={intents.includes(c.id)}
                onCheckedChange={(on) => setIntents((cur) => (on ? [...cur, c.id] : cur.filter((i) => i !== c.id)))}
              />
              <span>{c.label}</span>
            </label>
          ))}
        </fieldset>
        <SelectField label="Works for" value={days} options={expiryChoices().map((c) => ({ id: String(c.days), label: c.label }))} onChange={setDays} />
        <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
          Passkeys and authenticator apps added to your organization's people after this moment will not count as proof for it.
        </p>
      </FormDialog>

      <ConfirmDialog
        isOpen={revoking}
        title={`Revoke the setup link for ${orgName}?`}
        confirmLabel="Revoke"
        stepUp="setup_link_manage"
        stepUpOrganizationId={orgId}
        pending={busy}
        error={error}
        onConfirm={(proof) => void revoke(proof)}
        onCancel={() => setRevoking(false)}
      >
        <p>The link and anyone signed in through it stop at once. What they already submitted stays for owners to approve or discard.</p>
      </ConfirmDialog>
    </SoftSection>
  )
}
