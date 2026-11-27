import { useState, useEffect, type FormEvent } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Archive } from 'lucide-react'
import { accountOrgs } from '@/lib/api-helpers'
import { orgsApi } from '@/lib/api/orgs'
import { Card, ListSkeleton, SoftField, SoftSection, Tray } from '@/components/soft/soft-kit'
import { ConfirmDialog } from '@/components/dashboard/shared'
import { errText } from './orgShared'

/**
 * Name, slug and archiving an organization. Shared by the account page (owners and admins) and the console
 * (platform admins). The server decides who may do what; `canArchive` only hides the control. An organization is
 * never deleted: archiving takes access away from its members and keeps its records, and a platform admin can
 * restore it (the console sheet has the Restore action).
 */
export function OrgProfileTab({ orgId, canArchive, needsStepUp, archived, onRenamed, onArchived }: {
  orgId: string
  canArchive: boolean
  /** A platform admin who is not the owner: the server wants a `console_org_delete` proof, so the dialog collects one. */
  needsStepUp?: boolean
  /** Already archived: the name and address are read only and there is nothing to archive. */
  archived?: boolean
  /** Called with the saved name and slug so a list can follow. */
  onRenamed?: (name: string, slug: string) => void
  onArchived?: () => void
}) {
  const [loaded, setLoaded] = useState(false)
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [saved, setSaved] = useState({ name: '', slug: '' })
  const [hasSso, setHasSso] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [confirming, setConfirming] = useState(false)
  const [typed, setTyped] = useState('')
  const [archiving, setArchiving] = useState(false)
  const [archiveError, setArchiveError] = useState('')

  useEffect(() => {
    let live = true
    accountOrgs.get(orgId)
      .then((o) => {
        if (!live) return
        setName(o.name); setSlug(o.slug ?? ''); setSaved({ name: o.name, slug: o.slug ?? '' }); setHasSso(!!o.has_sso)
      })
      .catch((err) => { if (live) setError(errText(err)) })
      .finally(() => { if (live) setLoaded(true) })
    return () => { live = false }
  }, [orgId])

  const dirty = name.trim() !== saved.name || slug.trim() !== saved.slug

  const save = async (e: FormEvent) => {
    e.preventDefault()
    setSaving(true); setError(''); setSuccess('')
    try {
      const body: { name?: string; slug?: string } = {}
      if (name.trim() !== saved.name) body.name = name.trim()
      if (slug.trim() !== saved.slug) body.slug = slug.trim()
      const res = await orgsApi.update(orgId, body)
      setSaved({ name: res.name, slug: res.slug }); setName(res.name); setSlug(res.slug)
      setSuccess('Saved')
      onRenamed?.(res.name, res.slug)
    } catch (err) {
      setError(errText(err))
    } finally {
      setSaving(false)
    }
  }

  const archive = async (proof?: string) => {
    setArchiving(true); setArchiveError('')
    try {
      await orgsApi.archive(orgId, proof)
      setConfirming(false)
      onArchived?.()
    } catch (err) {
      setArchiveError(errText(err))
    } finally {
      setArchiving(false)
    }
  }

  if (!loaded) return <ListSkeleton rows={2} />

  return (
    <div className="flex flex-col gap-7">
      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />
      <SoftSection title="Name and address" footnote={hasSso ? 'The address is locked while single sign-on is on: your identity provider holds links built from it.' : 'The address is the short name in sign-in links. Lowercase letters, digits and dashes.'}>
        <Tray>
          <Card className="p-5">
            <form onSubmit={save} className="flex flex-col gap-4">
              <SoftField label="Organization name" htmlFor="org-profile-name">
                <Input id="org-profile-name" value={name} maxLength={120} disabled={archived} onChange={(e) => setName(e.target.value)} />
              </SoftField>
              <SoftField label="Address (slug)" htmlFor="org-profile-slug">
                <Input id="org-profile-slug" value={slug} disabled={hasSso || archived} className="font-mono" onChange={(e) => setSlug(e.target.value)} />
              </SoftField>
              <div className="flex justify-end">
                <Button type="submit" disabled={archived || saving || !dirty || !name.trim() || !slug.trim()} loading={saving}>
                  Save changes
                </Button>
              </div>
            </form>
          </Card>
        </Tray>
      </SoftSection>

      {canArchive && !archived && (
        <SoftSection title="Archive organization" footnote="Members lose access straight away and sign in through it stops. Nothing is deleted: its records, members and roles are kept, and a platform administrator can restore it. People keep their Lullaby accounts. Child organizations have to be archived first.">
          <Tray>
            <Card className="flex items-center justify-between gap-4 p-5">
              <p className="m-0 text-body-sm text-[var(--lx-fg-muted)]">Only a platform administrator can undo this.</p>
              <Button variant="destructive" onClick={() => { setTyped(''); setArchiveError(''); setConfirming(true) }}><Archive /> Archive organization</Button>
            </Card>
          </Tray>
        </SoftSection>
      )}

      <ConfirmDialog
        isOpen={confirming}
        title={`Archive ${saved.name}?`}
        confirmLabel="Archive organization"
        stepUp={needsStepUp ? 'console_org_delete' : undefined}
        confirmDisabled={typed.trim() !== saved.slug}
        pending={archiving}
        error={archiveError}
        onConfirm={archive}
        onCancel={() => setConfirming(false)}
      >
        <p>Members lose access to {saved.name} now, and sign-in through its domain and single sign-on stops. Its records are kept, and a platform administrator can restore it.</p>
        <p>Type <span className="font-mono">{saved.slug}</span> to confirm.</p>
        <Input aria-label="Type the slug to confirm" value={typed} onChange={(e) => setTyped(e.target.value)} className="font-mono" autoComplete="off" />
      </ConfirmDialog>
    </div>
  )
}
