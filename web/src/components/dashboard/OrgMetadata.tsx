import { useEffect, useState } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { ConfirmDialog } from '@/components/dashboard/shared'
import { Textarea } from '@/components/shadcn/textarea'
import { orgAdminApi, type OrgAdminDetail } from '@/lib/api/orgs'
import { Card, ListSkeleton, SoftField, SoftSection, Tray } from '@/components/soft/soft-kit'
import { errText } from '@/pages/account/orgShared'

const pretty = (v: unknown) => JSON.stringify(v ?? {}, null, 2)

/** Parses an editor's text as a JSON object, or returns the reason it is not one. */
function parseObject(text: string): { ok: true; value: Record<string, unknown> } | { ok: false; reason: string } {
  let value: unknown
  try { value = JSON.parse(text || '{}') } catch { return { ok: false, reason: 'This is not valid JSON.' } }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return { ok: false, reason: 'Use a JSON object, like {"plan": "pro"}.' }
  if (new Blob([JSON.stringify(value)]).size > 16 * 1024) return { ok: false, reason: 'Keep it under 16 KiB.' }
  return { ok: true, value: value as Record<string, unknown> }
}

/**
 * Public and private metadata of an organization (platform admins only). Public metadata is read with the organization
 * by its members and by apps; private metadata never leaves the server and this console.
 */
export default function OrgMetadata({ orgId }: { orgId: string }) {
  const [detail, setDetail] = useState<OrgAdminDetail | null>(null)
  const [pub, setPub] = useState('')
  const [priv, setPriv] = useState('')
  const [loadError, setLoadError] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  // Saving needs a `console_metadata_change` step-up proof, asked for in a dialog.
  const [confirming, setConfirming] = useState(false)

  useEffect(() => {
    let live = true
    setDetail(null); setLoadError('')
    orgAdminApi.get(orgId)
      .then((d) => { if (live) { setDetail(d); setPub(pretty(d.public_metadata)); setPriv(pretty(d.private_metadata)) } })
      .catch((err) => { if (live) setLoadError(errText(err)) })
    return () => { live = false }
  }, [orgId])

  const publicCheck = parseObject(pub)
  const privateCheck = parseObject(priv)
  const dirty = !!detail && (pub !== pretty(detail.public_metadata) || priv !== pretty(detail.private_metadata))

  const save = async (proof?: string) => {
    if (!publicCheck.ok || !privateCheck.ok) return
    setSaving(true); setError(''); setSuccess('')
    try {
      const res = await orgAdminApi.setMetadata(orgId, { public_metadata: publicCheck.value, private_metadata: privateCheck.value }, proof)
      setConfirming(false)
      setDetail((d) => (d ? { ...d, ...res } : d))
      setPub(pretty(res.public_metadata)); setPriv(pretty(res.private_metadata))
      setSuccess('Metadata saved')
    } catch (err) {
      setConfirming(false)
      setError(errText(err))
    } finally {
      setSaving(false)
    }
  }

  if (loadError) return <ErrorMessage error={loadError} />
  if (!detail) return <ListSkeleton rows={2} />

  return (
    <div className="flex flex-col gap-7">
      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />
      <SoftSection title="Public metadata" footnote="Members and apps read this with the organization. Keep it to labels such as a plan or a region.">
        <Tray>
          <Card className="p-5">
            <SoftField label="Public metadata (JSON)" htmlFor="org-public-metadata" error={publicCheck.ok ? undefined : publicCheck.reason}>
              <Textarea id="org-public-metadata" rows={6} spellCheck={false} className="font-mono text-label" value={pub} onChange={(e) => setPub(e.target.value)} />
            </SoftField>
          </Card>
        </Tray>
      </SoftSection>
      <SoftSection title="Private metadata" footnote="Only the server and platform admins can see this. It is never in an organization response or a token.">
        <Tray>
          <Card className="p-5">
            <SoftField label="Private metadata (JSON)" htmlFor="org-private-metadata" error={privateCheck.ok ? undefined : privateCheck.reason}>
              <Textarea id="org-private-metadata" rows={6} spellCheck={false} className="font-mono text-label" value={priv} onChange={(e) => setPriv(e.target.value)} />
            </SoftField>
          </Card>
        </Tray>
      </SoftSection>
      <div className="flex justify-end">
        <Button onClick={() => setConfirming(true)} disabled={saving || !dirty || !publicCheck.ok || !privateCheck.ok} loading={saving}>Save metadata</Button>
      </div>
      <ConfirmDialog
        isOpen={confirming}
        title="Save metadata?"
        confirmLabel="Save metadata"
        danger={false}
        stepUp="console_metadata_change"
        pending={saving}
        onConfirm={(proof) => { void save(proof) }}
        onCancel={() => setConfirming(false)}
      >
        <p>Apps read an organization's public metadata. Confirm it is you to save it.</p>
      </ConfirmDialog>
    </div>
  )
}
