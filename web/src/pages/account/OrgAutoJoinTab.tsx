import { useState, useEffect, type FormEvent } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Plus, X } from 'lucide-react'
import { accountOrgs, type AccountOrgJit, type AccountOrgScopes } from '@/lib/api-helpers'
import { Card, ListSkeleton, SoftField, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'
import { RolePicker, errText } from './orgShared'

/** Scopes an auto-join role may not carry (the server refuses them as well). */
const ADMIN_SCOPES = ['org:members:write', 'org:settings:write', 'org:billing:write', 'org:credentials:write']

export function OrgAutoJoinTab({ orgId, scopes }: { orgId: string; scopes: AccountOrgScopes }) {
  const [jit, setJit] = useState<AccountOrgJit | null>(null)
  const [domains, setDomains] = useState<string[]>([])
  const [roles, setRoles] = useState<string[]>([])
  const [draft, setDraft] = useState('')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const apply = (j: AccountOrgJit) => {
    setJit(j)
    setDomains(j.email_domains.map((d) => d.domain))
    setRoles(j.roles.map((r) => r.name))
  }

  useEffect(() => {
    accountOrgs.jit(orgId).then(apply).catch((err) => setError(errText(err))).finally(() => setLoading(false))
  }, [orgId])

  const assignable = scopes.roles.filter((r) => !r.scopes.some((s) => ADMIN_SCOPES.includes(s)))
  const verified = (d: string) => jit?.email_domains.find((x) => x.domain === d)?.verified

  const add = (e: FormEvent) => {
    e.preventDefault()
    const d = draft.trim().replace(/^@/, '').toLowerCase()
    if (!d) return
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d)) { setError('Enter a domain such as example.com'); return }
    if (!domains.includes(d)) setDomains([...domains, d])
    setDraft(''); setError('')
  }

  const save = async () => {
    setSaving(true); setError(''); setSuccess('')
    try {
      apply(await accountOrgs.setJit(orgId, { email_domains: domains, role_names: roles }))
      setSuccess('Auto-join saved')
    } catch (err) {
      setError(errText(err))
    } finally {
      setSaving(false)
    }
  }

  if (loading) return <ListSkeleton rows={3} />

  return (
    <div className="flex flex-col gap-7">
      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />

      <SoftSection
        title="Email domains"
        footnote="People who sign up or sign in with a verified address on one of these domains join automatically. A domain only counts once it is verified."
      >
        <Tray>
          <Card className="flex flex-col gap-4 p-5">
            {domains.length > 0 && (
              <ul className="m-0 flex list-none flex-wrap gap-2 p-0">
                {domains.map((d) => (
                  <li key={d} className="flex items-center gap-2 rounded-full bg-[var(--lx-bg-subtle)] py-1 pl-4 pr-1">
                    <span className="text-body-sm">{d}</span>
                    {verified(d) === undefined
                      ? <TintTag>Not saved</TintTag>
                      : verified(d)
                        ? <TintTag tone="positive">Verified</TintTag>
                        : <TintTag tone="warning">Unverified</TintTag>}
                    <Button variant="ghost" size="icon-sm" onClick={() => setDomains(domains.filter((x) => x !== d))} aria-label={`Remove ${d}`} className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]">
                      <X />
                    </Button>
                  </li>
                ))}
              </ul>
            )}

            <form onSubmit={add} className="flex items-end gap-2">
              <SoftField label="Email domain" htmlFor="autojoin-domain" className="flex-1">
                <Input id="autojoin-domain" aria-label="Email domain" placeholder="example.com" value={draft} onChange={(e) => setDraft(e.target.value)} />
              </SoftField>
              <Button type="submit" variant="outline"><Plus /> Add</Button>
            </form>
          </Card>
        </Tray>
      </SoftSection>

      <SoftSection title="Default roles" footnote="Auto-join cannot grant roles that manage members or settings.">
        <Tray>
          <Card className="flex flex-col gap-4 p-5">
            <RolePicker roles={assignable} value={roles} onChange={setRoles} disabled={saving} />
            <div className="flex justify-end">
              <Button onClick={save} disabled={saving} loading={saving}>Save auto-join</Button>
            </div>
          </Card>
        </Tray>
      </SoftSection>
    </div>
  )
}
