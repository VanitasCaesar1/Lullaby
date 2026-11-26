import { useState, useEffect, useCallback, type FormEvent } from 'react'
import { Link } from 'react-router'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Building2, Plus } from 'lucide-react'
import { accountOrgs, type AccountOrgKind, type AccountOrgTreeNode } from '@/lib/api-helpers'
import { SegmentedPill, SoftCard, SoftField, SoftSection, Tray } from '@/components/soft/soft-kit'
import { KIND_LABEL, KINDS, KindChip, StatusChip, errText } from './orgShared'
import { Busy, Feedback, ListLoading } from './_parts/Feedback'

const slugify = (s: string) =>
  s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 63)

function Node({ node, depth, rootId }: { node: AccountOrgTreeNode; depth: number; rootId: string }) {
  return (
    <>
      <div className="flex min-h-12 flex-wrap items-center gap-2 border-t border-[var(--soft-line)] py-2 first:border-t-0" style={{ paddingLeft: depth * 20 }}>
        <Building2 size={16} className="shrink-0 text-[var(--soft-muted)]" aria-hidden />
        <span className="text-[15px] font-medium">{node.name}</span>
        <KindChip kind={node.kind} />
        {node.status !== 'active' && <StatusChip status={node.status} />}
        {node.id !== rootId && (
          <Link to={`/account/organizations/${node.id}`} className="ml-auto text-[14px] font-semibold text-[var(--primary-text)] hover:underline">Open</Link>
        )}
      </div>
      {node.children.map((c) => <Node key={c.id} node={c} depth={depth + 1} rootId={rootId} />)}
    </>
  )
}

export function OrgChildrenTab({ orgId }: { orgId: string }) {
  const [root, setRoot] = useState<AccountOrgTreeNode | null>(null)
  const [loading, setLoading] = useState(true)
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugEdited, setSlugEdited] = useState(false)
  const [kind, setKind] = useState<AccountOrgKind>('department')
  const [creating, setCreating] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const load = useCallback(async () => {
    try { setRoot((await accountOrgs.tree(orgId)).tree) }
    catch (err) { setError(errText(err)) }
    finally { setLoading(false) }
  }, [orgId])

  useEffect(() => { load() }, [load])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim()) { setError('Enter a name'); return }
    if (slug.length < 3) { setError('The short name needs at least 3 letters, digits or hyphens'); return }
    setCreating(true); setError(''); setSuccess('')
    try {
      await accountOrgs.createChild(orgId, { name: name.trim(), slug, kind })
      setSuccess(`${name.trim()} created`)
      setName(''); setSlug(''); setSlugEdited(false)
      await load()
    } catch (err) {
      setError(errText(err))
    } finally {
      setCreating(false)
    }
  }

  if (loading) return <ListLoading />

  return (
    <div className="flex flex-col gap-7">
      <Feedback success={success} error={error} />

      <SoftSection title="Structure">
        <Tray>
          <SoftCard className="px-4 py-2">
            {root && <Node node={root} depth={0} rootId={orgId} />}
          </SoftCard>
        </Tray>
      </SoftSection>

      <SoftSection title="Create a child organization" footnote="It sits under this organization. Members here with management roles manage it too.">
        <Tray>
          <SoftCard className="p-5">
            <form onSubmit={submit} className="flex flex-col gap-4">
              <SoftField label="Name" htmlFor="child-name">
                <Input
                  id="child-name"
                  aria-label="Name"
                  placeholder="e.g. Cardiology"
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value)
                    if (!slugEdited) setSlug(slugify(e.target.value))
                  }}
                />
              </SoftField>
              <SoftField label="Short name" htmlFor="child-slug">
                <Input
                  id="child-slug"
                  aria-label="Short name"
                  placeholder="short-name"
                  value={slug}
                  onChange={(e) => { setSlug(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, '').slice(0, 63)); setSlugEdited(true) }}
                />
              </SoftField>
              <SoftField label="Kind">
                <div className="overflow-x-auto">
                  <SegmentedPill
                    label="Kind"
                    value={kind}
                    onChange={setKind}
                    items={KINDS.map((k) => ({ value: k, label: KIND_LABEL[k] }))}
                  />
                </div>
              </SoftField>
              <div className="flex justify-end">
                <Button type="submit" disabled={creating}>
                  {creating ? <Busy on /> : <Plus />} Create
                </Button>
              </div>
            </form>
          </SoftCard>
        </Tray>
      </SoftSection>
    </div>
  )
}
