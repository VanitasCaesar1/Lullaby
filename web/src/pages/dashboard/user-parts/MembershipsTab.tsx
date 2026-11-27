import { useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { usersApi, type Membership } from '@/lib/api/users'
import { ListSkeleton } from '@/components/dashboard/shared'
import { Card, EmptyState, SoftList, SoftListRow, type TagTone, TintTag } from '@/components/soft/soft-kit'
import { fmt } from '@/lib/utils'
import { Building2 } from 'lucide-react'

const tone = (s: string): TagTone => (s === 'active' ? 'positive' : s === 'invited' ? 'blue' : 'warning')

/** The organizations one user belongs to, with their roles. */
export function MembershipsTab({ userId, onOpenOrg }: { userId: string; onOpenOrg?: (id: string) => void }) {
  const [rows, setRows] = useState<Membership[] | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    usersApi.memberships(userId).then(setRows).catch((e) => { setRows([]); setError(e?.message || 'Could not load organizations.') })
  }, [userId])

  if (!rows) return <ListSkeleton rows={3} label="Loading organizations" />
  return (
    <div className="flex flex-col gap-3">
      <ErrorMessage error={error} />
      {rows.length === 0 ? (
        <Card><EmptyState title="No organizations">This person is not a member of any organization.</EmptyState></Card>
      ) : (
        <SoftList>
          {rows.map((m) => (
            <SoftListRow
              key={m.organization_id}
              leading={<Building2 />}
              title={m.name}
              subtitle={`${m.kind.replace(/_/g, ' ')} · ${m.roles.length ? m.roles.join(', ') : 'no roles'} · joined ${fmt.date(m.joined_at)}${m.organization_status !== 'active' ? ` · organization ${m.organization_status}` : ''}`}
              onClick={onOpenOrg ? () => onOpenOrg(m.organization_id) : undefined}
              trailing={<TintTag tone={tone(m.status)}>{m.status}</TintTag>}
            />
          ))}
        </SoftList>
      )}
    </div>
  )
}
