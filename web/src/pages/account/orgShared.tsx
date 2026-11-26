import { describeError } from '@/lib/errors'
import { Toggle } from '@/components/shadcn/toggle'
import { Copy } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Notice, TintTag, type TagTone } from '@/components/soft/soft-kit'
import type { AccountOrgInvitation, AccountOrgKind } from '@/lib/api-helpers'

export const KIND_LABEL: Record<string, string> = {
  hospital: 'Hospital',
  clinic: 'Clinic',
  department: 'Department',
  company: 'Company',
}

export const KINDS: AccountOrgKind[] = ['hospital', 'clinic', 'department', 'company']

/** The server's text, with the console refusals (`step_up_required` and the like) and rate limits made readable. */
export function errText(err: unknown): string {
  return describeError(err, 'Something went wrong')
}

export function KindChip({ kind }: { kind?: string }) {
  if (!kind) return null
  return <TintTag>{KIND_LABEL[kind] ?? kind}</TintTag>
}

const STATUS_TONE: Record<string, TagTone> = {
  active: 'positive',
  pending: 'warning',
  invited: 'warning',
  suspended: 'error',
  revoked: 'error',
  expired: 'neutral',
  accepted: 'positive',
}

export function StatusChip({ status }: { status: string }) {
  return (
    <TintTag tone={STATUS_TONE[status] ?? 'neutral'}>
      {status.charAt(0).toUpperCase() + status.slice(1)}
    </TintTag>
  )
}

export function RoleChips({ roles }: { roles: string[] }) {
  if (roles.length === 0) return <span className="text-[13px] text-[var(--soft-muted)]">No roles</span>
  return (
    <>
      {roles.map((r) => <TintTag key={r}>{r}</TintTag>)}
    </>
  )
}

/** Toggle pills over the roles an organization can assign (several can be on). Custom roles, when given, are listed after the template roles and keyed by id. */
export function RolePicker({
  roles, value, onChange, disabled, customRoles = [], customValue = [], onCustomChange,
}: {
  roles: { name: string; display_name: string }[]
  value: string[]
  onChange: (next: string[]) => void
  disabled?: boolean
  customRoles?: { id: string; display_name: string }[]
  customValue?: string[]
  onCustomChange?: (next: string[]) => void
}) {
  const toggle = (name: string) =>
    onChange(value.includes(name) ? value.filter((v) => v !== name) : [...value, name])
  const toggleCustom = (id: string) =>
    onCustomChange?.(customValue.includes(id) ? customValue.filter((v) => v !== id) : [...customValue, id])
  const pill = 'h-9 rounded-full bg-[var(--soft-tray)] px-4 text-[14px] font-semibold text-[var(--soft-ink-2)] hover:bg-[var(--surface-hover)] aria-pressed:bg-[var(--primary-fill)] aria-pressed:text-primary-foreground aria-pressed:hover:bg-[var(--primary-fill)]'
  return (
    <div className="flex flex-wrap gap-2" role="group" aria-label="Roles">
      {roles.map((r) => (
        <Toggle key={r.name} pressed={value.includes(r.name)} disabled={disabled} onPressedChange={() => toggle(r.name)} className={pill}>
          {r.display_name || r.name}
        </Toggle>
      ))}
      {onCustomChange && customRoles.map((r) => (
        <Toggle key={r.id} pressed={customValue.includes(r.id)} disabled={disabled} onPressedChange={() => toggleCustom(r.id)} className={pill} title="Custom role">
          {r.display_name}
        </Toggle>
      ))}
    </div>
  )
}

export function shortId(id: string): string {
  return id.length > 8 ? `${id.slice(0, 8)}…` : id
}

/** How long a new or re-sent invitation lives, in hours (the server accepts 1 to 720). */
export const EXPIRY_OPTIONS = [
  { id: '24', label: '1 day' },
  { id: '72', label: '3 days' },
  { id: '168', label: '7 days' },
  { id: '336', label: '14 days' },
  { id: '720', label: '30 days' },
]

/**
 * What happened to an invitation just made or re-sent. The response is the only place its link
 * exists (only a hash is stored), so when the email did not go out the link is shown here once.
 */
export function InviteResult({ invitation }: { invitation: AccountOrgInvitation }) {
  const link = invitation.token ? `${window.location.origin}/invite/${invitation.token}` : ''
  if (invitation.delivery === 'sent') {
    return <Notice tone="positive">Invitation emailed to {invitation.identifier}.</Notice>
  }
  return (
    <div className="flex flex-col gap-3">
      <Notice tone="warning">
        {invitation.kind === 'phone'
          ? 'Text messages are not sent for invitations yet.'
          : 'The email could not be delivered.'}
        {' '}The invitation is pending. Share this link yourself; it is shown only now.
      </Notice>
      {link && (
        <div className="flex items-center gap-2 rounded-2xl bg-[var(--soft-tray)] p-3">
          <code className="min-w-0 flex-1 break-all font-mono text-[13px]">{link}</code>
          <Button variant="ghost" size="icon-sm" onClick={() => navigator.clipboard.writeText(link)} aria-label="Copy invitation link" className="shrink-0">
            <Copy />
          </Button>
        </div>
      )}
    </div>
  )
}
