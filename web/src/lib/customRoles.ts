/**
 * Custom roles per organization (server migration 095, design `console-team-roles-and-custom-roles.md` Part B):
 * the rules the Roles editor mirrors so a form refuses what the server would, and the text of the preview of a
 * change. The server stays the authority; nothing here grants anything.
 *
 * A custom role is a named bundle of scopes from the registry. It reaches tokens as scopes only: it is never an
 * owner or admin seat and never a name in the `roles` claim. Its wire name is `custom:<slug>`.
 */

/** Scopes whose presence in a role makes writing, giving or deleting it an owner's change with a step-up proof. */
export const ADMIN_SCOPES = ['org:members:write', 'org:settings:write', 'org:billing:write', 'org:credentials:write'] as const

/** Custom roles one organization may have, and scopes one role may carry (server limits). */
export const MAX_CUSTOM_ROLES = 20
export const MAX_SCOPES = 12

/** Slugs a role may not take: every template role name (the server's list), and anything starting with `custom`. */
export const RESERVED_SLUGS = [
  'owner', 'admin', 'doctor', 'nurse', 'receptionist', 'lab_tech', 'pharmacist', 'staff', 'viewer', 'billing',
  'campaign_manager', 'analyst', 'billing_admin',
] as const

export interface CustomRole {
  id: string
  slug: string
  /** The wire name, `custom:<slug>`. */
  name: string
  display_name: string
  description: string | null
  scopes: string[]
  member_count: number
  /** Sent back as `If-Match` on an update. */
  version: number
}

/** What a member's list shows of a custom role. */
export interface MemberCustomRole {
  id: string
  slug: string
  display_name: string
}

export const isAdministrative = (scope: string): boolean => (ADMIN_SCOPES as readonly string[]).includes(scope)

export const adminScopesIn = (scopes: string[]): string[] => scopes.filter(isAdministrative)

/** A save is an owner's change (role authority and a proof) when an administrative scope is in the role before or after it. */
export function involvesAdministrative(before: string[], after: string[]): boolean {
  return adminScopesIn(before).length > 0 || adminScopesIn(after).length > 0
}

export interface ScopeGroup {
  id: string
  label: string
  scopes: string[]
}

const GROUPS: { id: string; label: string; match: string }[] = [
  { id: 'members', label: 'Members', match: 'org:members:' },
  { id: 'settings', label: 'Settings', match: 'org:settings:' },
  { id: 'billing', label: 'Billing', match: 'org:billing:' },
  { id: 'credentials', label: 'API keys', match: 'org:credentials:' },
  { id: 'patients', label: 'Patients', match: 'org:patients:' },
  { id: 'appointments', label: 'Appointments', match: 'org:appointments:' },
  { id: 'prescriptions', label: 'Prescriptions', match: 'org:prescriptions:' },
]

/** Scopes by area, in a fixed order; an area with none is left out and an unknown scope stays under Other. */
export function groupScopes(names: string[]): ScopeGroup[] {
  const sorted = [...names].sort()
  const out: ScopeGroup[] = []
  for (const g of GROUPS) {
    const scopes = sorted.filter((n) => n.startsWith(g.match))
    if (scopes.length > 0) out.push({ id: g.id, label: g.label, scopes })
  }
  const known = new Set(out.flatMap((g) => g.scopes))
  const other = sorted.filter((n) => !known.has(n))
  if (other.length > 0) out.push({ id: 'other', label: 'Other', scopes: other })
  return out
}

/**
 * The scopes a role of this organization may carry: the registry names that at least one template role of its
 * template holds (`GET /organizations/:id/scopes`), sorted. A scope no template role carries cannot be used.
 */
export function vocabularyOf(scopes: { scopes: { name: string }[]; roles: { scopes: string[] }[] }): string[] {
  const held = new Set(scopes.roles.flatMap((r) => r.scopes))
  return scopes.scopes.map((s) => s.name).filter((n) => held.has(n)).sort()
}

const SHAPE = /^[a-z0-9]+(-[a-z0-9]+)*$/
const SHAPE_TEXT = 'A slug is 2 to 40 lower-case letters, digits and single hyphens'

/** Why `slug` cannot be used, as the server would say it; `null` when it can. */
export function slugProblem(slug: string): string | null {
  if (slug.length < 2 || slug.length > 40 || !SHAPE.test(slug)) return SHAPE_TEXT
  if (slug.startsWith('custom') || (RESERVED_SLUGS as readonly string[]).includes(slug)) {
    return 'That slug is reserved: it names a template role or starts with "custom"'
  }
  return null
}

/** A slug suggested from the display name: lower case, runs of anything else become one hyphen, 40 characters at most. */
export function slugFromName(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40)
    .replace(/-+$/, '')
}

export interface RoleDraft {
  slug: string
  display_name: string
  description: string
  scopes: string[]
}

/** What stops a draft from being saved; `null` when nothing does. The slug is fixed once a role exists. */
export function roleProblem(draft: RoleDraft, opts: { editing?: boolean } = {}): string | null {
  if (draft.display_name.trim().length === 0) return 'Give the role a name'
  if (draft.display_name.trim().length > 60) return 'A role name is at most 60 characters'
  if (draft.description.trim().length > 300) return 'A description is at most 300 characters'
  if (!opts.editing) {
    const slug = slugProblem(draft.slug)
    if (slug) return slug
  }
  if (draft.scopes.length === 0) return 'Choose at least one permission'
  if (draft.scopes.length > MAX_SCOPES) return `A role can carry at most ${MAX_SCOPES} permissions`
  return null
}

export interface ScopeDiff {
  added: string[]
  removed: string[]
}

export function diffScopes(before: string[], after: string[]): ScopeDiff {
  return {
    added: after.filter((s) => !before.includes(s)).sort(),
    removed: before.filter((s) => !after.includes(s)).sort(),
  }
}

const list = (items: string[]) =>
  items.length <= 1 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

/** The preview line of a change: what it adds and removes and how many members and pending invitations it reaches. */
export function diffText(diff: ScopeDiff, impact: { members: number; invitations: number }): string {
  if (diff.added.length === 0 && diff.removed.length === 0) return 'No change to the permissions.'
  const parts: string[] = []
  if (diff.added.length > 0) parts.push(`Adds ${list(diff.added)}.`)
  if (diff.removed.length > 0) parts.push(`Removes ${list(diff.removed)}.`)
  const who: string[] = []
  if (impact.members > 0) who.push(plural(impact.members, 'member', 'members'))
  if (impact.invitations > 0) who.push(plural(impact.invitations, 'pending invitation', 'pending invitations'))
  parts.push(who.length > 0 ? `${who.join(' and ')} affected.` : 'Nobody holds this role yet.')
  return parts.join(' ')
}

/** The pending invitations that name the role: a role edit reaches them too. */
export function pendingInvitationsNaming(
  roleId: string,
  invitations: { status: string; custom_role_ids?: string[] }[],
): number {
  return invitations.filter((i) => i.status === 'pending' && (i.custom_role_ids ?? []).includes(roleId)).length
}
