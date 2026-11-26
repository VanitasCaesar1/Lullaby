/**
 * The console team roles (`docs/designs/console-team-roles-and-custom-roles.md`, Part A). An account's console
 * role is `users.role`: `read_only < support < admin < super_admin` (the Owner). Ordinary accounts have none.
 * The server decides every request; this file only lets the console hide what the server would refuse. What each
 * role may do comes from `GET /admin/console-roles` (generated from the server's route table), never from a list
 * kept here, so the web cannot drift from the server.
 */

export type ConsoleRoleName = 'read_only' | 'support' | 'admin' | 'super_admin'

const RANK: Record<ConsoleRoleName, number> = { read_only: 1, support: 2, admin: 3, super_admin: 4 }

/** Every value the role picker and the user filter offer: `user`, then the console team. */
export const ROLE_CHOICES = ['user', 'read_only', 'support', 'admin', 'super_admin'] as const
export type RoleChoice = (typeof ROLE_CHOICES)[number]

/** The four console roles, shown under a "Console team" heading. */
export const CONSOLE_TEAM_ROLES = ['read_only', 'support', 'admin', 'super_admin'] as const

/** Capability name to the role that is the minimum for it: `capabilities` of `GET /admin/console-roles`. */
export type Capabilities = Record<string, ConsoleRoleName>

/** `GET /admin/console-roles`. */
export interface ConsoleRolesPayload {
  roles: { role: ConsoleRoleName; label: string; rank: number }[]
  capabilities: Capabilities
}

/** A role string as the profile or a list sends it (`superadmin` for the Owner, any case), in the console's form. */
function canonical(role: string | undefined | null): string {
  const r = (role || 'user').toLowerCase()
  return r === 'superadmin' || r === 'owner' ? 'super_admin' : r
}

/** 0 for an ordinary account (or a role this build does not know), 1 to 4 for the console roles. */
export function consoleRank(role: string | undefined | null): number {
  return RANK[canonical(role) as ConsoleRoleName] ?? 0
}

/** Holds any console role: may open the console. */
export const isConsoleMember = (role: string | undefined | null) => consoleRank(role) > 0

/** The console Owner. */
export const isOwnerRole = (role: string | undefined | null) => consoleRank(role) === RANK.super_admin

/** Whether `role` meets the minimum the server names for `capability`. Fails closed: no payload yet, or a name the
 * server did not send, is `false`. */
export function can(role: string | undefined | null, capability: string, capabilities: Capabilities | null | undefined): boolean {
  if (!capabilities) return false
  const need = capabilities[capability]
  if (!need || !(need in RANK)) return false
  return consoleRank(role) >= RANK[need]
}

/**
 * Whether a navigation item shows. An item names the capability of the page it opens; one with none needs Admin.
 * While the matrix loads, an Admin or Owner sees every item (what they saw before the new roles) and nobody below
 * Admin sees any, so there is no flash of controls.
 */
export function canSeeNavItem(role: string | undefined | null, capability: string | undefined, capabilities: Capabilities | null | undefined): boolean {
  if (!capabilities) return consoleRank(role) >= RANK.admin
  if (!capability) return consoleRank(role) >= RANK.admin
  return can(role, capability, capabilities)
}

/** What a person reads. The `support` role is "Console support", never "Support" alone: it is not the application's
 * platform role of that name. */
export function consoleRoleLabel(role: string | undefined | null): string {
  switch (canonical(role)) {
    case 'read_only': return 'Read-only'
    case 'support': return 'Console support'
    case 'admin': return 'Admin'
    case 'super_admin': return 'Owner'
    default: return 'User'
  }
}
