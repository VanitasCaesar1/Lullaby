/**
 * The access catalog (server `handlers/access_catalog.rs`): the global roles apps read from tokens, the organization
 * scopes, and the role template every organization uses. Platform administrators manage it on the Roles and scopes
 * page. The server decides every rule; these helpers only catch a bad name before a step-up proof is spent on it.
 */
import { scopeNameProblem } from '@/lib/developerCredentials'

export const READ_CAPABILITY = 'access_catalog.read'
export const WRITE_CAPABILITY = 'access_catalog.write'
export const CATALOG_PURPOSE = 'console_access_catalog_change' as const

/** The organization scopes Lullaby's own routes check; the owner role always holds them. */
export const BUILT_IN_SCOPES = [
  'org:members:read', 'org:members:write', 'org:settings:write', 'org:billing:write', 'org:credentials:write',
] as const

/** A role a person holds across every app (`global_roles` in the token). */
export interface GlobalRole {
  name: string
  display_name: string
  description: string | null
  built_in: boolean
  /** Accounts holding it. */
  holders: number
  created_at: string
}

/** A role of the template every organization uses. */
export interface TemplateRole {
  name: string
  display_name: string
  description: string | null
  built_in: boolean
  scopes: string[]
  /** Seats holding it, across organizations. */
  holders: number
  created_at: string
}

/** A permission an organization's roles can hold. */
export interface OrgScope {
  name: string
  description: string
  built_in: boolean
  /** Template roles holding it. */
  roles: string[]
  /** Custom roles (of any organization) carrying it. */
  custom_roles: number
  created_at: string
}

/** Why `raw` cannot be a role name, or null. Mirrors `access_catalog::is_valid_role_name` on the server. */
export function roleNameProblem(raw: string, template = false): string | null {
  const name = raw.trim()
  if (!name) return 'Give the role a name.'
  if (!/^[a-z][a-z0-9_-]{1,39}$/.test(name)) {
    return 'Use 2 to 40 lowercase letters, digits, - or _, starting with a letter.'
  }
  if (template && name.startsWith('custom')) return 'Names starting with custom are reserved.'
  return null
}

/** Why `raw` cannot be an organization scope name, or null. */
export function orgScopeNameProblem(raw: string): string | null {
  const problem = scopeNameProblem(raw)
  if (problem) return problem.replace('events:read', 'projects:write')
  if (raw.trim().startsWith('org:')) return 'Names starting with org: are reserved.'
  return null
}

/** A count with its noun, for the row details. */
export function holdersText(n: number, noun: 'account' | 'seat'): string {
  if (n === 0) return `No ${noun}s`
  return `${n} ${noun}${n === 1 ? '' : 's'}`
}

/** Scopes the owner role would lose, of the built-in ones it must keep. */
export function missingOwnerScopes(scopes: string[]): string[] {
  return BUILT_IN_SCOPES.filter((s) => !scopes.includes(s))
}
