/**
 * Organization calls added in Wave 2 (organizations end to end): the platform admin view of an
 * organization and its metadata, adding a member by email or phone, invitations with a custom
 * expiry, resend and bulk, leaving, transferring ownership and editing the name and slug.
 * The older calls stay in `lib/api.ts` (`orgApi`) and `lib/api-helpers.ts` (`accountOrgs`).
 */
import { authedFetch, errorFromResponse } from '@/lib/api'
import type { AccountOrgInvitation, AccountOrgMember } from '@/lib/api-helpers'
import { stepUpHeaders } from '@/lib/api/console'
import type { CustomRole } from '@/lib/customRoles'

async function json<T>(method: string, path: string, body?: unknown, extra?: Record<string, string>): Promise<T> {
  const res = await authedFetch(path, {
    method,
    headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...extra },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (!res.ok) throw await errorFromResponse(res)
  if (res.status === 204) return undefined as T
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

const enc = encodeURIComponent
const orgPath = (id: string, rest = '') => `/organizations/${enc(id)}${rest}`

export type OrgSort = 'newest' | 'oldest' | 'name' | 'members'

/** Which organizations the console list shows: everything not archived (default), only the archived, or all. */
export type OrgListing = 'live' | 'archived' | 'all'
export type OrgStatus = 'active' | 'suspended' | 'archived'

export interface OrgListRow {
  id: string
  name: string
  slug: string
  kind: string
  member_count: number
  has_sso: boolean
  domains: string[]
  created_at: string
  status?: OrgStatus
  /** When it was archived (archived organizations only). */
  archived_at?: string
}

export interface OrgAdminDetail {
  id: string
  name: string
  slug: string
  kind: string
  status: string
  archived_at?: string
  archived_by?: string
  parent_id: string | null
  created_at: string
  updated_at: string
  is_mfa_required: boolean
  has_sso: boolean
  owner: { user_id: string; name: string | null; email: string } | null
  member_count: number
  pending_invitations: number
  /** Readable by members and apps with the organization. */
  public_metadata: Record<string, unknown>
  /** Server and platform admins only. */
  private_metadata: Record<string, unknown>
}

export interface MetadataPair {
  public_metadata: Record<string, unknown>
  private_metadata: Record<string, unknown>
}

/**
 * The legacy single role of an add. Never `owner`: ownership moves only with transfer-ownership, and the server refuses
 * an add as owner on every path (400, server 1cd372d).
 */
export type AddMemberRole = 'admin' | 'member'

export type AddMemberBody =
  | { user_id: string; role?: AddMemberRole; roles?: string[] }
  | { email: string; role?: AddMemberRole; roles?: string[] }
  | { phone: string; role?: AddMemberRole; roles?: string[] }

/**
 * 200 with the member (a platform admin with console power, account found) or 202, an invitation. By email or phone
 * the 202 carries the invitation. By `user_id` from anyone else it is `{"result":"invited"}` and nothing more,
 * whether or not the id names an account that can be invited: the answer must not tell (server 1cd372d).
 */
export type AddMemberResult =
  | { result: 'added'; member: AccountOrgMember }
  | { result: 'invited'; invitation?: AccountOrgInvitation }

/** The role names an add or an invitation may offer: every organization role but `owner`. */
export const addableRoles = <R extends { name: string }>(roles: R[]): R[] => roles.filter((r) => r.name !== 'owner')

export type BulkStatus = 'created' | 'already_pending' | 'invalid' | 'rate_limited'

export interface BulkInvitationResult {
  identifier: string
  kind: 'email' | 'phone'
  status: BulkStatus
  invitation?: AccountOrgInvitation
}

export interface BulkInvitationsResponse {
  results: BulkInvitationResult[]
  created: number
  failed: number
}

export const orgAdminApi = {
  list: (p: { q?: string; kind?: string; sort?: OrgSort; status?: OrgListing; limit: number; offset: number }) => {
    const qs = new URLSearchParams({ limit: String(p.limit), offset: String(p.offset) })
    if (p.q) qs.set('q', p.q)
    if (p.kind) qs.set('kind', p.kind)
    if (p.sort && p.sort !== 'newest') qs.set('sort', p.sort)
    if (p.status && p.status !== 'live') qs.set('status', p.status)
    return json<{ organizations: OrgListRow[]; total: number }>('GET', `/admin/organizations?${qs}`)
  },
  get: (id: string) => json<OrgAdminDetail>('GET', `/admin/organizations/${enc(id)}`),
  /** An archived organization becomes active again, members and roles as they were. Needs a `console_org_restore` proof. */
  restore: (id: string, proof?: string) =>
    json<{ id: string; status: 'active' }>('POST', `/admin/organizations/${enc(id)}/restore`, undefined, stepUpHeaders(proof)),
  /** Needs a `console_metadata_change` proof. */
  setMetadata: (id: string, body: Partial<MetadataPair>, proof?: string) =>
    json<MetadataPair>('PUT', `/admin/organizations/${enc(id)}/metadata`, body, stepUpHeaders(proof)),
}

/** `GET /organizations/:id/policy`: how members sign in (enterprise SSO phase B, B5a). */
export interface OrgPolicy {
  enforce_sso: boolean
  allow_password_login: boolean
  auto_provision_users: boolean
  default_role: 'owner' | 'admin' | 'member'
  mfa_required: boolean
  /** Approved domains `enforce_sso` applies to, lower case. */
  enforced_domains: string[]
  enforcement_active: boolean
}

/** A change to the policy: every field optional, an absent one keeps its stored value. */
export interface OrgPolicyChange {
  enforce_sso?: boolean
  allow_password_login?: boolean
  auto_provision_users?: boolean
  mfa_required?: boolean
  enforced_domains?: string[]
  /** Warnings the owner has seen and accepts (`platform_staff_on_domain`). */
  confirm?: string[]
}

/** What a dry run of a change answers: what would refuse it and what the dialog shows. Nothing is written. */
export interface OrgPolicyDryRun {
  changes: string[]
  /** Refusal codes, in the order the change would meet them. */
  blockers: string[]
  warnings: string[]
  governed_accounts: number
  stranded_owners: number
  stranded_staff: number
}

export const orgPolicyApi = {
  get: (id: string) => json<OrgPolicy>('GET', orgPath(id, '/policy')),
  /** Owners and platform admins. A change to a sign-in field needs an `sso_policy_change` proof. */
  put: (id: string, change: OrgPolicyChange, proof?: string) =>
    json<OrgPolicy>('PUT', orgPath(id, '/policy'), change, stepUpHeaders(proof)),
  dryRun: (id: string, change: OrgPolicyChange) =>
    json<OrgPolicyDryRun>('PUT', orgPath(id, '/policy'), { ...change, dry_run: true }),
}

export const orgsApi = {
  /** Owners, admins and platform admins. Changing the slug is refused while SSO is configured. */
  update: (id: string, body: { name?: string; slug?: string }) =>
    json<{ id: string; name: string; slug: string }>('PUT', orgPath(id), body),
  /**
   * Archives the organization (nothing is deleted; `DELETE` on the wire). A platform admin who is not the owner
   * needs a `console_org_delete` proof.
   */
  archive: (id: string, proof?: string) => json<void>('DELETE', orgPath(id), undefined, stepUpHeaders(proof)),

  /**
   * By email, phone or user id a platform admin (with console power) gets the member; anyone else an invitation,
   * which by user id says nothing about the account (see `AddMemberResult`).
   */
  addMember: async (id: string, body: AddMemberBody): Promise<AddMemberResult> => {
    const res = await authedFetch(orgPath(id, '/members'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    })
    if (!res.ok) throw await errorFromResponse(res)
    const data = await res.json().catch(() => ({})) as Record<string, unknown>
    if (res.status === 202) {
      const invitation = data.invitation && typeof data.invitation === 'object' ? data.invitation as AccountOrgInvitation : undefined
      return { result: 'invited', invitation }
    }
    return { result: 'added', member: data as unknown as AccountOrgMember }
  },

  leave: (id: string) => json<void>('POST', orgPath(id, '/leave')),
  /** Every caller, the owner included, needs a `console_org_transfer` proof. */
  transferOwnership: (id: string, userId: string, proof?: string) =>
    json<{ organization_id: string; owner_id: string }>('POST', orgPath(id, '/transfer-ownership'), { user_id: userId }, stepUpHeaders(proof)),

  invite: (id: string, body: { identifier: string; kind: 'email' | 'phone'; roles: string[]; expires_in_hours?: number }) =>
    json<AccountOrgInvitation>('POST', orgPath(id, '/invitations'), body),
  bulkInvite: (id: string, body: { identifiers: string[]; roles: string[]; expires_in_hours?: number }) =>
    json<BulkInvitationsResponse>('POST', orgPath(id, '/invitations/bulk'), body),
  resendInvitation: (id: string, invitationId: string, expiresInHours?: number) =>
    json<AccountOrgInvitation>('POST', orgPath(id, `/invitations/${enc(invitationId)}/resend`), expiresInHours ? { expires_in_hours: expiresInHours } : {}),
}

/** What a custom role is created with (`POST /organizations/:id/roles`). */
export interface NewCustomRoleBody {
  slug: string
  display_name: string
  description?: string
  scopes: string[]
}

/** A partial update; an empty `description` clears it. The slug never changes. */
export interface CustomRoleChange {
  display_name?: string
  description?: string
  scopes?: string[]
}

/**
 * Custom roles of an organization (server migration 095). They are listed by `GET /organizations/:id/scopes`
 * (`custom_roles`). A role that holds an administrative scope (or held one before the edit) is written by an owner,
 * a co-owner or a platform admin with a `console_org_role_change` proof; any other needs `org:settings:write` only.
 */
export const orgRolesApi = {
  create: (id: string, body: NewCustomRoleBody, proof?: string) =>
    json<CustomRole>('POST', orgPath(id, '/roles'), body, stepUpHeaders(proof)),
  /** `version` is the one the caller read: a stale one is 412, a missing one 428. */
  update: (id: string, roleId: string, version: number, change: CustomRoleChange, proof?: string) =>
    json<CustomRole>('PUT', orgPath(id, `/roles/${enc(roleId)}`), change, { ...stepUpHeaders(proof), 'If-Match': String(version) }),
  /** `409 role_in_use` while members hold it. */
  remove: (id: string, roleId: string, proof?: string) =>
    json<void>('DELETE', orgPath(id, `/roles/${enc(roleId)}`), undefined, stepUpHeaders(proof)),
}
