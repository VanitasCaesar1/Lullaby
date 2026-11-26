/**
 * The owner's side of directory sync (SCIM, enterprise SSO phase E, E10b): the words for a directory's state and for
 * each person's link state, and the shapes of what the server answers. Server side:
 * `crates/api/src/handlers/scim_admin.rs`.
 */
import { ApiError } from '@/lib/api'
import type { StepUpPurpose } from '@/lib/api/console'

/** The anchored purposes this feature's dialogs mint; every one must be factor-only (`stepUpPurposes.ts`). */
export const ANCHORED_PURPOSES_IN_THE_UI: readonly StepUpPurpose[] = ['scim_manage']

export type DirectoryState = 'observing' | 'authoritative' | 'paused'
export type LinkState = 'pending_create' | 'created' | 'linked' | 'pending_link' | 'unlinked' | 'conflict'

export interface DirectoryToken {
  id: string
  label: string | null
  created_at: string
  last_used_at: string | null
  revoked_at: string | null
}

export interface RequestError {
  at: string
  method: string
  route: string
  status: number
  scim_type: string | null
  detail: string | null
}

/** `GET /organizations/:id/directory`. No secret, no attribute value. */
export interface DirectorySummary {
  id: string
  base_url: string
  state: DirectoryState
  resume_state: DirectoryState | null
  seat_rule: 'mapped_groups' | 'all'
  dry_run_at: string | null
  authoritative_at: string | null
  created_at: string
  counts: {
    users: number
    active: number
    groups: number
    pending_create: number
    created: number
    linked: number
    pending_link: number
    unlinked: number
    conflict: number
  }
  tokens: DirectoryToken[]
  queue: { pending: number; failed: number }
  last_errors: RequestError[]
}

export interface DirectoryUser {
  id: string
  name: string | null
  email_masked: string | null
  user_name_masked: string
  phone_masked: string | null
  active: boolean
  link_state: LinkState
  linked: boolean
  created_at: string
  deactivated_at: string | null
  groups: { id: string; display_name: string }[]
}

export interface DirectoryGroup {
  id: string
  display_name: string
  members: number
  mappings: { id: string; role_id: string; role: string; grants_admin: boolean }[]
}

export interface StateCopy {
  label: string
  tone: 'positive' | 'warning' | 'info'
  detail: string
}

/** What a state means for the people in the directory, in plain words. */
export function stateCopy(state: DirectoryState, resume: DirectoryState | null): StateCopy {
  switch (state) {
    case 'authoritative':
      return {
        tone: 'positive',
        label: 'Authoritative',
        detail: 'Your identity provider decides who has a seat. People it does not list cannot sign in through your organization.',
      }
    case 'paused':
      return {
        tone: 'warning',
        label: 'Paused',
        detail: `Changes from your identity provider are refused until an owner resumes it${resume ? ` (${resume === 'authoritative' ? 'authoritative' : 'observing'} when it resumes)` : ''}.`,
      }
    default:
      return {
        tone: 'info',
        label: 'Observing',
        detail: 'Your identity provider can send people and groups. They are stored and shown here, and nothing changes for anyone who signs in.',
      }
  }
}

/** A person's link state in words, with what it asks of the owner. */
export function linkStateLabel(state: LinkState): { label: string; tone: 'positive' | 'warning' | 'info' | 'neutral'; hint: string } {
  switch (state) {
    case 'linked':
      return { label: 'Linked', tone: 'positive', hint: 'Signs in through your identity provider to their own account.' }
    case 'created':
      return { label: 'Account made', tone: 'positive', hint: 'Lullaby made their account; they sign in through your identity provider.' }
    case 'pending_link':
      return { label: 'Waiting to link', tone: 'info', hint: 'An account already holds their address. They confirm it at their first sign-in.' }
    case 'pending_create':
      return { label: 'Not created yet', tone: 'info', hint: 'No account is made while the directory only observes.' }
    case 'conflict':
      return { label: 'Needs a look', tone: 'warning', hint: 'Their address belongs to an account that has not verified it, or to more than one.' }
    default:
      return { label: 'Not matched', tone: 'neutral', hint: "Their address is missing or is not one of your organization's approved domains." }
  }
}

/** The counts that need the owner's attention, as short lines. Empty when nothing does. */
export function attentionLines(summary: Pick<DirectorySummary, 'counts' | 'queue'>): string[] {
  const lines: string[] = []
  const { conflict, unlinked, pending_link } = summary.counts
  if (conflict > 0) lines.push(`${conflict} ${conflict === 1 ? 'person needs' : 'people need'} a look: their address belongs to an unverified or shared account.`)
  if (unlinked > 0) lines.push(`${unlinked} ${unlinked === 1 ? 'person has' : 'people have'} no address on an approved domain, so they get no seat.`)
  if (pending_link > 0) lines.push(`${pending_link} ${pending_link === 1 ? 'person is' : 'people are'} waiting to confirm an existing account.`)
  if (summary.queue.failed > 0) lines.push(`${summary.queue.failed} seat ${summary.queue.failed === 1 ? 'change' : 'changes'} could not be made. Lullaby tries again once a day.`)
  return lines
}

/** A token's label and use, no secret. */
export function tokenLine(token: DirectoryToken): string {
  const name = token.label?.trim() || 'Token'
  if (token.revoked_at) return `${name}, revoked`
  if (!token.last_used_at) return `${name}, not used yet`
  return `${name}, last used ${new Date(token.last_used_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })}`
}

/** Tokens that still work. The server keeps at most two. */
export function liveTokens(tokens: readonly DirectoryToken[]): DirectoryToken[] {
  return tokens.filter((t) => !t.revoked_at)
}

export const MAX_LIVE_TOKENS = 2

/** A failed request, in one line: the route without the directory's id, the status and the kind. */
export function errorLine(e: RequestError): string {
  const route = e.route.replace(/^\/scim\/v2\/:directory_id/, '') || '/'
  return `${e.method} ${route}: ${e.status}${e.scim_type ? ` ${e.scim_type}` : ''}`
}

/** True when the server says directory sync is not switched on (`409 scim_unavailable`): the card is not shown. */
export function directoryUnavailable(err: unknown): boolean {
  if (!(err instanceof ApiError) || err.status !== 409) return false
  const body = err.body as { error?: unknown } | undefined
  return body?.error === 'scim_unavailable'
}

/** True when the organization has no directory yet (`404 directory_not_found`). */
export function noDirectoryYet(err: unknown): boolean {
  if (!(err instanceof ApiError) || err.status !== 404) return false
  const body = err.body as { error?: unknown } | undefined
  return body?.error === 'directory_not_found'
}

/** Words for the owner who has just made a token: it is shown once. */
export const TOKEN_ONCE_NOTE =
  'Copy it now. It is shown once and Lullaby keeps only a fingerprint of it, so a lost token is revoked and made again.'

/** What an owner pastes into the identity provider. */
export function setupSteps(baseUrl: string): { label: string; value: string }[] {
  return [
    { label: 'Tenant URL (Entra) or SCIM connector base URL (Okta)', value: baseUrl },
  ]
}
