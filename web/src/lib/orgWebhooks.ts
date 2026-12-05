/**
 * An organization's own webhooks in the account pages (`site/content/docs/clients/webhooks.mdx`). The section
 * (`pages/account/OrgWebhooksSection.tsx`) is thin: who may do what, what a request may carry, how the one-time secret is
 * held and how a suspension reads all live here, so they are tested without a DOM. Server side:
 * `crates/api/src/handlers/org_webhooks.rs`.
 *
 * - A hook belongs to the organization. A seat held directly in it with `org:credentials:write` manages it; a platform
 *   administrator reads, and suspends, lifts and deletes in the console.
 * - Every write needs a fresh proof of the anchored purpose `org_webhook_change`: a passkey or the authenticator app, anchored
 *   for this organization (the dialog never offers a code to a phone or inbox).
 * - Only the organization's primary owner may send personal data, move a hook that has it, or switch it back on.
 * - The signing secret is in the create and rotate answers and nowhere else.
 * - A suspension (by a platform administrator, or automatically after 50 failed deliveries in a row) is not the
 *   organization's to clear.
 */
import type { StepUpPurpose } from '@/lib/api/console'
import type { Standing } from '@/lib/developerCredentials'

/** The proof every write asks for (create, change, delete, rotate, test, replay). */
export const ORG_WEBHOOK_PURPOSE: StepUpPurpose = 'org_webhook_change'
export const MAX_DESCRIPTION_CHARS = 200

export interface OrgWebhook {
  id: string
  organization_id: string
  /** A platform administrator reads only `scheme://host`. */
  url: string
  url_masked?: boolean
  /** Never empty: an organization hook names the events it wants. */
  events: string[]
  include_pii: boolean
  enabled: boolean
  description: string | null
  created_at: string
  updated_at: string
  suspended_at: string | null
  /** A user id, or `system`. */
  suspended_by: string | null
}

export interface AllowedEvent {
  event: string
  description: string
}

export interface OrgWebhookList {
  webhooks: OrgWebhook[]
  allowed_events: AllowedEvent[]
  limit: number
  /** True only for the organization's primary owner. */
  can_send_personal_data: boolean
}

/** The answer to creating a hook: the only response that ever carries `secret` (the rotate answer is the other). */
export type CreatedOrgWebhook = OrgWebhook & { secret: string }

export interface OneTimeWebhookSecret {
  title: string
  url: string
  value: string
  howTo: string
}

export interface HookForm {
  url: string
  description: string
  events: string[]
  include_pii: boolean
  enabled: boolean
}

export const NEW_HOOK_FORM: HookForm = { url: '', description: '', events: [], include_pii: false, enabled: true }

/** Why the section's write buttons are off, or null when they are on. */
export function webhookBlock(who: Standing): string | null {
  switch (who) {
    case 'seat': return null
    case 'platform': return 'Only a seat holder of this organization can change its webhooks. A platform administrator can suspend, lift and delete them in the console.'
    default: return 'Webhooks are managed by an Owner or Admin who holds a seat in this organization itself.'
  }
}

/** The events a form picks from: the server's allow-list, in its order. */
export function eventNames(allowed: AllowedEvent[]): string[] {
  return allowed.map((e) => e.event)
}

export function toggleEvent(selected: string[], event: string): string[] {
  return selected.includes(event) ? selected.filter((e) => e !== event) : [...selected, event]
}

export interface CreateBody {
  url: string
  events: string[]
  include_pii: boolean
  enabled: boolean
  description?: string
}

export type Built<T> = { ok: true; body: T } | { ok: false; error: string }

/** What `https` and a host the server would accept look like, to refuse the plain mistakes before a proof is spent. */
export function urlProblem(raw: string): string | null {
  const url = raw.trim()
  if (!url) return 'Enter the address that should receive events.'
  let parsed: URL
  try { parsed = new URL(url) } catch { return "That isn't a valid address." }
  if (parsed.protocol !== 'https:') return 'The address must start with https://.'
  if (parsed.username || parsed.password) return 'The address must not contain a login.'
  const host = parsed.hostname.toLowerCase()
  if (host === 'localhost' || host.endsWith('.localhost') || host === '[::1]' || /^(127|10|0)\./.test(host) || /^192\.168\./.test(host) || /^169\.254\./.test(host) || /^172\.(1[6-9]|2\d|3[01])\./.test(host)) {
    return 'The address must be a public one: Lullaby never sends to this machine or a private network.'
  }
  return null
}

/** The create request, or what is wrong with the form. A hook with no event would hear nothing, so it is refused here. */
export function createRequest(form: HookForm, allowed: AllowedEvent[], canSendPersonalData: boolean): Built<CreateBody> {
  const problem = urlProblem(form.url)
  if (problem) return { ok: false, error: problem }
  const names = eventNames(allowed)
  const events = form.events.filter((e) => names.includes(e))
  if (events.length === 0) return { ok: false, error: 'Choose at least one event.' }
  if (form.description.length > MAX_DESCRIPTION_CHARS) return { ok: false, error: `The description is at most ${MAX_DESCRIPTION_CHARS} characters.` }
  if (form.include_pii && !canSendPersonalData) return { ok: false, error: 'Only the primary owner can send personal data.' }
  const description = form.description.trim()
  return {
    ok: true,
    body: { url: form.url.trim(), events, include_pii: form.include_pii, enabled: form.enabled, ...(description ? { description } : {}) },
  }
}

export type UpdateBody = Partial<CreateBody>

/** What the person may not change on this hook, or null: moving a hook that has personal data, or switching it back on, is the primary owner's. */
export function editBlock(hook: OrgWebhook, canSendPersonalData: boolean): string | null {
  if (canSendPersonalData || !hook.include_pii) return null
  return 'This webhook sends personal data, so only the primary owner can change its address or switch it back on.'
}

/** The fields that changed, or what is wrong. Nothing changed is an error, so no proof is spent on it. */
export function updateRequest(original: OrgWebhook, form: HookForm, allowed: AllowedEvent[], canSendPersonalData: boolean): Built<UpdateBody> {
  const body: UpdateBody = {}
  const url = form.url.trim()
  if (url !== original.url) {
    const problem = urlProblem(url)
    if (problem) return { ok: false, error: problem }
    body.url = url
  }
  const names = eventNames(allowed)
  const events = form.events.filter((e) => names.includes(e))
  if (events.length === 0) return { ok: false, error: 'Choose at least one event.' }
  if (events.length !== original.events.length || events.some((e) => !original.events.includes(e))) body.events = events
  if (form.enabled !== original.enabled) body.enabled = form.enabled
  if (form.include_pii !== original.include_pii) {
    if (form.include_pii && !canSendPersonalData) return { ok: false, error: 'Only the primary owner can send personal data.' }
    body.include_pii = form.include_pii
  }
  const description = form.description.trim()
  if (description.length > MAX_DESCRIPTION_CHARS) return { ok: false, error: `The description is at most ${MAX_DESCRIPTION_CHARS} characters.` }
  if (description !== (original.description ?? '')) body.description = description
  const blocked = editBlock(original, canSendPersonalData)
  if (blocked && (body.url !== undefined || (body.enabled === true && !original.enabled))) return { ok: false, error: blocked }
  if (Object.keys(body).length === 0) return { ok: false, error: 'Nothing changed.' }
  return { ok: true, body }
}

export function formFrom(hook: OrgWebhook): HookForm {
  return { url: hook.url, description: hook.description ?? '', events: hook.events, include_pii: hook.include_pii, enabled: hook.enabled }
}

export function isSuspended(hook: OrgWebhook): boolean {
  return hook.suspended_at !== null
}

/** How a suspension reads to the organization. */
export function suspensionNote(hook: OrgWebhook): string | null {
  if (!isSuspended(hook)) return null
  return hook.suspended_by === 'system'
    ? 'Suspended automatically after 50 failed deliveries in a row. Nothing is sent. Make sure the endpoint is up, then ask a platform administrator to lift it.'
    : 'Suspended by a platform administrator. Nothing is sent. Ask a platform administrator to lift it.'
}

/** The hook as the list keeps it, and the secret apart: the rows never hold it. */
export function secretFromCreated(created: CreatedOrgWebhook): { row: OrgWebhook; secret: OneTimeWebhookSecret } {
  const { secret, ...row } = created
  return {
    row,
    secret: {
      title: 'Webhook created',
      url: row.url,
      value: secret,
      howTo: 'Verify each delivery with this secret (the webhook-id, webhook-timestamp and webhook-signature headers follow the Standard Webhooks scheme).',
    },
  }
}

export function secretFromRotated(hook: OrgWebhook, secret: string): OneTimeWebhookSecret {
  return {
    title: 'New signing secret',
    url: hook.url,
    value: secret,
    howTo: 'Deliveries already queued are signed with the new secret when they are next attempted. Update your receiver now.',
  }
}

export type DeliveryTone = 'positive' | 'error' | 'warning'

export function deliveryTone(status: string): DeliveryTone {
  return status === 'delivered' ? 'positive' : status === 'failed' ? 'error' : 'warning'
}

/** The text of a test result: what the receiver answered, or why nothing was sent. */
export function testSummary(status: string, statusCode: number | null, lastError: string | null): string {
  const detail = statusCode ? `HTTP ${statusCode}` : lastError ?? 'no response'
  return `Test event ${status}: ${detail}`
}
