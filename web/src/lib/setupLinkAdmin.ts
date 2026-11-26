/**
 * The owner's side of the IT setup link (enterprise SSO phase D, D10): the words for a link's state, the intents the
 * server offers, the lifetimes. Server side: `crates/api/src/handlers/setup_link.rs`.
 */
import type { StepUpPurpose } from '@/lib/api/console'

/** The anchored purposes this feature's dialogs mint; every one must be factor-only (`stepUpPurposes.ts`). */
export const ANCHORED_PURPOSES_IN_THE_UI: readonly StepUpPurpose[] = ['setup_link_manage']

export interface SetupLinkProgress {
  domains: { added: number; verified: number; approved: number }
  connection: 'none' | 'editing' | 'submitted' | 'live'
  /** Present once the organization has a directory and the link carries `scim`: its state and the tokens this link made. */
  directory: { state: 'observing' | 'authoritative' | 'paused'; tokens: number } | null
}

/** `GET /organizations/:id/setup-link` → `link`. Never the token, never the whole address. */
export interface SetupLinkStatus {
  id: string
  state: 'active' | 'locked' | 'expired' | 'revoked'
  contact_masked: string
  intents: string[]
  created_at: string
  expires_at: string
  locked_until?: string | null
  last_verified_at?: string | null
  progress?: SetupLinkProgress
}

const LONG: Intl.DateTimeFormatOptions = { day: 'numeric', month: 'short' }

function day(iso: string): string {
  return new Date(iso).toLocaleDateString('en-GB', LONG)
}

export interface LinkCopy {
  tone: 'positive' | 'warning' | 'info'
  title: string
  detail: string
  progress: string[]
}

const CONNECTION: Record<SetupLinkProgress['connection'], string> = {
  none: 'not started',
  editing: 'saved, not submitted',
  submitted: 'submitted for approval',
  live: 'live',
}

const DIRECTORY: Record<'observing' | 'authoritative' | 'paused', string> = {
  observing: 'watching only',
  authoritative: 'switched on by an owner',
  paused: 'paused by an owner',
}

/** A link's state in words: the masked contact, the expiry, what is locked, and how far the contact got. */
export function linkStatusCopy(link: SetupLinkStatus): LinkCopy {
  const progress: string[] = []
  if (link.progress && link.intents.includes('domain')) {
    const { added, verified } = link.progress.domains
    progress.push(added === 0 ? 'Domains: none added yet' : `Domains: ${verified} of ${added} verified`)
  }
  if (link.progress && link.intents.includes('sso')) progress.push(`Single sign-on: ${CONNECTION[link.progress.connection]}`)
  if (link.progress && link.intents.includes('scim')) {
    const d = link.progress.directory
    progress.push(d ? `Directory sync: ${d.tokens} ${d.tokens === 1 ? 'token' : 'tokens'} made, ${DIRECTORY[d.state]}` : 'Directory sync: not started')
  }
  switch (link.state) {
    case 'locked':
      return {
        tone: 'warning',
        title: `Link sent to ${link.contact_masked}`,
        detail: `Too many wrong codes, so new sign-ins with it are locked${link.locked_until ? ` until ${new Date(link.locked_until).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}` : ''}. Someone already working through it is not signed out. Revoke it and issue a new one if this was not the contact.`,
        progress,
      }
    case 'expired':
      return { tone: 'info', title: `Link to ${link.contact_masked} has expired`, detail: 'It no longer works. Issue a new one to continue.', progress }
    case 'revoked':
      return { tone: 'info', title: `Link to ${link.contact_masked} was revoked`, detail: 'It no longer works.', progress }
    default:
      return { tone: 'positive', title: `Link sent to ${link.contact_masked}`, detail: `It works until ${day(link.expires_at)}.`, progress }
  }
}

export interface IntentChoice {
  id: string
  label: string
}

const INTENTS: IntentChoice[] = [
  { id: 'domain', label: "Add the organization's domains and prove it controls them" },
  { id: 'sso', label: 'Set up single sign-on (SAML or OpenID Connect) and test it' },
  { id: 'scim', label: 'Set up directory sync: make the token for the identity provider (it only watches until an owner switches it on)' },
]

/** The intents to offer: those the server lists as available, in a stable order. Nothing the server did not name. */
export function intentChoices(available: readonly string[]): IntentChoice[] {
  return INTENTS.filter((i) => available.includes(i.id))
}

export interface ExpiryChoice {
  days: number
  label: string
  default?: boolean
}

/** The lifetimes the issue dialog offers (the server accepts 1 to 30 days). */
export function expiryChoices(): ExpiryChoice[] {
  return [
    { days: 1, label: '1 day' },
    { days: 3, label: '3 days' },
    { days: 7, label: '7 days', default: true },
    { days: 14, label: '14 days' },
    { days: 30, label: '30 days' },
  ]
}

/** After an issue: where the link is, since the answer never carries it. */
export function setupLinkUrlHint(): string {
  return 'The link was emailed to the contact. It is not shown here or stored in the clear, so to resend it, revoke this link and issue a new one.'
}
