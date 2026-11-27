/**
 * Log streams in the console. The page (`pages/dashboard/LogStreams.tsx`) is thin: what a row says, what
 * the form accepts, what it sends and what it keeps all live here, so they are tested without a DOM. Server side:
 * `crates/api/src/handlers/log_streams.rs`.
 *
 * A stream sends the audit log to Datadog, Splunk HEC or an HTTPS endpoint. Every write (and the test button) needs the
 * console Owner role and a `console_log_stream_change` step-up proof. The server never returns a stored secret: the
 * key a person types for Datadog or Splunk is sent once and the form is cleared; an HTTPS stream's signing key is made
 * by the server and shown once, in the answer to create (or to a rotate), and is dropped from everything the page keeps.
 */
import type { TagTone } from '@/components/soft/soft-kit'
import type { StepUpPurpose } from '@/lib/api/console'
import { getLocale } from '@/lib/i18n'

export const CHANGE_PURPOSE: StepUpPurpose = 'console_log_stream_change'

export type StreamKind = 'datadog' | 'splunk_hec' | 'https'
export type StreamStatus = 'active' | 'failing' | 'disabled'

/** The Datadog sites the server accepts (`DATADOG_SITES` in `crates/auth/src/log_stream.rs`). */
export const DATADOG_SITES = [
  'datadoghq.com', 'datadoghq.eu', 'us3.datadoghq.com', 'us5.datadoghq.com', 'ap1.datadoghq.com', 'ddog-gov.com',
] as const

const MAX_NAME = 100
const MAX_SETTING = 100
const MAX_PREFIXES = 20
const SETTING_CHARS = /^[A-Za-z0-9_:.-]+$/
const PREFIX = /^[A-Z][A-Za-z0-9]*(\.[A-Z][A-Za-z0-9]*)*\.?$/

/** One stream as `GET /admin/log-streams` lists it. There is no secret in it, and the endpoint has no query. */
export interface LogStreamRow {
  id: string
  kind: StreamKind
  name: string
  /** The Datadog site, or the URL without its query and fragment. */
  endpoint: string
  /** The saved URL has a query (a token may ride in it); it is not shown. */
  endpoint_has_query: boolean
  settings: { index?: string; sourcetype?: string }
  key_prefixes: string[]
  status: StreamStatus
  cursor_timestamp: string
  next_attempt_at: string
  consecutive_failures: number
  last_success_at: string | null
  /** A fixed-form reason (`HTTP 500`, `timed out`), never a URL or a secret. */
  last_error: string | null
  created_by: string
  created_at: string
  updated_at: string
}

export interface ListAnswer { streams: LogStreamRow[] }

/** The answer to a create or an update. `secret` is present only when the server just made an HTTPS stream's key. */
export interface WriteAnswer { stream: LogStreamRow; secret?: string }

export interface CreateBody {
  kind: StreamKind
  name: string
  endpoint: string
  secret?: string
  settings?: { index?: string; sourcetype?: string }
  key_prefixes?: string[]
}

export interface UpdateBody {
  name?: string
  endpoint?: string
  secret?: string
  rotate_secret?: boolean
  settings?: { index?: string; sourcetype?: string }
  key_prefixes?: string[]
  status?: 'active' | 'disabled'
}

export function kindLabel(kind: StreamKind): string {
  switch (kind) {
    case 'datadog': return 'Datadog'
    case 'splunk_hec': return 'Splunk HEC'
    default: return 'HTTPS'
  }
}

export function streamTag(status: StreamStatus): { label: string; tone: TagTone } {
  switch (status) {
    case 'active': return { label: 'Sending', tone: 'positive' }
    case 'failing': return { label: 'Failing', tone: 'error' }
    default: return { label: 'Off', tone: 'neutral' }
  }
}

function when(iso: string): string {
  return new Date(iso).toLocaleString(getLocale(), { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
}

/** "next try in 4 min", "next try in under a minute", "next try now". */
function nextTry(nextAttemptAt: string, now: Date): string {
  const ms = new Date(nextAttemptAt).getTime() - now.getTime()
  if (ms <= 0) return 'next try now'
  const mins = Math.round(ms / 60000)
  return mins < 1 ? 'next try in under a minute' : `next try in ${mins} min`
}

/** The quiet line under a stream: why it is failing, when it last sent, or that it is off. */
export function streamDetail(row: LogStreamRow, now: Date = new Date()): string {
  if (row.status === 'disabled') return "Off. Nothing is sent until it's turned on"
  if (row.status === 'failing') {
    return `Failing: ${row.last_error ?? 'no answer'} · ${row.consecutive_failures} tries in a row · ${nextTry(row.next_attempt_at, now)}`
  }
  return row.last_success_at ? `Last sent ${when(row.last_success_at)}` : 'Nothing sent yet. Events are sent as they happen'
}

export interface StreamRowView {
  id: string
  kindLabel: string
  name: string
  tag: { label: string; tone: TagTone }
  detail: string
  /** Where it sends: the site, or the URL without its query. */
  destination: string
  /** Said when the saved URL carries a query that is not shown. */
  note: string | null
  /** Splunk index and sourcetype, and the key prefixes, as one line. */
  extra: string
}

export function streamRows(rows: LogStreamRow[], now: Date = new Date()): StreamRowView[] {
  return rows.map((row) => {
    const extra: string[] = []
    if (row.settings.index) extra.push(`index ${row.settings.index}`)
    if (row.settings.sourcetype) extra.push(`sourcetype ${row.settings.sourcetype}`)
    extra.push(row.key_prefixes.length ? `only ${row.key_prefixes.join(', ')}` : 'every event')
    return {
      id: row.id,
      kindLabel: kindLabel(row.kind),
      name: row.name,
      tag: streamTag(row.status),
      detail: streamDetail(row, now),
      destination: row.endpoint,
      note: row.endpoint_has_query ? "The saved URL has a query string; it isn't shown." : null,
      extra: extra.join(' · '),
    }
  })
}

/** Why a write is not offered, or null when it is. The server enforces the same (Owner and a step-up proof). */
export function writeBlock(isOwner: boolean): string | null {
  return isOwner ? null : 'Only an Owner can change log streams.'
}

export interface StreamForm {
  kind: StreamKind
  name: string
  endpoint: string
  /** What the person types for Datadog or Splunk. Empty on edit unless they are changing it. */
  secret: string
  index: string
  sourcetype: string
  /** Comma or space separated key prefixes (`User.`, `Organization.Sso`); empty means every event. */
  prefixes: string
  /** HTTPS only: ask the server for a new signing key. */
  rotate: boolean
}

export function emptyForm(): StreamForm {
  return { kind: 'datadog', name: '', endpoint: 'datadoghq.com', secret: '', index: '', sourcetype: '', prefixes: '', rotate: false }
}

/** The form for an existing stream. The secret is never filled in: there is nothing to fill it with. */
export function formFromRow(row: LogStreamRow): StreamForm {
  return {
    kind: row.kind,
    name: row.name,
    endpoint: row.endpoint,
    secret: '',
    index: row.settings.index ?? '',
    sourcetype: row.settings.sourcetype ?? '',
    prefixes: row.key_prefixes.join(', '),
    rotate: false,
  }
}

/** The form after a save is sent: everything kept except the secret. */
export function clearedForm(form: StreamForm): StreamForm {
  return { ...form, secret: '', rotate: false }
}

export interface SecretField {
  shown: boolean
  label: string
  hint: string
  placeholder: string
  required: boolean
}

/** What the secret input looks like. HTTPS has none: the server makes that key. */
export function secretField(kind: StreamKind, editing: boolean): SecretField {
  if (kind === 'https') {
    return {
      shown: false,
      label: 'Signing key',
      hint: "Lullaby makes the signing key and it's shown once, after you save. Your receiver checks each batch with it.",
      placeholder: '',
      required: false,
    }
  }
  const label = kind === 'datadog' ? 'Datadog API key' : 'HEC token'
  return {
    shown: true,
    label,
    hint: editing
      ? "It's stored sealed and never shown again. Leave it blank to keep the current one, unless you change where the stream sends."
      : "It's stored sealed and never shown again.",
    placeholder: editing ? 'Leave blank to keep the current key' : '',
    required: !editing,
  }
}

/** Key prefixes from the text box, or why not. */
export function parsePrefixes(text: string): { ok: true; prefixes: string[] } | { ok: false; error: string } {
  const prefixes = text.split(/[\s,]+/).filter(Boolean)
  if (prefixes.length > MAX_PREFIXES) return { ok: false, error: `Use at most ${MAX_PREFIXES} key prefixes.` }
  const bad = prefixes.find((p) => !PREFIX.test(p))
  if (bad) return { ok: false, error: `"${bad}" isn't a key prefix. Use dotted names such as User. or Organization.Sso` }
  return { ok: true, prefixes }
}

function httpsError(endpoint: string): string | null {
  let url: URL
  try { url = new URL(endpoint) } catch { return 'Enter an https URL.' }
  if (url.protocol !== 'https:') return 'The URL must use https.'
  if (url.username || url.password) return 'The https URL must not contain a user name or password.'
  return null
}

/** What is wrong with the form, checked before a proof is spent (the server checks the same and more), or null. */
/**
 * Why the form cannot be sent yet, or null. On edit, `originalEndpoint` is the saved endpoint: the server never
 * sends a saved key to a new address, so a changed endpoint needs the key again (Datadog, Splunk) or a new
 * signing key (HTTPS).
 */
export function validateForm(form: StreamForm, editing: boolean, originalEndpoint?: string): string | null {
  const name = form.name.trim()
  if (!name || name.length > MAX_NAME) return `Give the stream a name of 1 to ${MAX_NAME} characters.`
  if (form.kind === 'datadog') {
    if (!(DATADOG_SITES as readonly string[]).includes(form.endpoint)) return 'Choose one of the Datadog sites.'
  } else {
    const error = httpsError(form.endpoint.trim())
    if (error) return error
  }
  if (form.kind !== 'https' && !editing && !form.secret.trim()) {
    return `Enter the ${form.kind === 'datadog' ? 'API key' : 'HEC token'}. It's needed to send.`
  }
  const endpoint = form.kind === 'datadog' ? form.endpoint : form.endpoint.trim()
  if (editing && originalEndpoint !== undefined && endpoint !== originalEndpoint.trim()) {
    if (form.kind === 'https' && !form.rotate) {
      return 'A new endpoint needs a new signing key: turn on "Make a new signing key".'
    }
    if (form.kind !== 'https' && !form.secret.trim()) {
      return `A new ${form.kind === 'datadog' ? 'site' : 'endpoint'} needs the ${form.kind === 'datadog' ? 'API key' : 'HEC token'} again; the saved one is only sent where it was saved for.`
    }
  }
  if (form.kind === 'splunk_hec') {
    for (const [label, value] of [['index', form.index], ['sourcetype', form.sourcetype]] as const) {
      if (value && (value.length > MAX_SETTING || !SETTING_CHARS.test(value))) {
        return `The ${label} is up to ${MAX_SETTING} letters, digits and _ : . -`
      }
    }
  }
  const prefixes = parsePrefixes(form.prefixes)
  if (!prefixes.ok) return prefixes.error
  return null
}

function settingsOf(form: StreamForm): { index?: string; sourcetype?: string } | undefined {
  if (form.kind !== 'splunk_hec') return undefined
  const settings: { index?: string; sourcetype?: string } = {}
  if (form.index.trim()) settings.index = form.index.trim()
  if (form.sourcetype.trim()) settings.sourcetype = form.sourcetype.trim()
  return Object.keys(settings).length ? settings : undefined
}

function prefixesOf(form: StreamForm): string[] {
  const parsed = parsePrefixes(form.prefixes)
  return parsed.ok ? parsed.prefixes : []
}

/** The body of a create. The secret goes only for Datadog and Splunk; an HTTPS stream sends none. */
export function createRequest(form: StreamForm): CreateBody {
  const endpoint = form.kind === 'datadog' ? form.endpoint : form.endpoint.trim()
  const body: CreateBody = { kind: form.kind, name: form.name.trim(), endpoint }
  if (form.kind !== 'https' && form.secret.trim()) body.secret = form.secret.trim()
  const settings = settingsOf(form)
  if (settings) body.settings = settings
  const prefixes = prefixesOf(form)
  if (prefixes.length) body.key_prefixes = prefixes
  return body
}

/** The body of an update: only what changed. A blank secret changes nothing; HTTPS can only ask for a new key. */
export function updateRequest(original: LogStreamRow, form: StreamForm): UpdateBody {
  const body: UpdateBody = {}
  if (form.name.trim() !== original.name) body.name = form.name.trim()
  const endpoint = form.kind === 'datadog' ? form.endpoint : form.endpoint.trim()
  if (endpoint !== original.endpoint) body.endpoint = endpoint
  if (form.kind === 'https') {
    if (form.rotate) body.rotate_secret = true
  } else if (form.secret.trim()) {
    body.secret = form.secret.trim()
  }
  if (form.kind === 'splunk_hec') {
    const settings = settingsOf(form) ?? {}
    if (JSON.stringify(settings) !== JSON.stringify(original.settings)) body.settings = settings
  }
  const prefixes = prefixesOf(form)
  if (JSON.stringify(prefixes) !== JSON.stringify(original.key_prefixes)) body.key_prefixes = prefixes
  return body
}

export interface ShownSecret {
  title: string
  value: string
}

/** The one-time secret in a write answer (an HTTPS stream's new signing key), or null. */
export function secretShownOnce(answer: WriteAnswer): ShownSecret | null {
  if (!answer.secret) return null
  return { title: `Signing key for ${answer.stream.name}`, value: answer.secret }
}

/** The answer with the secret removed: what the page may keep after it has shown the secret once. */
export function withoutSecret(answer: WriteAnswer): { stream: LogStreamRow } {
  return { stream: answer.stream }
}
