/**
 * Email and SMS providers in the console. The page (`pages/dashboard/Messaging.tsx`) is thin: what each row says, what
 * the provider form shows, accepts and sends, all live here, so they are tested without a DOM. Server side:
 * `crates/api/src/handlers/messaging_admin.rs` and `crates/common/src/messaging.rs`.
 *
 * A provider saved here wins over `config.toml` and the environment for its channel; removing it falls back to them.
 * Saving or removing needs the console Admin role and a `console_messaging_change` step-up proof. A secret is typed,
 * sent once and cleared from the page: the server never returns one, only whether it is set and a key's last four
 * characters. A secret left empty keeps the saved one while the provider and where it sends stay the same.
 */
import type { TagTone } from '@/components/soft/soft-kit'
import type { StepUpPurpose } from '@/lib/api/console'

export const CHANGE_PURPOSE: StepUpPurpose = 'console_messaging_change'

export type Channel = 'email' | 'sms'
export type Source = 'database' | 'environment' | 'none'
export type EmailProvider = 'resend' | 'smtp' | 'webhook' | 'log'
export type SmsProvider = 'twilio' | 'webhook' | 'message_central' | 'log'
export type Provider = EmailProvider | SmsProvider
export type SmtpSecurity = 'starttls' | 'tls' | 'none'

/** The non-secret fields, by the names the server takes. Only the chosen provider's are sent. */
export interface MessagingSettings {
  from_email?: string
  from_name?: string
  smtp_host?: string
  smtp_port?: number
  smtp_security?: SmtpSecurity
  smtp_username?: string
  webhook_url?: string
  twilio_account_sid?: string
  twilio_from?: string
  twilio_messaging_service_sid?: string
  message_central_customer_id?: string
  message_central_country?: string
}

export interface SecretSpec { name: string; label: string; shows_last4: boolean }
export interface SecretView { name: string; label: string; set: boolean; last4?: string; set_at?: string }

export interface ChannelView {
  channel: Channel
  source: Source
  provider: Provider | null
  /** Why the saved provider is not in use (its secrets do not open, or it no longer passes the checks). */
  load_error: string | null
  saved: { provider: Provider; settings: MessagingSettings; secrets: SecretView[]; updated_at: string; updated_by: string | null } | null
  environment: { provider: Provider | null; settings: MessagingSettings; secrets: { name: string; set: boolean }[] }
  status: {
    provider: string
    last_success_at: string | null
    last_failure_at: string | null
    last_error_class: 'rejected' | 'unavailable' | 'misconfigured' | null
    last_error: string | null
  } | null
  providers: { id: Provider; secrets: SecretSpec[]; allowed: boolean }[]
}

export interface MessageKind { id: string; channel: Channel; name: string; description: string }

export interface MessagingView {
  production: boolean
  secrets_encrypted: boolean
  email: ChannelView
  sms: ChannelView
  message_kinds: MessageKind[]
}

export interface SaveBody { provider: Provider; settings: MessagingSettings; secrets?: Record<string, string> }
export interface TestAnswer { ok: boolean; provider: string | null; error_class?: string; error?: string }

export function channelName(channel: Channel): string {
  return channel === 'email' ? 'Email' : 'SMS'
}

export function providerLabel(provider: Provider | null | undefined): string {
  switch (provider) {
    case 'resend': return 'Resend'
    case 'smtp': return 'SMTP server'
    case 'webhook': return 'Your webhook'
    case 'twilio': return 'Twilio'
    case 'message_central': return 'Message Central'
    case 'log': return 'Server log (development)'
    default: return 'Off'
  }
}

export function sourceTag(view: ChannelView): { label: string; tone: TagTone } {
  if (view.load_error) return { label: 'Saved provider not in use', tone: 'error' }
  switch (view.source) {
    case 'database': return { label: 'Set in the console', tone: 'blue' }
    case 'environment': return { label: 'From the environment', tone: 'neutral' }
    default: return { label: 'Off', tone: 'warning' }
  }
}

function when(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
}

/** The URL as shown: scheme, host and path. */
function shortUrl(raw: string | undefined): string {
  if (!raw) return ''
  try {
    const u = new URL(raw)
    return `${u.host}${u.pathname === '/' ? '' : u.pathname}`
  } catch { return raw }
}

/** Where the provider in use sends, in one line ("smtp.example.com:587, STARTTLS", "Twilio from +14155550100"). */
export function destination(provider: Provider | null, s: MessagingSettings): string | null {
  switch (provider) {
    case 'smtp': {
      const port = s.smtp_port ? `:${s.smtp_port}` : ''
      const security = s.smtp_security === 'tls' ? 'TLS' : s.smtp_security === 'none' ? 'no encryption' : 'STARTTLS'
      return s.smtp_host ? `${s.smtp_host}${port}, ${security}${s.smtp_username ? `, user ${s.smtp_username}` : ''}` : null
    }
    case 'webhook': return s.webhook_url ? shortUrl(s.webhook_url) : null
    case 'twilio':
      if (s.twilio_messaging_service_sid) return `Messaging service ${s.twilio_messaging_service_sid}`
      return s.twilio_from ? `From ${s.twilio_from}` : null
    case 'message_central':
      return s.message_central_customer_id ? `Customer ${s.message_central_customer_id}, country code +${s.message_central_country ?? ''}` : null
    default: return null
  }
}

/** The sender line of an email provider. */
export function sender(s: MessagingSettings): string | null {
  if (!s.from_email) return null
  return s.from_name ? `${s.from_name} <${s.from_email}>` : s.from_email
}

/** What each secret of the provider in use is: "set, ends in WXYZ", "set", "not set". */
export function secretLines(view: ChannelView): { label: string; text: string }[] {
  const spec = view.providers.find((p) => p.id === view.provider)?.secrets ?? []
  if (view.source === 'database' && view.saved) {
    return view.saved.secrets.map((s) => ({
      label: s.label,
      text: !s.set ? 'Not set' : s.last4 ? `Set, ends in ${s.last4}` : 'Set',
    }))
  }
  if (view.source === 'environment') {
    return view.environment.secrets.map((s) => ({
      label: spec.find((x) => x.name === s.name)?.label ?? s.name,
      text: s.set ? 'Set in the environment' : 'Not set',
    }))
  }
  return []
}

/** The last delivery line, and its tone: the newer of the last success and the last failure wins. */
export function deliveryLine(view: ChannelView): { text: string; tone: TagTone } | null {
  const s = view.status
  if (!s || (!s.last_success_at && !s.last_failure_at)) return null
  const ok = s.last_success_at ? new Date(s.last_success_at).getTime() : 0
  const failed = s.last_failure_at ? new Date(s.last_failure_at).getTime() : 0
  if (failed > ok && s.last_failure_at) {
    return { text: `Failed ${when(s.last_failure_at)}: ${s.last_error ?? s.last_error_class ?? 'no answer'}`, tone: 'error' }
  }
  return { text: `Delivered ${when(s.last_success_at as string)} through ${providerLabel(s.provider as Provider)}`, tone: 'positive' }
}

// ── The form ──────────────────────────────────────────────

export interface ProviderForm {
  provider: Provider
  from_email: string
  from_name: string
  smtp_host: string
  smtp_port: string
  smtp_security: SmtpSecurity
  smtp_username: string
  webhook_url: string
  twilio_account_sid: string
  /** `from` or `service`: Twilio sends from a number or through a messaging service. */
  twilio_sender: 'from' | 'service'
  twilio_from: string
  twilio_messaging_service_sid: string
  message_central_customer_id: string
  message_central_country: string
  /** What the person typed, by secret name. Empty keeps the saved one when allowed. */
  secrets: Record<string, string>
}

const blank = (provider: Provider): ProviderForm => ({
  provider,
  from_email: '', from_name: '',
  smtp_host: '', smtp_port: '', smtp_security: 'starttls', smtp_username: '',
  webhook_url: '',
  twilio_account_sid: '', twilio_sender: 'from', twilio_from: '', twilio_messaging_service_sid: '',
  message_central_customer_id: '', message_central_country: '',
  secrets: {},
})

/** The form for a channel: the saved provider's fields, else the environment's as a starting point. Never a secret. */
export function formFromView(view: ChannelView): ProviderForm {
  const firstAllowed = view.providers.find((p) => p.allowed && p.id !== 'log')?.id ?? view.providers[0]?.id ?? 'webhook'
  const source = view.saved ?? (view.environment.provider ? { provider: view.environment.provider, settings: view.environment.settings } : null)
  const form = blank(source?.provider ?? firstAllowed)
  const s = source?.settings ?? {}
  return {
    ...form,
    from_email: s.from_email ?? '',
    from_name: s.from_name ?? '',
    smtp_host: s.smtp_host ?? '',
    smtp_port: s.smtp_port ? String(s.smtp_port) : '',
    smtp_security: s.smtp_security ?? 'starttls',
    smtp_username: s.smtp_username ?? '',
    webhook_url: s.webhook_url ?? '',
    twilio_account_sid: s.twilio_account_sid ?? '',
    twilio_sender: s.twilio_messaging_service_sid ? 'service' : 'from',
    twilio_from: s.twilio_from ?? '',
    twilio_messaging_service_sid: s.twilio_messaging_service_sid ?? '',
    message_central_customer_id: s.message_central_customer_id ?? '',
    message_central_country: s.message_central_country ?? '',
  }
}

/** The settings the server takes for the chosen provider, trimmed; nothing of the others. */
export function settingsOf(channel: Channel, f: ProviderForm): MessagingSettings {
  const t = (v: string) => v.trim()
  const out: MessagingSettings = {}
  if (channel === 'email') {
    out.from_email = t(f.from_email)
    if (t(f.from_name)) out.from_name = t(f.from_name)
  }
  switch (f.provider) {
    case 'smtp':
      out.smtp_host = t(f.smtp_host)
      if (t(f.smtp_port)) out.smtp_port = Number(t(f.smtp_port))
      out.smtp_security = f.smtp_security
      if (t(f.smtp_username)) out.smtp_username = t(f.smtp_username)
      break
    case 'webhook':
      out.webhook_url = t(f.webhook_url)
      break
    case 'twilio':
      out.twilio_account_sid = t(f.twilio_account_sid)
      if (f.twilio_sender === 'from') out.twilio_from = t(f.twilio_from)
      else out.twilio_messaging_service_sid = t(f.twilio_messaging_service_sid)
      break
    case 'message_central':
      out.message_central_customer_id = t(f.message_central_customer_id)
      out.message_central_country = t(f.message_central_country)
      break
    default:
      break
  }
  return out
}

/** Where the provider sends its secret, as the server compares it: a saved secret is kept only while this is unchanged. */
function destinationKey(channel: Channel, provider: Provider, s: MessagingSettings): string {
  switch (provider) {
    case 'smtp': return `smtp:${(s.smtp_host ?? '').toLowerCase()}:${s.smtp_port ?? ''}:${s.smtp_username ?? ''}`
    case 'webhook': return `webhook:${s.webhook_url ?? ''}`
    case 'twilio': return `twilio:${s.twilio_account_sid ?? ''}`
    case 'message_central': return `message_central:${s.message_central_customer_id ?? ''}`
    default: return `${channel}:${provider}`
  }
}

/**
 * Each secret field of the chosen provider: whether a saved value can be kept (same provider, same destination), so
 * the field may stay empty, and the hint to show.
 */
export function secretFields(view: ChannelView, channel: Channel, f: ProviderForm): { spec: SecretSpec; keep: boolean; required: boolean; hint: string }[] {
  const specs = view.providers.find((p) => p.id === f.provider)?.secrets ?? []
  const saved = view.saved
  const sameDestination = !!saved && saved.provider === f.provider
    && destinationKey(channel, f.provider, saved.settings) === destinationKey(channel, f.provider, settingsOf(channel, f))
  return specs.map((spec) => {
    const was = saved?.secrets.find((s) => s.name === spec.name)
    const keep = sameDestination && !!was?.set
    const optional = spec.name === 'smtp_password' && !f.smtp_username.trim()
    let hint: string
    if (keep) hint = was?.last4 ? `Saved, ends in ${was.last4}. Leave empty to keep it.` : 'Saved. Leave empty to keep it.'
    else if (saved?.provider === f.provider && was?.set) hint = 'Enter it again: the saved one is not sent to a new address.'
    else if (spec.name === 'webhook_secret') hint = 'At least 32 characters. Each request is signed with it (Standard Webhooks).'
    else if (optional) hint = 'Only with a user name.'
    else hint = ''
    return { spec, keep, required: !keep && !optional, hint }
  })
}

const EMAIL = /^[^\s@<>",]+@[^\s@<>",]+$/
const E164 = /^\+[1-9]\d{6,14}$/
const HEX32 = /^[0-9a-fA-F]{32}$/

function checkWebhook(raw: string, production: boolean): string | null {
  let u: URL
  try { u = new URL(raw.trim()) } catch { return 'Enter the webhook URL.' }
  if (u.username || u.password) return 'The URL must not carry a user name or password.'
  if (u.search || u.hash) return 'The URL must not carry a query: the signing secret authenticates each request.'
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)
  if (u.protocol === 'https:') return null
  if (u.protocol === 'http:' && loopback && !production) return null
  return production ? 'The URL must be https:// on a production deployment.' : 'The URL must be https:// (http:// only to this machine).'
}

/** What is wrong with the form, as one sentence, or null. The server checks the same and more. */
export function validateForm(view: ChannelView, channel: Channel, f: ProviderForm, production: boolean): string | null {
  const option = view.providers.find((p) => p.id === f.provider)
  if (!option) return 'Choose a provider.'
  if (!option.allowed) return 'The server log provider is refused on a production deployment.'
  if (channel === 'email') {
    const from = f.from_email.trim()
    if (!EMAIL.test(from) || (!from.split('@')[1]?.includes('.') && from.split('@')[1] !== 'localhost')) return 'Enter a valid sender address.'
    if (/[<>"]/.test(f.from_name)) return 'The sender name cannot contain <, > or ".'
  }
  switch (f.provider) {
    case 'smtp': {
      if (!f.smtp_host.trim()) return "Enter the SMTP server's host name."
      if (f.smtp_port.trim()) {
        const port = Number(f.smtp_port.trim())
        if (!Number.isInteger(port) || port < 1 || port > 65535) return 'The port is 1 to 65535.'
      }
      break
    }
    case 'webhook': {
      const why = checkWebhook(f.webhook_url, production)
      if (why) return why
      break
    }
    case 'twilio': {
      const sid = f.twilio_account_sid.trim()
      if (!sid.startsWith('AC') || !HEX32.test(sid.slice(2))) return 'The account SID is AC followed by 32 hexadecimal characters.'
      if (f.twilio_sender === 'from' && !E164.test(f.twilio_from.trim())) return 'The sender number is in E.164 form, such as +14155550100.'
      if (f.twilio_sender === 'service') {
        const mg = f.twilio_messaging_service_sid.trim()
        if (!mg.startsWith('MG') || !HEX32.test(mg.slice(2))) return 'The messaging service SID is MG followed by 32 hexadecimal characters.'
      }
      break
    }
    case 'message_central':
      if (!f.message_central_customer_id.trim()) return 'Enter the Message Central customer id.'
      if (!/^[1-9]\d{0,2}$/.test(f.message_central_country.trim())) return "The account's country calling code is 1 to 3 digits, such as 44."
      break
    default:
      break
  }
  for (const field of secretFields(view, channel, f)) {
    const value = f.secrets[field.spec.name] ?? ''
    if (field.required && !value) return `Enter the ${field.spec.label.toLowerCase()}.`
    if (field.spec.name === 'webhook_secret' && value && value.trim().length < 32) return 'The signing secret is at least 32 characters.'
  }
  return null
}

/** The body of `PUT /admin/messaging/:channel`: only the secrets typed are sent. */
export function saveRequest(channel: Channel, f: ProviderForm): SaveBody {
  const secrets = Object.fromEntries(Object.entries(f.secrets).filter(([, v]) => v.length > 0))
  return {
    provider: f.provider,
    settings: settingsOf(channel, f),
    ...(Object.keys(secrets).length ? { secrets } : {}),
  }
}

/** The form after a save: every secret typed is gone from the page. */
export function clearedSecrets(f: ProviderForm): ProviderForm {
  return { ...f, secrets: {} }
}

/** What the test field accepts, or why not. */
export function testTargetProblem(channel: Channel, to: string): string | null {
  const v = to.trim()
  if (channel === 'email') return EMAIL.test(v) ? null : 'Enter an email address.'
  return E164.test(v) ? null : 'Enter a number in E.164 form, such as +14155550100.'
}

/** The page's notice after a test send. */
export function testOutcome(channel: Channel, to: string, answer: TestAnswer): { tone: 'positive' | 'error'; text: string } {
  const what = channel === 'email' ? 'Test email' : 'Test SMS'
  if (answer.ok) return { tone: 'positive', text: `${what} handed to ${providerLabel(answer.provider as Provider)} for ${to.trim()}.` }
  return { tone: 'error', text: `${what} not delivered: ${answer.error ?? answer.error_class ?? 'no answer'}.` }
}
