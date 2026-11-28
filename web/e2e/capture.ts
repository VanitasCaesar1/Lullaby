/**
 * The capture server: where Lullaby's signed-webhook email and SMS providers deliver in the suite.
 *
 * It lives in the global-setup process and keeps every message per recipient. Workers are other processes, so they
 * read it over HTTP (`GET /messages`), through `Mailbox`. Each request is checked as Standard Webhooks says
 * (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64 hmac_sha256(secret, "{id}.{timestamp}.{body}")>`)
 * and a bad signature or a stale timestamp is refused, so a mistake in the signing shows up as a missing message.
 */
import { createHmac, timingSafeEqual } from 'node:crypto'
import http from 'node:http'
import { APP_PORT, CAPTURE_ORIGIN, CAPTURE_PORT, CAPTURE_SECRET } from './env'

export interface CapturedMessage {
  /** `email` or `sms`. */
  type: 'email' | 'sms'
  /** The email's kind (`email_code`, `magic_link`, `step_up_code`, ...); the SMS purpose for a text. */
  kind: string
  /** The recipient, lower-cased. */
  to: string
  subject?: string
  text: string
  html?: string
  /** SMS only: the code. */
  code?: string
  receivedAt: number
}

const MAX_SKEW_SECS = 300

/** The `webhook-signature` value for a body, as Lullaby sends it (the secret is used as its raw bytes). */
export function sign(secret: string, id: string, timestamp: string, body: string): string {
  return `v1,${createHmac('sha256', secret).update(`${id}.${timestamp}.${body}`).digest('base64')}`
}

export function verifySignature(secret: string, headers: http.IncomingHttpHeaders, body: string, now = Date.now()): boolean {
  const id = String(headers['webhook-id'] ?? '')
  const timestamp = String(headers['webhook-timestamp'] ?? '')
  const header = String(headers['webhook-signature'] ?? '')
  if (!id || !timestamp || !header) return false
  if (Math.abs(now / 1000 - Number(timestamp)) > MAX_SKEW_SECS) return false
  const expected = Buffer.from(sign(secret, id, timestamp, body).slice(3), 'base64')
  return header.split(/\s+/).some((entry) => {
    if (!entry.startsWith('v1,')) return false
    const got = Buffer.from(entry.slice(3), 'base64')
    return got.length === expected.length && timingSafeEqual(got, expected)
  })
}

export async function startCaptureServer(): Promise<{ stop: () => Promise<void> }> {
  const messages: CapturedMessage[] = []
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', CAPTURE_ORIGIN)
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (req.method === 'GET' && url.pathname === '/messages') {
      const to = url.searchParams.get('to')?.toLowerCase()
      send(200, messages.filter((m) => !to || m.to === to))
      return
    }
    if (req.method === 'GET' && url.pathname === '/health') return send(200, { ok: true })
    if (req.method === 'POST' && (url.pathname === '/email' || url.pathname === '/sms')) {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        if (!verifySignature(CAPTURE_SECRET, req.headers, body)) return send(401, { error: 'bad_signature' })
        try {
          const m = JSON.parse(body) as Record<string, unknown>
          const type = url.pathname === '/sms' ? 'sms' : 'email'
          messages.push({
            type,
            kind: String(type === 'sms' ? m.purpose ?? '' : m.kind ?? ''),
            to: String(m.to ?? '').toLowerCase(),
            subject: typeof m.subject === 'string' ? m.subject : undefined,
            text: String(type === 'sms' ? m.body ?? '' : m.text ?? ''),
            html: typeof m.html === 'string' ? m.html : undefined,
            code: typeof m.code === 'string' ? m.code : undefined,
            receivedAt: Date.now(),
          })
          send(200, { ok: true })
        } catch {
          send(400, { error: 'bad_body' })
        }
      })
      return
    }
    send(404, { error: 'not_found' })
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(CAPTURE_PORT, '127.0.0.1', resolve)
  })
  return { stop: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections() }) }
}

/** A reader of the capture server, for a worker. `since` skips what an earlier step of the same test already used. */
export class Mailbox {
  constructor(private readonly origin = CAPTURE_ORIGIN) {}

  async all(to: string): Promise<CapturedMessage[]> {
    const res = await fetch(`${this.origin}/messages?to=${encodeURIComponent(to.toLowerCase())}`)
    if (!res.ok) throw new Error(`capture server answered ${res.status}`)
    return (await res.json()) as CapturedMessage[]
  }

  /** The newest message to `to` that `match` accepts and that arrived after `since`; polls until `timeoutMs`. */
  async wait(
    to: string,
    match: (m: CapturedMessage) => boolean,
    { since = 0, timeoutMs = 15_000 }: { since?: number; timeoutMs?: number } = {},
  ): Promise<CapturedMessage> {
    const deadline = Date.now() + timeoutMs
    for (;;) {
      const found = (await this.all(to)).filter((m) => m.receivedAt >= since && match(m)).pop()
      if (found) return found
      if (Date.now() > deadline) throw new Error(`no message to ${to} within ${timeoutMs} ms`)
      await new Promise((r) => setTimeout(r, 150))
    }
  }

  /** The six-digit code of the next email (of `kind`, when given) to `to`. */
  async emailCode(to: string, since = 0, kind?: string): Promise<string> {
    const m = await this.wait(to, (x) => x.type === 'email' && (!kind || x.kind === kind), { since })
    return codeIn(m.text)
  }

  /** The code of the next text to `to`. */
  async smsCode(to: string, since = 0): Promise<string> {
    const m = await this.wait(to, (x) => x.type === 'sms', { since })
    return m.code || codeIn(m.text)
  }

  /** The link of the next email to `to` whose link path starts with `pathPrefix` (`/magic/`, `/invite/`, ...). */
  async link(to: string, pathPrefix: string, since = 0): Promise<string> {
    const m = await this.wait(to, (x) => x.type === 'email' && linkIn(x.text, pathPrefix) !== null, { since })
    return linkIn(m.text, pathPrefix) as string
  }
}

export function codeIn(text: string): string {
  const m = text.match(/\b(\d{6})\b/)
  if (!m) throw new Error(`no six-digit code in: ${text.slice(0, 200)}`)
  return m[1]
}

export function linkIn(text: string, pathPrefix: string): string | null {
  for (const m of text.matchAll(/https?:\/\/[^\s"'<>)]+/g)) {
    try {
      if (new URL(m[0]).pathname.startsWith(pathPrefix)) return m[0]
    } catch { /* not a URL */ }
  }
  return null
}

/**
 * The app the suite signs in for: a real listener at the OAuth client's redirect address. A browser does not let a test
 * answer a server-side redirect to another origin (WebKit skips route handlers on redirects), so the app's callback is
 * served for real. The page it serves is empty; a test reads the URL it landed on.
 */
export async function startAppServer(): Promise<{ stop: () => Promise<void> }> {
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<!doctype html><title>The app</title><p>The app</p>')
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(APP_PORT, '127.0.0.1', resolve)
  })
  return { stop: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections() }) }
}
