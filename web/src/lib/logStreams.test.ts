import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  CHANGE_PURPOSE, clearedForm, createRequest, DATADOG_SITES, emptyForm, formFromRow, kindLabel, parsePrefixes,
  secretField, secretShownOnce, streamDetail, streamRows, streamTag, updateRequest, validateForm, withoutSecret,
  writeBlock, type LogStreamRow, type StreamForm, type WriteAnswer,
} from './logStreams'

const NOW = new Date('2026-11-01T12:00:00Z')

function row(over: Partial<LogStreamRow> & { id: string }): LogStreamRow {
  return {
    kind: 'datadog', name: 'Datadog EU', endpoint: 'datadoghq.eu', endpoint_has_query: false, settings: {},
    key_prefixes: [], status: 'active', cursor_timestamp: '2026-11-01T11:59:00Z', next_attempt_at: '2026-11-01T12:00:00Z',
    consecutive_failures: 0, last_success_at: '2026-11-01T11:59:30Z', last_error: null, created_by: 'u1',
    created_at: '2026-10-30T00:00:00Z', updated_at: '2026-11-01T11:59:30Z', ...over,
  }
}

const HTTPS_SECRET = 'whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='

describe('the secret is hidden after it is saved', () => {
  it('is in the create answer only for an HTTPS stream, once, and not in the row the page keeps', () => {
    const answer: WriteAnswer = { stream: row({ id: 's1', kind: 'https', name: 'SIEM', endpoint: 'https://siem.example.org/in' }), secret: HTTPS_SECRET }
    const shown = secretShownOnce(answer)
    expect(shown?.value).toBe(HTTPS_SECRET)
    expect(shown?.title).toMatch(/SIEM/)
    const kept = withoutSecret(answer)
    expect(JSON.stringify(kept)).not.toContain('whsec_')
    expect(kept).not.toHaveProperty('secret')
    // A Datadog or Splunk save has nothing to show: the person typed the key, the server never sends it back.
    expect(secretShownOnce({ stream: row({ id: 's2' }) })).toBeNull()
  })

  it('is cleared from the form as soon as the save is sent, and never filled in when a stream is edited', () => {
    const typed: StreamForm = { ...emptyForm(), kind: 'datadog', name: 'dd', endpoint: 'datadoghq.com', secret: 'dd-key-123456' }
    expect(clearedForm(typed).secret).toBe('')
    expect(clearedForm(typed)).toMatchObject({ name: 'dd', endpoint: 'datadoghq.com' })
    const editing = formFromRow(row({ id: 's1' }))
    expect(editing.secret).toBe('')
    expect(JSON.stringify(editing)).not.toMatch(/key/i)
  })

  it('has a field only where the person brings the key, a blank one on edit keeps it, and none for HTTPS', () => {
    expect(secretField('datadog', false)).toMatchObject({ shown: true, label: 'Datadog API key', required: true })
    expect(secretField('splunk_hec', false)).toMatchObject({ shown: true, label: 'HEC token', required: true })
    expect(secretField('datadog', true)).toMatchObject({ shown: true, required: false })
    expect(secretField('datadog', true).placeholder).toMatch(/keep/i)
    const https = secretField('https', false)
    expect(https.shown).toBe(false)
    expect(https.hint).toMatch(/shown once/)
  })

  it('is sent only when typed, and never for an HTTPS stream', () => {
    const dd: StreamForm = { ...emptyForm(), kind: 'datadog', name: ' dd ', endpoint: 'datadoghq.com', secret: 'k-1' }
    expect(createRequest(dd)).toEqual({ kind: 'datadog', name: 'dd', endpoint: 'datadoghq.com', secret: 'k-1' })
    const https: StreamForm = { ...emptyForm(), kind: 'https', name: 's', endpoint: 'https://s.example.org/in', secret: 'ignored' }
    expect(createRequest(https)).toEqual({ kind: 'https', name: 's', endpoint: 'https://s.example.org/in' })
    const original = row({ id: 's1' })
    expect(updateRequest(original, { ...formFromRow(original), name: 'renamed' })).toEqual({ name: 'renamed' })
    expect(updateRequest(original, { ...formFromRow(original), secret: 'new-key' })).toEqual({ secret: 'new-key' })
    expect(updateRequest(original, formFromRow(original))).toEqual({})
    const httpsRow = row({ id: 's2', kind: 'https', endpoint: 'https://s.example.org/in' })
    expect(updateRequest(httpsRow, { ...formFromRow(httpsRow), secret: 'typed', rotate: true })).toEqual({ rotate_secret: true })
  })

  it('is never rendered by the page from a list row, and the page asks for the change proof', () => {
    const page = readFileSync(new URL('../pages/dashboard/LogStreams.tsx', import.meta.url), 'utf8')
    expect(page).toContain('stepUp={CHANGE_PURPOSE}')
    expect(CHANGE_PURPOSE).toBe('console_log_stream_change')
    expect(page).toContain('type="password"')
    expect(page).toContain('autoComplete="off"')
    expect(page).toContain('I have copied it')
    expect(page).not.toMatch(/stream\.secret|row\.secret/)
  })
})

describe('a failing stream renders as failing', () => {
  it('tags each status', () => {
    expect(streamTag('active')).toEqual({ label: 'Sending', tone: 'positive' })
    expect(streamTag('failing')).toEqual({ label: 'Failing', tone: 'error' })
    expect(streamTag('disabled')).toEqual({ label: 'Off', tone: 'neutral' })
  })

  it('says why, how many times and when it tries next', () => {
    const failing = row({
      id: 's1', status: 'failing', consecutive_failures: 7, last_error: 'HTTP 503', last_success_at: '2026-11-01T10:00:00Z',
      next_attempt_at: '2026-11-01T12:04:00Z',
    })
    const detail = streamDetail(failing, NOW)
    expect(detail).toContain('HTTP 503')
    expect(detail).toContain('7 tries in a row')
    expect(detail).toContain('next try in 4 min')
    // Soon, and overdue.
    expect(streamDetail({ ...failing, next_attempt_at: '2026-11-01T12:00:20Z' }, NOW)).toContain('next try in under a minute')
    expect(streamDetail({ ...failing, next_attempt_at: '2026-11-01T11:59:00Z' }, NOW)).toContain('next try now')
    // No reason on record yet.
    expect(streamDetail({ ...failing, last_error: null }, NOW)).toContain('no answer')
  })

  it('shows a healthy stream by its last send, an idle one as nothing sent, and a disabled one as off', () => {
    expect(streamDetail(row({ id: 'a' }), NOW)).toMatch(/^Last sent /)
    expect(streamDetail(row({ id: 'b', last_success_at: null }), NOW)).toMatch(/Nothing sent yet/)
    expect(streamDetail(row({ id: 'c', status: 'disabled' }), NOW)).toMatch(/Off/)
  })

  it('lists rows with kind, tag and where they send, in the server order', () => {
    const rows = streamRows([
      row({ id: 'a', status: 'failing', consecutive_failures: 5, last_error: 'timed out' }),
      row({ id: 'b', kind: 'splunk_hec', name: 'Splunk', endpoint: 'https://splunk.example.org:8088/p', endpoint_has_query: true, settings: { index: 'audit' } }),
      row({ id: 'c', kind: 'https', name: 'SIEM', endpoint: 'https://siem.example.org/in', status: 'disabled' }),
    ], NOW)
    expect(rows.map((r) => r.id)).toEqual(['a', 'b', 'c'])
    expect(rows.map((r) => r.tag.label)).toEqual(['Failing', 'Sending', 'Off'])
    expect(rows[0].kindLabel).toBe('Datadog')
    expect(rows[1].destination).toBe('https://splunk.example.org:8088/p')
    expect(rows[1].note).toMatch(/query/i)
    expect(rows[1].extra).toContain('index audit')
    expect(kindLabel('splunk_hec')).toBe('Splunk HEC')
    expect(kindLabel('https')).toBe('HTTPS')
  })
})

describe('the form', () => {
  const ok: StreamForm = { ...emptyForm(), kind: 'datadog', name: 'dd', endpoint: 'datadoghq.com', secret: 'k' }

  it('accepts the Datadog sites and nothing else', () => {
    for (const site of DATADOG_SITES) expect(validateForm({ ...ok, endpoint: site }, false)).toBeNull()
    for (const site of ['evil.example', 'https://http-intake.logs.datadoghq.com', '']) {
      expect(validateForm({ ...ok, endpoint: site }, false)).toMatch(/site/i)
    }
  })

  it('wants https URLs for the others, before a proof is spent', () => {
    const https: StreamForm = { ...emptyForm(), kind: 'https', name: 's', endpoint: 'https://s.example.org/in' }
    expect(validateForm(https, false)).toBeNull()
    for (const endpoint of ['http://s.example.org/in', 'ftp://s.example.org', 'not a url', 'https://user:pw@s.example.org/', '']) {
      expect(validateForm({ ...https, endpoint }, false)).toMatch(/https/i)
    }
  })

  it('wants a name, a key for Datadog and Splunk on create (not on edit), and clean Splunk settings', () => {
    expect(validateForm({ ...ok, name: '  ' }, false)).toMatch(/name/i)
    expect(validateForm({ ...ok, name: 'n'.repeat(101) }, false)).toMatch(/name/i)
    expect(validateForm({ ...ok, secret: '' }, false)).toMatch(/key/i)
    expect(validateForm({ ...ok, secret: '' }, true)).toBeNull()
    const splunk: StreamForm = { ...emptyForm(), kind: 'splunk_hec', name: 'sp', endpoint: 'https://s.example.org:8088', secret: 't', index: 'audit', sourcetype: 'lullaby:audit' }
    expect(validateForm(splunk, false)).toBeNull()
    expect(validateForm({ ...splunk, index: 'a b' }, false)).toMatch(/index/i)
    expect(validateForm({ ...splunk, sourcetype: 'x'.repeat(101) }, false)).toMatch(/sourcetype/i)
    expect(createRequest(splunk)).toMatchObject({ settings: { index: 'audit', sourcetype: 'lullaby:audit' } })
    expect(createRequest({ ...splunk, index: '', sourcetype: '' })).not.toHaveProperty('settings')
  })

  it('reads key prefixes as dotted names and refuses anything else', () => {
    expect(parsePrefixes('User., Organization.Sso  SigningKey')).toEqual({ ok: true, prefixes: ['User.', 'Organization.Sso', 'SigningKey'] })
    expect(parsePrefixes('')).toEqual({ ok: true, prefixes: [] })
    expect(parsePrefixes('user.%')).toMatchObject({ ok: false })
    expect(parsePrefixes(Array.from({ length: 21 }, (_, i) => `Key${i}`).join(' '))).toMatchObject({ ok: false })
    expect(validateForm({ ...ok, prefixes: 'user.%' }, false)).toMatch(/prefix/i)
    expect(createRequest({ ...ok, prefixes: 'User. Session' })).toMatchObject({ key_prefixes: ['User.', 'Session'] })
  })
})

describe('a new endpoint on edit', () => {
  const dd: StreamForm = { ...emptyForm(), kind: 'datadog', name: 'dd', endpoint: 'datadoghq.eu', secret: '' }
  const splunk: StreamForm = { ...emptyForm(), kind: 'splunk_hec', name: 'sp', endpoint: 'https://new.example.org:8088', secret: '' }
  const https: StreamForm = { ...emptyForm(), kind: 'https', name: 's', endpoint: 'https://new.example.org/in' }

  it('asks for the key again, because the server never sends a saved key to a new address', () => {
    expect(validateForm(dd, true, 'datadoghq.com')).toMatch(/key/i)
    expect(validateForm({ ...dd, secret: 'k' }, true, 'datadoghq.com')).toBeNull()
    expect(validateForm(splunk, true, 'https://old.example.org:8088')).toMatch(/token/i)
    expect(validateForm({ ...splunk, secret: 't' }, true, 'https://old.example.org:8088')).toBeNull()
  })

  it('asks an HTTPS stream for a new signing key', () => {
    expect(validateForm(https, true, 'https://old.example.org/in')).toMatch(/signing key/i)
    expect(validateForm({ ...https, rotate: true }, true, 'https://old.example.org/in')).toBeNull()
  })

  it('keeps the saved key when the endpoint is unchanged', () => {
    expect(validateForm(dd, true, 'datadoghq.eu')).toBeNull()
    expect(validateForm(splunk, true, 'https://new.example.org:8088')).toBeNull()
    expect(validateForm(https, true, '  https://new.example.org/in')).toBeNull()
  })
})

describe('who may change a stream', () => {
  it('lets an Owner change and holds everyone else back, with the reason', () => {
    expect(writeBlock(true)).toBeNull()
    expect(writeBlock(false)).toMatch(/Owner/)
  })
})
