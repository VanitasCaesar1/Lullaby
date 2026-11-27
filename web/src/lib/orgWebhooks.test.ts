import { describe, expect, it } from 'vitest'
import {
  createRequest, deliveryTone, editBlock, eventNames, isSuspended, ORG_WEBHOOK_PURPOSE, secretFromCreated, suspensionNote,
  toggleEvent, updateRequest, urlProblem, webhookBlock, type AllowedEvent, type CreatedOrgWebhook, type OrgWebhook,
} from './orgWebhooks'
import { FACTOR_ONLY } from './stepUpPurposes'

const allowed: AllowedEvent[] = [
  { event: 'Organization.Membership.Updated', description: 'A member changed.' },
  { event: 'Security.Alert', description: 'A security event.' },
]

const hook = (over: Partial<OrgWebhook> = {}): OrgWebhook => ({
  id: 'h1', organization_id: 'o1', url: 'https://hooks.example.com/in', events: ['Security.Alert'], include_pii: false, enabled: true,
  description: null, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z', suspended_at: null, suspended_by: null, ...over,
})

const form = (over = {}) => ({ url: 'https://hooks.example.com/in', description: '', events: ['Security.Alert'], include_pii: false, enabled: true, ...over })

describe('the step-up purpose', () => {
  it('is anchored, so the dialog never offers a code to a phone or inbox', () => {
    expect(ORG_WEBHOOK_PURPOSE).toBe('org_webhook_change')
    expect(FACTOR_ONLY.has(ORG_WEBHOOK_PURPOSE)).toBe(true)
  })
})

describe('who may change webhooks', () => {
  it('a seat may, a platform administrator reads, anyone else is told whose job it is', () => {
    expect(webhookBlock('seat')).toBeNull()
    expect(webhookBlock('platform')).toMatch(/platform administrator can suspend, lift and delete/)
    expect(webhookBlock('none')).toMatch(/Owner or Admin who holds a seat/)
  })
})

describe('urlProblem', () => {
  it('wants https and a public host', () => {
    expect(urlProblem('https://hooks.example.com/in')).toBeNull()
    expect(urlProblem('')).toMatch(/Enter/)
    expect(urlProblem('hooks.example.com')).toMatch(/isn't a valid/)
    expect(urlProblem('http://hooks.example.com')).toMatch(/https/)
    expect(urlProblem('https://user:pw@hooks.example.com')).toMatch(/login/)
    for (const host of ['localhost', '127.0.0.1', '10.1.2.3', '192.168.0.4', '172.16.0.1', '169.254.169.254']) {
      expect(urlProblem(`https://${host}/x`), host).toMatch(/public/)
    }
  })
})

describe('createRequest', () => {
  it('sends the chosen events from the allow-list, trimmed', () => {
    const r = createRequest(form({ url: ' https://hooks.example.com/in ', description: ' Billing ', events: ['Security.Alert', 'User.Created'] }), allowed, false)
    expect(r).toEqual({ ok: true, body: { url: 'https://hooks.example.com/in', events: ['Security.Alert'], include_pii: false, enabled: true, description: 'Billing' } })
  })
  it('refuses no event, a bad address and personal data from anyone but the primary owner', () => {
    expect(createRequest(form({ events: [] }), allowed, true)).toEqual({ ok: false, error: 'Choose at least one event.' })
    expect(createRequest(form({ events: ['User.Created'] }), allowed, true).ok).toBe(false)
    expect(createRequest(form({ url: 'http://x.example.com' }), allowed, true).ok).toBe(false)
    expect(createRequest(form({ include_pii: true }), allowed, false)).toEqual({ ok: false, error: 'Only the primary owner can send personal data.' })
    expect(createRequest(form({ include_pii: true }), allowed, true).ok).toBe(true)
  })
})

describe('updateRequest', () => {
  it('sends only what changed, and nothing changed is not a request', () => {
    expect(updateRequest(hook(), form(), allowed, false)).toEqual({ ok: false, error: 'Nothing changed.' })
    expect(updateRequest(hook(), form({ enabled: false, description: 'x' }), allowed, false)).toEqual({ ok: true, body: { enabled: false, description: 'x' } })
    expect(updateRequest(hook(), form({ events: ['Security.Alert', 'Organization.Membership.Updated'] }), allowed, false)).toMatchObject({ ok: true, body: { events: ['Security.Alert', 'Organization.Membership.Updated'] } })
  })
  it('keeps the primary owner rules: personal data, its address and switching it back on', () => {
    const pii = hook({ include_pii: true })
    expect(editBlock(pii, false)).toMatch(/primary owner/)
    expect(editBlock(pii, true)).toBeNull()
    expect(editBlock(hook(), false)).toBeNull()
    expect(updateRequest(hook(), form({ include_pii: true }), allowed, false).ok).toBe(false)
    expect(updateRequest(pii, form({ include_pii: true, url: 'https://moved.example.com' }), allowed, false)).toMatchObject({ ok: false })
    expect(updateRequest(hook({ include_pii: true, enabled: false }), form({ include_pii: true, enabled: true }), allowed, false)).toMatchObject({ ok: false })
    expect(updateRequest(pii, form({ include_pii: true, url: 'https://moved.example.com' }), allowed, true)).toMatchObject({ ok: true, body: { url: 'https://moved.example.com' } })
    // An admin may still turn personal data off.
    expect(updateRequest(pii, form({ include_pii: false }), allowed, false)).toEqual({ ok: true, body: { include_pii: false } })
  })
  it('refuses a bad new address before a proof is spent', () => {
    expect(updateRequest(hook(), form({ url: 'http://x.example.com' }), allowed, true).ok).toBe(false)
  })
})

describe('suspension', () => {
  it('reads differently when the worker made it', () => {
    expect(isSuspended(hook())).toBe(false)
    expect(suspensionNote(hook())).toBeNull()
    const system = hook({ suspended_at: '2026-11-02T00:00:00Z', suspended_by: 'system' })
    expect(isSuspended(system)).toBe(true)
    expect(suspensionNote(system)).toMatch(/50 failed deliveries in a row/)
    expect(suspensionNote(hook({ suspended_at: '2026-11-02T00:00:00Z', suspended_by: 'a-user-id' }))).toMatch(/by a platform administrator/)
  })
})

describe('the one-time secret', () => {
  it('is split from the row, which never holds it', () => {
    const created: CreatedOrgWebhook = { ...hook(), secret: 'whsec_abc' }
    const split = secretFromCreated(created)
    expect(split.secret.value).toBe('whsec_abc')
    expect(JSON.stringify(split.row)).not.toContain('whsec_abc')
  })
})

describe('small helpers', () => {
  it('toggles events and names the allow-list', () => {
    expect(toggleEvent([], 'a')).toEqual(['a'])
    expect(toggleEvent(['a', 'b'], 'a')).toEqual(['b'])
    expect(eventNames(allowed)).toEqual(['Organization.Membership.Updated', 'Security.Alert'])
    expect(deliveryTone('delivered')).toBe('positive')
    expect(deliveryTone('failed')).toBe('error')
    expect(deliveryTone('pending')).toBe('warning')
  })
})
