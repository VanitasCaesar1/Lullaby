import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  appRequest, CREDENTIAL_EXPIRY, CREDENTIAL_PURPOSE, createBlock, KEY_EXPIRY, keyRequest, markKeyRevoked, scopeOptions,
  secretFromCredential, secretFromKey, splitApps, splitKeys, standing, toggleScope, validateScopes,
  type ApiKeyRow, type CreatedApiKey, type CreatedCredential, type DeveloperScope, type MachineAppRow,
} from './developerCredentials'

const registry: DeveloperScope[] = [
  { name: 'org:members:read', description: 'Read the organization\'s members', retired_at: null },
  { name: 'events:read', description: 'Read the organization\'s event feed', retired_at: null },
  { name: 'billing:read', description: 'Retired one', retired_at: '2026-10-01T00:00:00Z' },
]

function key(over: Partial<ApiKeyRow> & { id: string }): ApiKeyRow {
  return {
    display: `lsk_dev_${over.id.slice(0, 6)}…abcd`, name: 'ci', scopes: ['events:read'], status: 'active',
    created_by: 'u1', created_at: '2026-10-30T00:00:00Z', expires_at: '2027-01-28T00:00:00Z', last_used_at: null,
    revoked_at: null, revoked_by: null, ...over,
  }
}

const SECRET = 'lsk_dev_AAAAAAAAAAAAAAAAAAAAAA.SECRETSECRETSECRETSECRETSECRETSECRETSECRET123'

describe('the one-time secret', () => {
  it('is shown from the create answer and is not part of any row the page keeps', () => {
    const created: CreatedApiKey = { key: SECRET, api_key: key({ id: 'AAAAAAAAAAAAAAAAAAAAAA' }) }
    const { secret, row } = secretFromKey(created)
    expect(secret.value).toBe(SECRET)
    expect(secret.kind).toBe('api_key')
    expect(secret.title).toMatch(/API key/)
    // The row the list keeps holds the display (id and last 4) and never the secret.
    expect(JSON.stringify(row)).not.toContain('SECRETSECRET')
    expect(JSON.stringify(row)).not.toContain(SECRET)
    expect(row).not.toHaveProperty('key')
    expect(row.display).toMatch(/^lsk_dev_AAAAAA…/)
  })

  it('does the same for a machine credential', () => {
    const app: MachineAppRow = { client_id: 'm2m_0123456789abcdef0123456789abcdef', name: 'feed', scopes: ['events:read'], created_by: 'u1', created_at: '', disabled_at: null, credentials: [] }
    const created: CreatedCredential = {
      secret: 'lsm_dev_BBBBBBBBBBBBBBBBBBBBBB.MACHINESECRETMACHINESECRETMACHINESECRET1234',
      credential: { id: 'BBBBBBBBBBBBBBBBBBBBBB', display: 'lsm_dev_BBBBBB…1234', hint: '1234', status: 'active', created_by: 'u1', created_at: '', expires_at: '2027-11-01T00:00:00Z', last_used_at: null, revoked_at: null },
    }
    const { secret, row } = secretFromCredential(created, app)
    expect(secret.value).toBe(created.secret)
    expect(secret.kind).toBe('machine_secret')
    expect(secret.title).toContain('feed')
    expect(JSON.stringify(row)).not.toContain('MACHINESECRET')
    expect(row).not.toHaveProperty('secret')
  })

  it('lives in one piece of page state that closing the dialog clears, and the list never receives it', () => {
    const page = readFileSync(new URL('../pages/account/OrgDevelopersTab.tsx', import.meta.url), 'utf8')
    // Set once from a create answer, cleared on close.
    expect(page).toMatch(/const \[secret, setSecret\] = useState<OneTimeSecret \| null>\(null\)/)
    expect(page).toContain('setSecret(null)')
    expect(page.match(/= secretFrom(Key|Credential)\(/g)?.length).toBe(2)
    expect(page.match(/setSecret\(split\.secret\)/g)?.length).toBe(2)
    // The lists are set from rows that went through `secretFrom...`, never from the answer itself.
    expect(page).not.toMatch(/setKeys\([^)]*created\.key/)
    expect(page).not.toMatch(/\.secret\b[^;\n]*setApps|setApps[^;\n]*\.secret\b/)
    // The dialog says it is shown once.
    expect(page).toMatch(/only time|only once|never be shown again/i)
  })
})

describe('the live list', () => {
  it('has the active keys only; revoked and expired ones are history', () => {
    const rows = [
      key({ id: 'a1' }),
      key({ id: 'r1', status: 'revoked', revoked_at: '2026-10-31T00:00:00Z' }),
      key({ id: 'e1', status: 'expired' }),
      key({ id: 'a2' }),
    ]
    const { live, past } = splitKeys(rows)
    expect(live.map((k) => k.id)).toEqual(['a1', 'a2'])
    expect(past.map((k) => k.id)).toEqual(['r1', 'e1'])
  })

  it('a key that is revoked leaves the live list and joins the history', () => {
    const before = [key({ id: 'a1' }), key({ id: 'a2' })]
    const after = markKeyRevoked(before, 'a1', 'u9', '2026-11-01T10:00:00Z')
    const { live, past } = splitKeys(after)
    expect(live.map((k) => k.id)).toEqual(['a2'])
    expect(past.map((k) => k.id)).toEqual(['a1'])
    expect(past[0].status).toBe('revoked')
    expect(past[0].revoked_by).toBe('u9')
    // The list it came from is not changed.
    expect(before[0].status).toBe('active')
  })

  it('separates the apps in use from the disabled ones, and counts their live credentials', () => {
    const app = (id: string, disabled: boolean, statuses: string[]): MachineAppRow => ({
      client_id: id, name: id, scopes: ['events:read'], created_by: 'u1', created_at: '', disabled_at: disabled ? '2026-10-31T00:00:00Z' : null,
      credentials: statuses.map((s, i) => ({ id: `${id}-${i}`, display: '', hint: 'abcd', status: s as 'active', created_by: 'u1', created_at: '', expires_at: '', last_used_at: null, revoked_at: null })),
    })
    const { live, disabled } = splitApps([app('m2m_a', false, ['active', 'revoked']), app('m2m_b', true, [])])
    expect(live.map((a) => a.client_id)).toEqual(['m2m_a'])
    expect(disabled.map((a) => a.client_id)).toEqual(['m2m_b'])
  })
})

describe('the scope picker', () => {
  it('lists only registry scopes that are not retired', () => {
    const options = scopeOptions(registry)
    expect(options.map((o) => o.name)).toEqual(['events:read', 'org:members:read'])
    expect(options.every((o) => o.description.length > 0)).toBe(true)
  })

  it('toggles a scope on and off, keeping the order they were picked in', () => {
    expect(toggleScope([], 'events:read')).toEqual(['events:read'])
    expect(toggleScope(['events:read'], 'org:members:read')).toEqual(['events:read', 'org:members:read'])
    expect(toggleScope(['events:read', 'org:members:read'], 'events:read')).toEqual(['org:members:read'])
  })

  it('accepts only picks from the options, one to twenty', () => {
    const options = scopeOptions(registry)
    expect(validateScopes(['events:read'], options)).toBeNull()
    expect(validateScopes([], options)).toMatch(/at least one/i)
    expect(validateScopes(['billing:read'], options)).toMatch(/isn't available/i)
    expect(validateScopes(['events:read', 'billing:write'], options)).toMatch(/isn't available/i)
    const many = Array.from({ length: 21 }, (_, i) => `test:s${i}`)
    expect(validateScopes(many, many.map((name) => ({ name, description: 'x' })))).toMatch(/20/)
  })
})

describe('a create request', () => {
  const options = scopeOptions(registry)

  it('asks for a name and registry scopes, and an expiry within the server\'s bounds', () => {
    expect(keyRequest({ name: '  CI  ', scopes: ['events:read'], days: 90 }, options)).toEqual({
      ok: true, body: { name: 'CI', scopes: ['events:read'], expires_in_days: 90 },
    })
    expect(keyRequest({ name: '', scopes: ['events:read'], days: 90 }, options)).toMatchObject({ ok: false })
    expect(keyRequest({ name: 'x'.repeat(101), scopes: ['events:read'], days: 90 }, options)).toMatchObject({ ok: false })
    expect(keyRequest({ name: 'ci', scopes: [], days: 90 }, options)).toMatchObject({ ok: false })
    expect(keyRequest({ name: 'ci', scopes: ['events:read'], days: 366 }, options)).toMatchObject({ ok: false })
    expect(keyRequest({ name: 'ci', scopes: ['events:read'], days: 0 }, options)).toMatchObject({ ok: false })
    expect(keyRequest({ name: 'ci', scopes: ['events:read'], days: 365 }, options)).toMatchObject({ ok: true })
    expect(appRequest({ name: 'feed', scopes: ['events:read', 'org:members:read'] }, options)).toEqual({
      ok: true, body: { name: 'feed', scopes: ['events:read', 'org:members:read'] },
    })
    expect(appRequest({ name: 'feed', scopes: ['billing:write'] }, options)).toMatchObject({ ok: false })
  })

  it('keeps the server\'s expiry rules: keys up to 365 days (90 by default), credentials up to 730 (365)', () => {
    expect(KEY_EXPIRY).toMatchObject({ max: 365, default: 90 })
    expect(CREDENTIAL_EXPIRY).toMatchObject({ max: 730, default: 365 })
    expect(KEY_EXPIRY.options).toContain(KEY_EXPIRY.default)
    expect(CREDENTIAL_EXPIRY.options).toContain(CREDENTIAL_EXPIRY.default)
    expect(Math.max(...KEY_EXPIRY.options)).toBeLessThanOrEqual(KEY_EXPIRY.max)
    expect(Math.max(...CREDENTIAL_EXPIRY.options)).toBeLessThanOrEqual(CREDENTIAL_EXPIRY.max)
  })

  it('asks for a step-up proof of its own purpose, in the page', () => {
    expect(CREDENTIAL_PURPOSE).toBe('org_credential_create')
    const page = readFileSync(new URL('../pages/account/OrgDevelopersTab.tsx', import.meta.url), 'utf8')
    expect(page).toContain('stepUp={CREDENTIAL_PURPOSE}')
    // Revoking and disabling need no proof: the confirm dialogs for them name none.
    expect(page.match(/stepUp=/g)?.length).toBe(3)
  })
})

describe('who sees what', () => {
  it('a seat holder creates, a platform admin only reads and revokes, anyone else sees no tab', () => {
    expect(standing(['org:members:write', 'org:credentials:write'], false)).toBe('seat')
    expect(standing(['org:credentials:write'], true)).toBe('seat')
    expect(standing(['org:members:write'], true)).toBe('platform')
    expect(standing(['org:members:write'], false)).toBe('none')
    expect(createBlock('seat')).toBeNull()
    expect(createBlock('platform')).toMatch(/seat/i)
    expect(createBlock('none')).not.toBeNull()
  })

  it('the Developers tab and the scope registry page are wired in', () => {
    const settings = readFileSync(new URL('../pages/account/OrganizationSettings.tsx', import.meta.url), 'utf8')
    expect(settings).toContain('OrgDevelopersTab')
    expect(settings).toContain('value="developers"')
    const app = readFileSync(new URL('../App.tsx', import.meta.url), 'utf8')
    expect(app).toContain("'/dashboard/developer-scopes'")
    const sidebar = readFileSync(new URL('../components/Sidebar.tsx', import.meta.url), 'utf8')
    expect(sidebar).toContain('/dashboard/developer-scopes')
    // An auto-join role may not carry the credentials scope (the server refuses it as well).
    const autojoin = readFileSync(new URL('../pages/account/OrgAutoJoinTab.tsx', import.meta.url), 'utf8')
    expect(autojoin).toContain("'org:credentials:write'")
  })
})
