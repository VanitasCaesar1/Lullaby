import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  docFromRows, newRow, previewBody, problems, rowsFromResponse, SOURCES, templateErrorText, TEMPLATE_PURPOSE,
  type ClaimRow, type TemplateLimits, type TemplateResponse,
} from './jwtTemplate'

const limits: TemplateLimits = {
  max_claims: 16, max_document_bytes: 4096, max_literal_chars: 128, max_resolved_bytes: 256, max_custom_bytes: 1024,
}

function row(over: Partial<ClaimRow>): ClaimRow {
  return { ...newRow(), name: 'plan', mode: 'from', source: 'org.public_metadata', path: 'plan', ...over }
}

describe('the template as rows', () => {
  const response: TemplateResponse = {
    client_id: 'app', version: 3, updated_by: null, updated_at: null, limits,
    template: { claims: {
      specialty: { from: 'user.public_metadata.specialty', default: 'general' },
      plan: { from: 'org.public_metadata.plan' },
      role: { from: 'membership.role' },
      tier: { literal: 'gold' },
      level: { literal: 3 },
      beta: { literal: false },
    } },
  }

  it('reads what the server stores into rows and writes the same document back', () => {
    const rows = rowsFromResponse(response)
    expect(rows.map((r) => r.name)).toEqual(['specialty', 'plan', 'role', 'tier', 'level', 'beta'])
    expect(rows[0]).toMatchObject({ mode: 'from', source: 'user.public_metadata', path: 'specialty', defaultText: 'general', defaultType: 'text' })
    expect(rows[2]).toMatchObject({ mode: 'from', source: 'membership.role', path: '' })
    expect(rows[4]).toMatchObject({ mode: 'literal', literalType: 'number', literal: '3' })
    expect(rows[5]).toMatchObject({ mode: 'literal', literalType: 'boolean', literal: 'false' })
    expect(docFromRows(rows)).toEqual({ claims: response.template!.claims })
  })

  it('has no rows for an application with no template', () => {
    expect(rowsFromResponse({ ...response, version: 0, template: null })).toEqual([])
  })

  it('offers only the closed sources, and none can name private metadata, email, phone or name', () => {
    expect(SOURCES.map((s) => s.kind)).toEqual([
      'user.public_metadata', 'org.public_metadata', 'org.id', 'org.slug', 'org.kind', 'membership.role', 'membership.roles',
    ])
    expect(JSON.stringify(SOURCES)).not.toMatch(/private|email|phone|name"/i)
    expect(SOURCES.filter((s) => s.hasPath).map((s) => s.kind)).toEqual(['user.public_metadata', 'org.public_metadata'])
  })

  it('writes a number or a boolean as one, an empty default as no default, and trims', () => {
    const doc = docFromRows([
      row({ name: ' n ', mode: 'literal', literalType: 'number', literal: ' 2.5 ' }),
      row({ name: 'b', mode: 'literal', literalType: 'boolean', literal: 'true' }),
      row({ name: 'd', source: 'user.public_metadata', path: ' a.b ', defaultText: '' }),
    ])
    expect(doc).toEqual({ claims: {
      n: { literal: 2.5 }, b: { literal: true }, d: { from: 'user.public_metadata.a.b' },
    } })
  })
})

describe('checking the form before a proof is spent', () => {
  const ok = (rows: ClaimRow[]) => problems(rows, limits)

  it('accepts a valid template and an empty one', () => {
    expect(ok([row({})])).toEqual([])
    expect(ok([])).toEqual([])
  })

  it('refuses names outside ^[a-z][a-z0-9_]{0,31}$, repeated names and more than 16 claims', () => {
    for (const bad of ['', 'Tier', '1x', 'a-b', 'a b', 'a'.repeat(33)]) {
      expect(ok([row({ name: bad })])[0]?.message, bad).toMatch(/name/i)
    }
    expect(ok([row({ name: 'a'.repeat(32) })])).toEqual([])
    expect(ok([row({ name: 'x' }), row({ name: 'x' })])[0].message).toMatch(/twice|already/i)
    const many = Array.from({ length: 17 }, (_, i) => row({ name: `c${i}` }))
    expect(ok(many.slice(0, 16))).toEqual([])
    expect(ok(many)[0].message).toMatch(/16/)
  })

  it('refuses a metadata path of more than 4 segments or with other characters', () => {
    for (const bad of ['a.b.c.d.e', 'a..b', 'a b', 'a/b', 'x'.repeat(33), '.a']) {
      expect(ok([row({ path: bad })])[0]?.message, bad).toMatch(/path/i)
    }
    expect(ok([row({ path: 'a-b_C.d9' })])).toEqual([])
    // A metadata source without a path reads the whole object; a source without a path field ignores any.
    expect(ok([row({ path: '' })])).toEqual([])
    expect(ok([row({ source: 'org.id', path: 'ignored ??' })])).toEqual([])
  })

  it('refuses a literal or default that is too long or not the type chosen', () => {
    expect(ok([row({ mode: 'literal', literalType: 'text', literal: 'x'.repeat(128) })])).toEqual([])
    expect(ok([row({ mode: 'literal', literalType: 'text', literal: 'x'.repeat(129) })])[0].message).toMatch(/128/)
    expect(ok([row({ mode: 'literal', literalType: 'number', literal: 'abc' })])[0].message).toMatch(/number/i)
    expect(ok([row({ mode: 'literal', literalType: 'number', literal: 'Infinity' })])[0].message).toMatch(/number/i)
    expect(ok([row({ mode: 'literal', literalType: 'boolean', literal: 'maybe' })])[0].message).toMatch(/true or false/i)
    expect(ok([row({ defaultText: 'x'.repeat(129), defaultType: 'text' })])[0].message).toMatch(/128/)
    expect(ok([row({ defaultText: 'oops', defaultType: 'number' })])[0].message).toMatch(/number/i)
  })

  it('names the row each problem belongs to', () => {
    const a = row({ name: 'good' })
    const b = row({ name: 'Bad' })
    const found = ok([a, b])
    expect(found).toHaveLength(1)
    expect(found[0].row).toBe(b.key)
  })
})

describe('what the server says back', () => {
  it('turns a template_invalid, too-large and version answer into text', () => {
    expect(templateErrorText({ error: 'template_invalid', field: 'claims.leak.from', reason: 'unknown_source' }))
      .toMatch(/leak/)
    expect(templateErrorText({ error: 'template_invalid', field: 'claims', reason: 'too_many_claims' })).toMatch(/16/)
    expect(templateErrorText({ error: 'template_too_large' })).toMatch(/4 KiB/)
    expect(templateErrorText({ error: 'template_version_mismatch', current_version: 4 })).toMatch(/changed/i)
    expect(templateErrorText({ error: 'something_else' })).toBeUndefined()
    expect(templateErrorText(undefined)).toBeUndefined()
  })

  it('never echoes a value from the body', () => {
    expect(templateErrorText({ error: 'template_invalid', field: 'claims.x', reason: 'invalid_value', secret: 'hunter2' }))
      .not.toContain('hunter2')
  })
})

describe('the preview request', () => {
  it('sends the draft, the person and the organization only when given', () => {
    const rows = [row({})]
    const person = '11111111-1111-1111-1111-111111111111'
    expect(previewBody(rows, person, '')).toEqual({ user_id: person, claims: docFromRows(rows).claims })
    const org = '22222222-2222-2222-2222-222222222222'
    expect(previewBody(rows, ` ${person} `, org)).toEqual({ user_id: person, org_id: org, claims: docFromRows(rows).claims })
  })
})

describe('the page', () => {
  it('saves and deletes with a console_client_change proof and the editor is on the Applications page', () => {
    expect(TEMPLATE_PURPOSE).toBe('console_client_change')
    const editor = readFileSync(new URL('../components/dashboard/JwtTemplateDialog.tsx', import.meta.url), 'utf8')
    expect(editor).toContain('stepUp={TEMPLATE_PURPOSE}')
    const page = readFileSync(new URL('../pages/dashboard/Applications.tsx', import.meta.url), 'utf8')
    expect(page).toContain('JwtTemplateDialog')
  })
})
