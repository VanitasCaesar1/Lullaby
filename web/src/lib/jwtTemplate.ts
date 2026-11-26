/**
 * JWT templates in the console (Wave 4, T3): the claims an application asks for in its own access tokens. The editor
 * (`components/dashboard/JwtTemplateDialog.tsx`) is thin: rows to a document, the checks the server makes (so a proof
 * is not spent on a form the server would refuse), and the server's answers as text all live here, tested without a
 * DOM. Server side: `crates/api/src/handlers/jwt_templates.rs`, model `crates/common/src/jwt_template.rs`.
 *
 * A claim is a literal or one of a closed list of sources; there is no template language. The claims ride in
 * `lullaby.custom` of that app's access tokens. Private metadata, email, phone and name are not sources.
 */
import type { StepUpPurpose } from '@/lib/api/console'

/** Saving and deleting a template carry the same proof as changing the application. */
export const TEMPLATE_PURPOSE: StepUpPurpose = 'console_client_change'

export interface TemplateLimits {
  max_claims: number
  max_document_bytes: number
  max_literal_chars: number
  max_resolved_bytes: number
  max_custom_bytes: number
}

export type Scalar = string | number | boolean
export type ClaimSpec = { from: string; default?: Scalar } | { literal: Scalar }

export interface TemplateResponse {
  client_id: string
  /** 0 when the application has no template; send it back as `expected_version`. */
  version: number
  template: { claims: Record<string, ClaimSpec> } | null
  updated_by: string | null
  updated_at: string | null
  limits: TemplateLimits
}

export interface PreviewResponse {
  template: 'draft' | 'saved'
  custom: Record<string, unknown> | null
  custom_truncated: boolean
  active_org: boolean
}

export type SourceKind =
  | 'user.public_metadata' | 'org.public_metadata' | 'org.id' | 'org.slug' | 'org.kind' | 'membership.role' | 'membership.roles'

/** The closed list the server accepts, in the order the editor offers them. */
export const SOURCES: { kind: SourceKind; label: string; hasPath: boolean }[] = [
  { kind: 'user.public_metadata', label: "The person's public metadata", hasPath: true },
  { kind: 'org.public_metadata', label: "The active organization's public metadata", hasPath: true },
  { kind: 'org.id', label: 'The active organization ID', hasPath: false },
  { kind: 'org.slug', label: 'The active organization slug', hasPath: false },
  { kind: 'org.kind', label: 'The active organization kind', hasPath: false },
  { kind: 'membership.role', label: "The person's role there", hasPath: false },
  { kind: 'membership.roles', label: "The person's roles there", hasPath: false },
]

export type ValueType = 'text' | 'number' | 'boolean'

/** One claim as the form holds it. `key` only identifies the row in the list. */
export interface ClaimRow {
  key: string
  name: string
  mode: 'from' | 'literal'
  source: SourceKind
  path: string
  /** A default for a source; empty means none. */
  defaultText: string
  defaultType: ValueType
  literal: string
  literalType: ValueType
}

let nextKey = 0
export function newRow(): ClaimRow {
  nextKey += 1
  return {
    key: `row-${nextKey}`, name: '', mode: 'from', source: 'user.public_metadata', path: '',
    defaultText: '', defaultType: 'text', literal: '', literalType: 'text',
  }
}

const typeOf = (v: Scalar): ValueType => (typeof v === 'number' ? 'number' : typeof v === 'boolean' ? 'boolean' : 'text')

export function rowsFromResponse(res: TemplateResponse): ClaimRow[] {
  if (!res.template) return []
  return Object.entries(res.template.claims).map(([name, spec]) => {
    const row = { ...newRow(), name }
    if ('literal' in spec) {
      return { ...row, mode: 'literal' as const, literal: String(spec.literal), literalType: typeOf(spec.literal) }
    }
    const source = SOURCES.find((s) => s.hasPath && (spec.from === s.kind || spec.from.startsWith(`${s.kind}.`)))
      ?? SOURCES.find((s) => s.kind === spec.from)
    const kind = source?.kind ?? 'user.public_metadata'
    const withDefault = spec.default === undefined
      ? {}
      : { defaultText: String(spec.default), defaultType: typeOf(spec.default) }
    return { ...row, source: kind, path: spec.from.slice(kind.length + 1), ...withDefault }
  })
}

/** The value a text means as `type`, or `undefined` when it is not one. */
function scalar(type: ValueType, text: string): Scalar | undefined {
  if (type === 'text') return text
  if (type === 'boolean') return text === 'true' ? true : text === 'false' ? false : undefined
  const n = Number(text)
  return text.trim() !== '' && Number.isFinite(n) ? n : undefined
}

const hasPath = (kind: SourceKind) => SOURCES.find((s) => s.kind === kind)?.hasPath ?? false

/** The document `PUT` takes (and the preview's draft is its `claims`). */
export function docFromRows(rows: ClaimRow[]): { claims: Record<string, ClaimSpec> } {
  const claims: Record<string, ClaimSpec> = {}
  for (const r of rows) {
    const name = r.name.trim()
    if (r.mode === 'literal') {
      const value = scalar(r.literalType, r.literal.trim() === '' || r.literalType === 'text' ? r.literal : r.literal.trim())
      claims[name] = { literal: value ?? r.literal }
      continue
    }
    const path = hasPath(r.source) ? r.path.trim() : ''
    const from = path ? `${r.source}.${path}` : r.source
    const fallback = r.defaultText === '' ? undefined : scalar(r.defaultType, r.defaultType === 'text' ? r.defaultText : r.defaultText.trim())
    claims[name] = fallback === undefined ? { from } : { from, default: fallback }
  }
  return { claims }
}

export interface Problem { row: string; message: string }

const NAME = /^[a-z][a-z0-9_]{0,31}$/
const SEGMENT = /^[A-Za-z0-9_-]{1,32}$/

function valueProblem(label: string, type: ValueType, text: string, limits: TemplateLimits): string | null {
  if (type === 'text') {
    return [...text].length > limits.max_literal_chars ? `${label} is at most ${limits.max_literal_chars} characters.` : null
  }
  if (scalar(type, type === 'boolean' ? text.trim() : text) === undefined) {
    return type === 'number' ? `${label} must be a number.` : `${label} must be true or false.`
  }
  return null
}

/** What the server would refuse, row by row, so a step-up proof is not spent on it. */
export function problems(rows: ClaimRow[], limits: TemplateLimits): Problem[] {
  const found: Problem[] = []
  if (rows.length > limits.max_claims) {
    found.push({ row: '', message: `A template has at most ${limits.max_claims} claims.` })
  }
  const seen = new Set<string>()
  for (const r of rows) {
    const add = (message: string | null) => { if (message) found.push({ row: r.key, message }) }
    const name = r.name.trim()
    if (!NAME.test(name)) {
      add('A claim name is a lowercase letter, then up to 31 lowercase letters, digits or underscores.')
    } else if (seen.has(name)) {
      add(`The name ${name} is used twice.`)
    }
    seen.add(name)
    if (r.mode === 'literal') {
      add(valueProblem('The value', r.literalType, r.literal, limits))
      continue
    }
    const path = r.path.trim()
    if (hasPath(r.source) && path) {
      const segments = path.split('.')
      if (segments.length > 4 || !segments.every((s) => SEGMENT.test(s))) {
        add('A metadata path is up to 4 parts of 1 to 32 letters, digits, dashes or underscores, separated by dots.')
      }
    }
    if (r.defaultText !== '') add(valueProblem('The default', r.defaultType, r.defaultText, limits))
  }
  return found
}

const REASONS: Record<string, string> = {
  unknown_source: 'reads something a template cannot read',
  invalid_path: 'has a metadata path that is not valid',
  invalid_value: 'has a value that is not a short text, a number or true or false',
  both_from_and_literal: 'has both a source and a value; it needs one',
  missing_value: 'has neither a source nor a value',
  default_needs_from: 'has a default but no source',
  unknown_field: 'has a field that is not part of a claim',
  not_an_object: 'is not an object',
  invalid_name: 'A claim name is a lowercase letter, then up to 31 lowercase letters, digits or underscores.',
  too_many_claims: 'A template has at most 16 claims.',
  missing_claims: 'The template has no claims object.',
}

/** The text for a template error body, or `undefined` when it is not one. The body's values are never repeated. */
export function templateErrorText(body: unknown): string | undefined {
  if (!body || typeof body !== 'object') return undefined
  const b = body as Record<string, unknown>
  switch (b.error) {
    case 'template_too_large':
      return 'The template is over 4 KiB. Remove a claim or shorten a path.'
    case 'template_version_mismatch':
      return 'The template changed since you opened it. Close this and open it again.'
    case 'template_invalid': {
      const reason = typeof b.reason === 'string' ? REASONS[b.reason] : undefined
      const claim = typeof b.field === 'string' ? /^claims\.([a-z][a-z0-9_]{0,31})(?:\.|$)/.exec(b.field)?.[1] : undefined
      if (!reason) return 'The server did not accept this template.'
      if (!claim || /^[A-Z]/.test(reason)) return reason.endsWith('.') ? reason : `${reason}.`
      return `The claim ${claim} ${reason}.`
    }
    default:
      return undefined
  }
}

export interface PreviewRequest {
  user_id: string
  org_id?: string
  claims: Record<string, ClaimSpec>
}

export function previewBody(rows: ClaimRow[], userId: string, orgId: string): PreviewRequest {
  const org = orgId.trim()
  return {
    user_id: userId.trim(),
    ...(org ? { org_id: org } : {}),
    claims: docFromRows(rows).claims,
  }
}

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
