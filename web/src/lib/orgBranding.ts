/**
 * An organization's branding: what its sign-ins look like (server: `crates/api/src/handlers/org_branding.rs`; docs:
 * `docs/src/advanced/branding.md`, "Organizations"). Only these fields; the rest of the page is the deployment's and
 * the app's. The form rules live here so they are tested without a DOM.
 */

export const ORG_FIELDS = [
  { key: 'product_name', label: 'Name on its sign-ins', kind: 'text', hint: 'Shown when no app is named. Empty: the organization\'s name.' },
  { key: 'logo_url', label: 'Logo', kind: 'url', hint: 'An https address of an image.' },
  { key: 'logo_dark_url', label: 'Logo on dark', kind: 'url', hint: 'Empty: the logo.' },
  { key: 'icon_url', label: 'Icon', kind: 'url', hint: 'Square; the browser tab shows it.' },
  { key: 'primary_color', label: 'Primary colour', kind: 'color', hint: 'Buttons, links and focus rings.' },
  { key: 'primary_color_dark', label: 'Primary colour on dark', kind: 'color', hint: 'Empty: worked out from the primary.' },
  { key: 'background_color', label: 'Page background', kind: 'color', hint: '' },
  { key: 'background_color_dark', label: 'Page background on dark', kind: 'color', hint: '' },
  { key: 'accent_color', label: 'Glow behind the card', kind: 'color', hint: '' },
  { key: 'login_message', label: 'Line above the card', kind: 'text', hint: 'Up to 280 characters of plain text.' },
  { key: 'support_url', label: 'Help link', kind: 'url', hint: 'An https page people can turn to.' },
] as const

export type OrgFieldKey = (typeof ORG_FIELDS)[number]['key']
export type OrgBrandSettings = Partial<Record<OrgFieldKey, string>>

export interface OrgBrandingView {
  organization_id: string
  organization_name: string
  settings: OrgBrandSettings
  fields: string[]
  inherited: unknown
  resolved: unknown
  warnings: { message?: string; text?: string }[]
  updated_at: string
}

const HEX = /^#[0-9a-fA-F]{6}$/

/** The settings to send: trimmed, empty fields left out, or the first problem. */
export function orgBrandingRequest(form: Record<string, string>):
  { ok: true; settings: OrgBrandSettings } | { ok: false; error: string } {
  const settings: OrgBrandSettings = {}
  for (const f of ORG_FIELDS) {
    const v = (form[f.key] ?? '').trim()
    if (!v) continue
    if (f.kind === 'color' && !HEX.test(v)) return { ok: false, error: `${f.label}: a colour like #1d4ed8.` } // design-allow: hex (an example in the message)
    if (f.kind === 'url' && !/^https:\/\/[^\s]+$/i.test(v)) return { ok: false, error: `${f.label}: an https address.` }
    if (f.key === 'login_message' && v.length > 280) return { ok: false, error: `${f.label}: at most 280 characters.` }
    if (f.key === 'product_name' && (v.length > 64 || v.includes(':'))) return { ok: false, error: `${f.label}: at most 64 characters, no colon.` }
    settings[f.key] = v
  }
  return { ok: true, settings }
}

/** The form's values for stored settings (every field present). */
export function formOf(settings: OrgBrandSettings | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  for (const f of ORG_FIELDS) out[f.key] = (settings?.[f.key] as string | undefined) ?? ''
  return out
}
