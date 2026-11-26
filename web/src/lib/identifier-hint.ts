/**
 * A forgiving sign-in identifier: what is safe to fix without asking, and what to offer as a one-tap fix.
 *
 * - Safe, silent: spaces before and after are dropped (nobody means them).
 * - Offered, never applied on its own: a comma where the domain wants a dot (`ana@acme,com`), a domain one or two
 *   keystrokes away from a common mail provider (`gmial.com`, `hotmial.com`), a mistyped ending (`.con`, `.cmo`) and a
 *   provider without its dot (`gmailcom`). Anything else is left alone: an unusual domain may be exactly right.
 */

/** Domains people mistype most, for the "did you mean" check. A company's own domain is never "corrected". */
export const COMMON_DOMAINS = [
  'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.uk', 'yahoo.co.in', 'ymail.com', 'hotmail.com',
  'hotmail.co.uk', 'outlook.com', 'live.com', 'msn.com', 'icloud.com', 'me.com', 'mac.com', 'aol.com', 'proton.me',
  'protonmail.com', 'gmx.com', 'gmx.de', 'mail.com', 'zoho.com', 'yandex.com', 'fastmail.com', 'hey.com', 'qq.com',
  'rediffmail.com', 'web.de', 'orange.fr', 'comcast.net', 'verizon.net', 'att.net', 'btinternet.com',
] as const

/** Endings that are almost always a slip of `.com` (or `.net`, `.org`). */
const TLD_FIXES: Record<string, string> = {
  con: 'com', cmo: 'com', ocm: 'com', vom: 'com', xom: 'com', comm: 'com', coom: 'com', cpm: 'com', cim: 'com',
  om: 'com', 'c0m': 'com', ne: 'net', nt: 'net', nte: 'net', ogr: 'org', orh: 'org', rog: 'org',
}

/** Spaces before and after removed; nothing else changed. */
export function cleanIdentifier(raw: string): string {
  return raw.trim()
}

/** Optimal string alignment distance (Damerau-Levenshtein with adjacent swaps), capped for speed. */
export function editDistance(a: string, b: string): number {
  if (a === b) return 0
  if (Math.abs(a.length - b.length) > 3) return 4
  const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array<number>(b.length).fill(0)])
  for (let j = 1; j <= b.length; j++) d[0][j] = j
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1)
    }
  }
  return d[a.length][b.length]
}

/** The common domain `domain` is a slip of, if any (and only when it is not itself one). */
function nearestCommonDomain(domain: string): string | null {
  if ((COMMON_DOMAINS as readonly string[]).includes(domain)) return null
  // `gmailcom`: the provider with its dot dropped.
  const undotted = COMMON_DOMAINS.find((d) => d.replace(/\./g, '') === domain)
  if (undotted) return undotted
  let best: string | null = null
  let bestDistance = Infinity
  for (const candidate of COMMON_DOMAINS) {
    // A short provider (`me.com`, `aol.com`) is a keystroke from many real domains (`ge.com`): never offered.
    if (candidate.length < 8) continue
    const distance = editDistance(domain, candidate)
    const limit = candidate.length < 10 ? 1 : 2
    if (distance <= limit && distance < bestDistance) {
      best = candidate
      bestDistance = distance
    }
  }
  return best
}

/**
 * The address the person probably meant, or null. Only for something that looks like an email (one `@`, a non-empty
 * local part); the local part is never touched.
 */
export function suggestIdentifier(raw: string): string | null {
  const value = cleanIdentifier(raw)
  const at = value.indexOf('@')
  if (at <= 0 || at !== value.lastIndexOf('@') || /\s/.test(value)) return null
  const local = value.slice(0, at)
  let domain = value.slice(at + 1).toLowerCase()
  if (!domain) return null

  // A comma (or a doubled or trailing dot) where the domain wants one dot.
  domain = domain.replace(/,/g, '.').replace(/\.{2,}/g, '.').replace(/^\.+|\.+$/g, '')
  const parts = domain.split('.')
  if (parts.length >= 2) {
    const tld = parts[parts.length - 1]
    if (TLD_FIXES[tld]) parts[parts.length - 1] = TLD_FIXES[tld]
    domain = parts.join('.')
  }
  const common = nearestCommonDomain(domain)
  if (common) domain = common
  const suggestion = `${local}@${domain}`
  return suggestion.toLowerCase() === value.toLowerCase() ? null : suggestion
}
