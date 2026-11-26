// Pure helpers for scripts/sync-website-tokens.mjs. No I/O here.
// Adapted from treato-clinic scripts/website-tokens-lib.mjs: same parser, but treato-auth keeps no
// token map or JSON snapshot. It commits one generated CSS file (src/styles/website-tokens.css).

const SOURCE = 'treato-website app/tokens.css'

/** The website variables treato-auth exposes (names without the leading --). Edit here, then run design:sync. */
export const EXPOSE = {
  themed: [
    'c-data',
    'c-data-secondary',
    'c-data-surface',
    'c-error',
    'c-error-surface',
    'c-positive',
    'c-positive-surface',
    'c-warning',
    'c-warning-surface',
    'line-default',
    'line-strong',
    'line-subtle',
    'primary-fill',
    'primary-fill-pressed',
    'primary-text',
    'shadow-action',
    'shadow-raised',
    'shadow-recessed',
    'soft-recessed',
    'soft-tray',
    'surface-canvas',
    'surface-field',
    'surface-hover',
    'surface-hover-strong',
    'surface-inset',
    'surface-raised',
    'surface-rail',
    'surface-skeleton',
    'surface-skeleton-strong',
    'surface-subtle',
    'text-primary',
    'text-secondary',
    'text-tertiary',
  ],
  shared: ['control-compact', 'control-default', 'control-large', 'radius-control', 'radius-icon', 'radius-overlay', 'radius-surface'],
}

/** Remove block comments. */
function stripComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, '')
}

/** Top-level rules as { selector, body } with brace depth respected (nested rules stay inside body). */
function topLevelRules(css) {
  const rules = []
  let depth = 0
  let start = 0
  let selectorStart = 0
  let selector = ''
  for (let i = 0; i < css.length; i += 1) {
    const ch = css[i]
    if (ch === '{') {
      if (depth === 0) {
        selector = css.slice(selectorStart, i).trim()
        start = i + 1
      }
      depth += 1
    } else if (ch === '}') {
      depth -= 1
      if (depth === 0) {
        rules.push({ selector, body: css.slice(start, i) })
        selectorStart = i + 1
      }
    } else if (ch === ';' && depth === 0) {
      selectorStart = i + 1
    }
  }
  return rules
}

/** Custom properties declared directly in a rule body (nested rules are ignored). */
function ownDeclarations(body) {
  let depth = 0
  let flat = ''
  for (const ch of body) {
    if (ch === '{') depth += 1
    else if (ch === '}') {
      depth -= 1
      if (depth === 0) flat += ';'
    } else if (depth === 0) flat += ch
  }
  const out = {}
  for (const part of flat.split(';')) {
    const match = part.match(/^\s*--([\w-]+)\s*:\s*([\s\S]+?)\s*$/)
    if (match) out[match[1]] = match[2].replace(/\s+/g, ' ')
  }
  return out
}

/** Parse the website's tokens.css into the three variable maps this sync uses. */
export function parseTokensCss(css) {
  const rules = topLevelRules(stripComments(css))
  const selectors = (rule) => rule.selector.split(',').map((s) => s.trim())
  const shared = rules.find((r) => selectors(r).length === 1 && selectors(r)[0] === ':root')
  const light = rules.find((r) => selectors(r).includes('.light'))
  const dark = rules.find((r) => selectors(r).includes('.dark') && /color-scheme:\s*dark/.test(r.body))
  if (!shared || !light || !dark) throw new Error('tokens.css: could not find the :root, light and dark blocks')
  return { shared: ownDeclarations(shared.body), light: ownDeclarations(light.body), dark: ownDeclarations(dark.body) }
}

function sorted(object) {
  return Object.fromEntries(Object.entries(object).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
}

/**
 * The website's Tailwind radius scale in its own units: xs, sm, bare `rounded` (`base`, from --radius), md, lg,
 * xl .. 5xl. app/globals.css overrides only xl..5xl; for the rest the website uses Tailwind v4's defaults, so a
 * step it does not declare is read from the installed tailwindcss/theme.css. A class copied from the website
 * (rounded-xl = 16, rounded-2xl = 24) then renders the same here.
 */
export function parseTailwindRadius(globalsCss, tailwindThemeCss) {
  const css = stripComments(globalsCss)
  const defaults = stripComments(tailwindThemeCss)
  const find = (source, name) => source.match(new RegExp(`--${name}:\\s*([\\d.]+(?:rem|px))\\s*;`))?.[1]
  const out = {}
  for (const step of ['xs', 'sm', 'md', 'lg', 'xl', '2xl', '3xl', '4xl', '5xl']) {
    const name = `radius-${step}`
    const value = find(css, name) ?? find(defaults, name)
    if (!value) throw new Error(`neither globals.css nor Tailwind's theme.css has --${name}`)
    out[step] = value
  }
  return out
}

/** The variables treato-auth uses, keys sorted. Throws when the website dropped or aliased one. */
export function buildSnapshot({ css, commit, globalsCss, tailwindThemeCss }) {
  const parsed = parseTokensCss(css)
  const pick = (from, names, label) => {
    const out = {}
    for (const name of names) {
      if (name in from) out[name] = from[name]
      else if (label !== 'dark') throw new Error(`tokens.css has no --${name} in the ${label} block`)
    }
    return sorted(out)
  }
  const light = pick(parsed.light, EXPOSE.themed, 'light')
  const dark = pick(parsed.dark, EXPOSE.themed, 'dark')
  for (const [name, value] of Object.entries({ ...light, ...dark })) {
    if (value.includes('var(')) throw new Error(`--${name} references another variable; expose its resolved value instead`)
  }
  return {
    source: SOURCE,
    commit,
    light,
    dark,
    shared: pick(parsed.shared, EXPOSE.shared, 'shared'),
    tailwindRadius: parseTailwindRadius(globalsCss, tailwindThemeCss),
  }
}

/** The committed CSS: the website variables under the website's own names, light as :root, dark on data-theme. */
export function renderWebsiteCss(snapshot) {
  const decls = (map, indent) =>
    Object.entries(map)
      .map(([name, value]) => `${indent}--${name}: ${value};`)
      .join('\n')
  const radius = Object.entries(snapshot.tailwindRadius)
    .map(([step, value]) => `  --radius-${step}: ${value};`)
    .join('\n')
  return `/*
 * @generated by scripts/sync-website-tokens.mjs. Do not edit; run npm run design:sync after the website tokens change.
 * Source: ${snapshot.source} @ ${snapshot.commit}
 *
 * Same variable names as the website. Light is :root; dark follows <html data-theme="dark"> (written before first
 * paint by index.html, see src/lib/color-mode.ts), or the OS when no attribute is set. .dark and .website-dark
 * force the dark values on one subtree, like the website's .dark class. .website-light pins the light values on one
 * subtree, whatever the theme: the hosted sign-in frame is a light page (founder, 28 Oct 2026).
 */

:root {
${decls(snapshot.shared, '  ')}
${decls(snapshot.light, '  ')}
}

:root[data-theme='dark'],
.dark,
.website-dark {
  color-scheme: dark;
${decls(snapshot.dark, '  ')}
}

@media (prefers-color-scheme: dark) {
  :root:not([data-theme]) {
    color-scheme: dark;
${decls(snapshot.dark, '    ')}
  }
}

.website-light {
  color-scheme: light;
${decls(snapshot.light, '  ')}
}

/* Tailwind's rounded-* scale is the website's (xl 16, 2xl 24, 3xl 32), so classes copied from it render the same. */
@theme {
${radius}
}
`
}
