// Checks the visual run makes on a state's page beside its screenshot, for what a pixel diff can't say
// (docs/designs/night-design-system.md, "Visual baselines"): that the primary button is the right fill, that the soft
// and outline button styles take the right text, and that the card and fields have the right corners. A state's
// `check(page)` returns the problems it found (an empty list passes); scripts/shots.mjs runs it after the fonts have
// loaded and fails the run on any.
//
// The expected colours are the design's own values (paper: navy `#0c1240` on cream `#fbf3e0`; night: cream with an
// ink `#070b24` label), written out, so a change to the token table that moves them fails here until the design does.

const rgb = (hex) => {
  const n = parseInt(hex.slice(1), 16)
  return `rgb(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255})`
}

const PRIMARY = { paper: rgb('#0c1240'), night: rgb('#fbf3e0') }
const ON_PRIMARY = { paper: rgb('#fbf3e0'), night: rgb('#070b24') }
const INK = { paper: rgb('#0c1240'), night: rgb('#fbf3e0') } // `--lx-fg`: what the soft and outline text is without an own accent
const CARD = { paper: rgb('#fffdf7'), night: rgb('#10163a') }
const OWN_CARD_PAPER = rgb('#ffffff')

const BUTTON = '.sf__card [data-slot="button"][data-variant="default"]'
const FIELD = '.sf__card [data-slot="input"], .sf__card [data-slot="input-group"]'

/** The page's theme: the attribute index.html writes, else the system's. */
const themeOf = (page) =>
  page.evaluate(() => {
    const t = document.documentElement.getAttribute('data-theme')
    return (t ? t === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches) ? 'night' : 'paper'
  })

/** The computed colour of `value` (`var(--lx-solid)`…) as it resolves inside the frame. */
const resolved = (page, value) =>
  page.evaluate((v) => {
    const probe = document.createElement('span')
    probe.style.color = v
    document.querySelector('.sf').appendChild(probe)
    const out = getComputedStyle(probe).color
    probe.remove()
    return out
  }, value)

const styleOf = (page, selector, prop) =>
  page.evaluate(([sel, p]) => { const el = document.querySelector(sel); return el ? getComputedStyle(el)[p] : null }, [selector, prop])

/** The button text under the soft and the outline style (the attribute is set for the read and put back). */
async function buttonTextUnder(page, style) {
  return page.evaluate(([sel, s]) => {
    const frame = document.querySelector('.sf')
    const before = frame.getAttribute('data-buttons')
    const el = document.querySelector(sel)
    // The button's colour transition would hand back the old colour on a synchronous read.
    const transition = el.style.transition
    el.style.transition = 'none'
    frame.setAttribute('data-buttons', s)
    const out = getComputedStyle(el).color
    el.style.transition = transition
    if (before === null) frame.removeAttribute('data-buttons')
    else frame.setAttribute('data-buttons', before)
    return out
  }, [BUTTON, style])
}

function expectEqual(problems, what, got, want) {
  if (got !== want) problems.push(`${what} is ${got}, expected ${want}`)
}

/**
 * Lullaby's own look on the frame, for a brand without an accent of its own (the default, and a grey tint only): the
 * primary is navy (paper) or cream (night) with its label, and the soft and outline text is the page's ink. The card is
 * paper white in paper. With `tintedInk` (a grey tint only) the soft and outline text is the tinted `--lx-fg`.
 */
export function ownLook({ card = true, tintedInk = false } = {}) {
  return async (page) => {
    const problems = []
    const theme = await themeOf(page)
    expectEqual(problems, `${theme} primary fill`, await styleOf(page, BUTTON, 'backgroundColor'), PRIMARY[theme])
    expectEqual(problems, `${theme} primary label`, await styleOf(page, BUTTON, 'color'), ON_PRIMARY[theme])
    expectEqual(problems, `${theme} primary fill is the token`, await resolved(page, 'var(--lx-primary)'), PRIMARY[theme])
    for (const style of ['soft', 'outline']) {
      // A grey tint tints the ink too: the text is then the frame's own `--lx-fg`, not the default's.
      const ink = tintedInk ? await resolved(page, 'var(--lx-fg)') : INK[theme]
      expectEqual(problems, `${theme} ${style} button text`, await buttonTextUnder(page, style), ink)
    }
    if (card) expectEqual(problems, `${theme} card`, await styleOf(page, '.sf__card', 'backgroundColor'), CARD[theme])
    return problems
  }
}

/**
 * A brand with its own accent: the primary is its accent step 9 with its label, never navy or cream, the soft and
 * outline text is the accent's own text, and the paper card is white.
 */
export function ownAccent() {
  return async (page) => {
    const problems = []
    const theme = await themeOf(page)
    const solid = await resolved(page, 'var(--lx-solid)')
    expectEqual(problems, `${theme} primary fill`, await styleOf(page, BUTTON, 'backgroundColor'), solid)
    expectEqual(problems, `${theme} primary label`, await styleOf(page, BUTTON, 'color'), await resolved(page, 'var(--lx-on-solid)'))
    if (solid === PRIMARY.paper || solid === PRIMARY.night) problems.push(`${theme} primary is Lullaby's own colour, not the brand's`)
    const accentText = await resolved(page, 'var(--lx-accent-fg)')
    for (const style of ['soft', 'outline']) {
      expectEqual(problems, `${theme} ${style} button text`, await buttonTextUnder(page, style), accentText)
    }
    if (theme === 'paper') expectEqual(problems, 'paper card', await styleOf(page, '.sf__card', 'backgroundColor'), OWN_CARD_PAPER)
    return problems
  }
}

/** The card's and the fields' corners, in px, as the page computes them. */
export function corners({ card, field }) {
  return async (page) => {
    const problems = []
    expectEqual(problems, 'card radius', await styleOf(page, '.sf__card', 'borderTopLeftRadius'), card)
    expectEqual(problems, 'field radius', await styleOf(page, FIELD, 'borderTopLeftRadius'), field)
    return problems
  }
}

/** The border of a bordered field: grey step 8, the 3:1 border. */
export function fieldBorder() {
  return async (page) => {
    const problems = []
    const want = await resolved(page, 'var(--lx-border-strong)')
    expectEqual(problems, 'field border', await styleOf(page, FIELD, 'borderTopColor'), want)
    expectEqual(problems, 'field border width', await styleOf(page, FIELD, 'borderTopWidth'), '1px')
    return problems
  }
}

/** Runs the checks in order and joins their problems. */
export const all = (...checks) => async (page) => (await Promise.all(checks.map((c) => c(page)))).flat()
