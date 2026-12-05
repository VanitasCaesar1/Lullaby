// The measured pairs of docs/designs/night-design-system.md ("Colour: night and paper"), read from the generated
// tokens.css, in both themes: each at its minimum (4.5:1 for text, 3:1 for a mark, a border or a ring) and at the
// ratio the design records. The Rust side checks the same pairs against the generator's scales
// (crates/common/src/branding/color.rs, `the_measured_pairs_meet_their_minimums`).
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

const css = readFileSync(new URL('./tokens.css', import.meta.url), 'utf8')

/** The custom properties declared in the block that opens with `opener` (up to its closing brace). */
function declarations(opener: string): Map<string, string> {
  const start = css.indexOf(opener)
  if (start < 0) throw new Error(`tokens.css has no block ${opener}`)
  const body = css.slice(start + opener.length, css.indexOf('\n}', start))
  return new Map([...body.matchAll(/--([\w-]+):\s*([^;]+);/g)].map((m) => [m[1], m[2].trim()]))
}

const themes = {
  paper: declarations(':root,\n.light {'),
  night: declarations(":root[data-theme='dark'],\n.dark {"),
} as const

/** A token's colour as `#rrggbb`, following `var(--x)` references. */
function colour(theme: keyof typeof themes, name: string): string {
  let value = themes[theme].get(`lx-${name}`)
  for (let hops = 0; value?.startsWith('var(') && hops < 8; hops += 1) {
    value = themes[theme].get(value.slice('var(--'.length, -1))
  }
  if (!value || !/^#[0-9a-f]{6}$/i.test(value)) throw new Error(`--lx-${name} in ${theme} is ${value}, not a colour`)
  return value.toLowerCase()
}

function luminance(hex: string): number {
  const channel = (i: number) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  }
  return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
}

function contrast(a: string, b: string): number {
  const [la, lb] = [luminance(a), luminance(b)]
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05)
}

// [name, foreground token, background token, minimum, the paper ratio the design records, the night ratio]
const PAIRS: [string, string, string, number, number, number][] = [
  ['fg on ground', 'fg', 'bg', 4.5, 16.53, 17.55],
  ['fg on card', 'fg', 'surface', 4.5, 17.55, 15.86],
  ['fg-muted on card', 'fg-muted', 'surface', 4.5, 7.66, 10.11],
  ['fg-subtle on card', 'fg-subtle', 'surface', 4.5, 4.79, 6.82],
  ['lit on ground', 'lit', 'bg', 3, 5.47, 12.94],
  ['lit on card', 'lit', 'surface', 3, 5.81, 11.7],
  ['ring on ground', 'ring', 'bg', 3, 3.23, 4.44],
  ['ring on card', 'ring', 'surface', 3, 3.43, 4.01],
  ['input border on card', 'border-strong', 'surface', 3, 3.38, 3.82],
  ['primary label on primary', 'on-primary', 'primary', 4.5, 16.15, 17.55],
  ['primary label on primary hover', 'on-primary', 'primary-hover', 4.5, 12.84, 14.09],
  ['danger-fg on card', 'danger-fg', 'surface', 4.5, 5.47, 6.04],
  ['warning-fg on card', 'warning-fg', 'surface', 4.5, 6.22, 10.45],
]

describe('the measured pairs', () => {
  for (const theme of ['paper', 'night'] as const) {
    describe(theme, () => {
      for (const [name, fg, bg, minimum, paper, night] of PAIRS) {
        it(`${name} reaches ${minimum}:1 at the ratio the design records`, () => {
          const ratio = contrast(colour(theme, fg), colour(theme, bg))
          expect(ratio).toBeGreaterThanOrEqual(minimum)
          expect(Math.abs(ratio - (theme === 'paper' ? paper : night))).toBeLessThan(0.02)
        })
      }
    })
  }

  it('keeps the card, the ground and the primary where the design says', () => {
    expect(colour('paper', 'bg')).toBe('#f8f6f1')
    expect(colour('night', 'bg')).toBe('#070b24')
    expect(colour('paper', 'surface')).toBe('#fffdf7')
    expect(colour('night', 'surface')).toBe('#10163a')
    expect(colour('paper', 'primary')).toBe('#0c1240')
    expect(colour('night', 'primary')).toBe('#fbf3e0')
    expect(colour('paper', 'lit')).toBe('#8a5a12')
    expect(colour('night', 'lit')).toBe('#efcf92')
  })

  it('draws a bordered input on the card colour', () => {
    for (const theme of ['paper', 'night'] as const) {
      expect(themes[theme].get('lx-input-bg')).toBe('var(--lx-surface)')
    }
  })
})
