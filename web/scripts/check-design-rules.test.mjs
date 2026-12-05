// Each of the night design system's rules fails on a sample violation and passes on the sample it allows
// (check-design-rules.mjs; docs/designs/night-design-system.md, "The checks").
import { describe, expect, it } from 'vitest'
import { FONT_BUDGET, fontProblems, nightViolations, siteCssViolations } from './check-design-rules.mjs'
import { createHash } from 'node:crypto'

const rules = (rel, text) => nightViolations(rel, text).map((v) => v.rule)

describe('face', () => {
  it('lets only the five title parts draw Fraunces', () => {
    const sample = 'export const A = () => <h1 className="text-title font-display">x</h1>'
    expect(rules('pages/dashboard/Users.tsx', sample)).toEqual(['face'])
    expect(rules('components/soft/soft-kit.tsx', sample)).toEqual([])
    for (const file of ['components/shadcn/dialog.tsx', 'components/shadcn/sheet.tsx', 'components/Logo.tsx', 'components/auth/SignInFrame.tsx']) {
      expect(rules(file, sample)).toEqual([])
    }
    expect(rules('pages/Users.tsx', 'const c = "font-serif"')).toEqual(['face'])
  })
  it('does not mistake the CSS property font-display for the class', () => {
    expect(rules('pages/Users.tsx', 'const css = "@font-face{font-display:swap}"')).toEqual([])
  })
  it('never lets font-display sit next to a bold weight, even in an allowed file', () => {
    expect(rules('components/soft/soft-kit.tsx', 'const c = "text-title font-display font-semibold"')).toEqual(['face'])
    expect(rules('components/soft/soft-kit.tsx', "const c = 'font-bold text-title font-display'")).toEqual(['face'])
    expect(rules('components/soft/soft-kit.tsx', 'const a = "font-semibold"; const b = "text-title font-display"')).toEqual([])
  })
  it('refuses a raw font-[…] and font-family in a component, but not the three that exist today', () => {
    expect(rules('pages/Users.tsx', 'const c = "font-[Georgia]"')).toEqual(['face'])
    expect(rules('pages/Users.tsx', 'const c = "[font-family:Georgia]"')).toEqual(['face'])
    expect(rules('pages/Users.tsx', "const s = { fontFamily: 'x', css: 'font-family: Georgia' }")).toEqual(['face'])
    expect(rules('components/soft/ToastHost.tsx', "const c = '!shadow-raised !font-[inherit]'")).toEqual([])
    expect(rules('components/soft/soft-kit.tsx', "const c = 'x [font-family:inherit] y'")).toEqual([])
    expect(rules('components/auth/SignInFrame.tsx', "const c = `@font-face{font-family:'Brand Font';font-display:swap}`")).toEqual([])
  })
})

describe('lit', () => {
  it('lets only the shell and the sky panel name the lit colour', () => {
    const css = '.x { color: var(--lx-lit); }'
    expect(rules('pages/dashboard/Users.tsx', 'const c = "text-[var(--lx-lit)]"')).toEqual(['lit'])
    expect(rules('styles/soft-kit.css', css)).toEqual(['lit'])
    for (const file of ['components/Sidebar.tsx', 'components/art/HalftoneMoon.tsx', 'components/art/SkyPanel.tsx']) {
      expect(rules(file, 'const c = "text-[var(--lx-lit)]"')).toEqual([])
    }
    expect(rules('styles/tokens.css', css)).toEqual([])
    expect(rules('pages/Users.tsx', 'const c = "--lx-literal"')).toEqual([])
  })
})

describe('primary', () => {
  it('lets only the button and the hosted frame read the primary tokens', () => {
    for (const name of ['primary', 'primary-hover', 'on-primary']) {
      const sample = `const c = "bg-[var(--lx-${name})]"`
      expect(rules('components/soft/soft-kit.tsx', sample)).toEqual(['primary'])
      expect(rules('components/shadcn/button.tsx', sample)).toEqual([])
    }
    expect(rules('index.css', '.x { color: var(--lx-on-primary); }')).toEqual(['primary'])
    expect(rules('styles/signin-frame.css', '.x { color: var(--lx-primary); }')).toEqual([])
    expect(rules('styles/tokens.css', ':root { --lx-primary: #0c1240; }')).toEqual([])
  })
})

describe('radius-name', () => {
  it('fails Tailwind\'s own radius names in a component', () => {
    for (const name of ['rounded-xl', 'rounded-2xl', 'rounded-3xl']) {
      expect(rules('pages/Users.tsx', `const c = "p-2 ${name}"`)).toEqual(['radius-name'])
    }
    expect(rules('pages/Users.tsx', 'const c = "rounded-3 rounded-full rounded-4xl rounded-t-xl"')).toEqual([])
  })
})

describe('site-token', () => {
  it('lets only the sky panel and the kit read the website\'s values', () => {
    const sample = 'const c = "bg-[var(--lx-site-sky)]"'
    expect(rules('pages/Users.tsx', sample)).toEqual(['site-token'])
    expect(rules('components/art/SkyPanel.tsx', sample)).toEqual([])
    expect(rules('components/soft/soft-kit.tsx', sample)).toEqual([])
  })
})

describe('imports', () => {
  it('keeps the moon, the sky panel and the console font where they belong', () => {
    const moon = "import { HalftoneMoon } from '@/components/art/HalftoneMoon'"
    expect(rules('pages/Users.tsx', moon)).toEqual(['import'])
    expect(rules('components/art/SkyPanel.tsx', moon)).toEqual([])
    expect(rules('components/Sidebar.tsx', moon)).toEqual([])
    const panel = "import { SkyPanel } from '../art/SkyPanel'"
    expect(rules('components/Sidebar.tsx', panel)).toEqual(['import'])
    expect(rules('components/shell/page-frame.tsx', panel)).toEqual([])
    const fonts = "import '@/styles/shell-fonts.css'"
    expect(rules('components/shell/page-frame.tsx', fonts)).toEqual(['import'])
    expect(rules('components/shell/AppShell.tsx', fonts)).toEqual([])
    expect(rules('index.css', '@import "./styles/shell-fonts.css";')).toEqual(['import'])
  })
})

describe('font budget', () => {
  const file = (base, bytes) => {
    const hash = createHash('sha256').update(bytes).digest('hex').slice(0, 8)
    return { name: `${base}.${hash}.woff2`, bytes }
  }
  const sans = file('instrument-sans-latin', Buffer.alloc(30_092, 1))
  const serif = file('fraunces-lullaby', Buffer.alloc(18_216, 2))

  const full = file('fraunces-full', Buffer.alloc(121_016, 4))

  it('passes the three committed files, the hosted two within the budget', () => {
    // The console's own file sits beside them, hashed like them, and its bytes are not counted.
    expect(fontProblems([sans, serif, full])).toEqual([])
  })
  it('fails a total over the budget', () => {
    const big = file('instrument-sans-latin', Buffer.alloc(FONT_BUDGET, 3))
    expect(fontProblems([big, serif, full]).join()).toContain('budget')
  })
  it('fails a missing file and a name whose hash is not the content\'s', () => {
    expect(fontProblems([sans, full]).join()).toContain('fraunces-lullaby')
    expect(fontProblems([sans, serif]).join()).toContain('fraunces-full')
    expect(fontProblems([{ ...sans, name: 'instrument-sans-latin.00000000.woff2' }, serif, full]).join()).toContain('hash')
    expect(fontProblems([sans, serif, { ...full, name: 'fraunces-full.00000000.woff2' }]).join()).toContain('shell-fonts.css')
  })
  it('fails an unhashed or stray file beside them', () => {
    expect(fontProblems([sans, serif, full, { name: 'fraunces-full.woff2', bytes: Buffer.alloc(10) }]).join()).toContain('not one of the committed faces')
    expect(fontProblems([sans, serif, full, file('fraunces-full', Buffer.alloc(5, 9))]).join()).toContain('exactly one fraunces-full')
  })
})

describe('site-declares', () => {
  const rules = (rel, text) => siteCssViolations(rel, text).map((v) => v.rule)
  it('fails a site CSS file that declares an --lx-* variable', () => {
    expect(rules('app/global.css', ':root { --lx-gold: #a8741c; }')).toEqual(['site-declares'])
    expect(rules('components/landing/landing.module.css', '.page {\n  --lx-ink : #000;\n}')).toEqual(['site-declares'])
    expect(rules('app/global.css', '@property --lx-fade { syntax: "<length>"; }')).toEqual(['site-declares'])
  })
  it('lets a site file read the table and name its own values --site-*', () => {
    expect(rules('app/global.css', '.a { color: var(--lx-fg); --site-fade: 0px; --color-fd-ring: var(--lx-ring); }')).toEqual([])
    expect(rules('app/global.css', '@keyframes lx-fade-out { from { opacity: 0 } }')).toEqual([])
  })
  it('exempts the generated token file', () => {
    expect(rules('app/lx-tokens.css', ':root { --lx-bg: #fff; }')).toEqual([])
  })
})
