// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, render, screen, within } from '@testing-library/react'

import { SoftPageHeader } from '@/components/soft/soft-kit'
import { PageFrame } from './page-frame'

type Callback = (entries: Partial<IntersectionObserverEntry>[]) => void
let observers: { callback: Callback; options: IntersectionObserverInit | undefined; target?: Element }[] = []

beforeEach(() => {
  observers = []
  vi.stubGlobal(
    'IntersectionObserver',
    class {
      private record: (typeof observers)[number]
      constructor(callback: Callback, options?: IntersectionObserverInit) {
        this.record = { callback, options }
        observers.push(this.record)
      }
      observe(target: Element) { this.record.target = target }
      disconnect() {}
      unobserve() {}
      takeRecords() { return [] }
    },
  )
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  delete document.documentElement.dataset.theme
})

const panelOf = (container: HTMLElement) => container.querySelector('main > .dark.relative') as HTMLElement

describe.each(['console', 'account'] as const)('PageFrame in the %s layout', (width) => {
  it('draws a page\'s own SoftPageHeader into the sky panel, once', () => {
    const { container } = render(
      <PageFrame title="Route title" width={width} bar={<span>bar</span>}>
        <SoftPageHeader title="Users" subtitle="Everyone who can sign in" actions={<button type="button">Invite</button>} onBack={() => {}} />
        <p>The page</p>
      </PageFrame>,
    )
    const panel = panelOf(container)
    expect(panel).toBeTruthy()
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1)
    expect(within(panel).getByRole('heading', { level: 1, name: 'Users' })).toBeTruthy()
    expect(within(panel).getByText('Everyone who can sign in')).toBeTruthy()
    expect(within(panel).getByRole('button', { name: 'Invite' })).toBeTruthy()
    expect(within(panel).getByRole('button', { name: 'Go back' })).toBeTruthy()
    // The page's column holds the page, not its header.
    expect(within(panel).queryByText('The page')).toBeNull()
    expect(screen.queryByText('Route title')).toBeNull()
  })

  it('draws the route title on the panel when the page has no header of its own', () => {
    const { container } = render(
      <PageFrame title="Route title" width={width} bar={<span>bar</span>}>
        <p>An older page</p>
      </PageFrame>,
    )
    expect(within(panelOf(container)).getByRole('heading', { level: 1, name: 'Route title' })).toBeTruthy()
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1)
  })

  it('sets the header in the display face, in the panel\'s colours', () => {
    render(
      <PageFrame title="Route title" width={width} bar={null}>
        <SoftPageHeader title="Users" subtitle="Everyone" />
      </PageFrame>,
    )
    expect(screen.getByRole('heading', { level: 1 }).className).toContain('font-display')
    expect(screen.getByRole('heading', { level: 1 }).className).toContain('text-display')
    expect(screen.getByText('Everyone').className).toContain('--lx-site-lede')
  })
})

describe('the sky panel', () => {
  it.each([undefined, 'light', 'dark'])('is night whatever the page\'s theme (%s)', (theme) => {
    if (theme) document.documentElement.dataset.theme = theme
    const { container } = render(
      <PageFrame title="Route title" width="console" bar={null}>
        <p>page</p>
      </PageFrame>,
    )
    expect(panelOf(container).classList.contains('dark')).toBe(true)
  })

  it('hides its decorative layers from assistive technology and keeps the header out of them', () => {
    const { container } = render(
      <PageFrame title="Route title" width="console" bar={null}>
        <SoftPageHeader title="Users" />
      </PageFrame>,
    )
    const panel = panelOf(container)
    const hidden = [...panel.querySelectorAll('[aria-hidden]')]
    expect(hidden.length).toBeGreaterThan(2)
    expect(hidden.some((el) => el.querySelector('svg, circle'))).toBe(true)
    for (const el of hidden) expect(el.contains(screen.getByRole('heading', { level: 1 }))).toBe(false)
    // One moon, and it is decoration.
    expect(panel.querySelectorAll('svg[viewBox="-50 -50 100 100"]')).toHaveLength(1)
  })

  it('refuses in development a destructive action put on it', () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    expect(() => render(
      <PageFrame title="Route title" width="console" bar={null}>
        <SoftPageHeader title="Devices" actions={<div><button type="button" {...({ variant: 'destructive' } as object)}>Remove all</button></div>} />
      </PageFrame>,
    )).toThrow(/destructive action does not belong on the sky panel/)
    error.mockRestore()
  })
})

describe('the bar', () => {
  it('stays in its scrolled look where IntersectionObserver is missing', () => {
    vi.unstubAllGlobals()
    const { container } = render(<PageFrame title="T" width="console" bar={<span>bar</span>}><p>x</p></PageFrame>)
    const bar = container.querySelector('[data-slot="shell-bar"]') as HTMLElement
    expect(bar.hasAttribute('data-scrolled')).toBe(true)
    expect(bar.classList.contains('dark')).toBe(false)
  })

  it('changes when the sentinel passes under it, and back', () => {
    const { container } = render(<PageFrame title="T" width="console" bar={<span>bar</span>}><p>x</p></PageFrame>)
    const bar = container.querySelector('[data-slot="shell-bar"]') as HTMLElement
    const [watch] = observers
    expect(watch.options?.rootMargin).toBe('-56px 0px 0px 0px')
    expect(watch.options?.root).toBe(container.querySelector('main'))
    expect(watch.target).toBeTruthy()
    // Before the sentinel reports, the bar is over the panel: transparent, in the panel's colours.
    expect(bar.hasAttribute('data-scrolled')).toBe(false)
    expect(bar.classList.contains('dark')).toBe(true)

    const report = (isIntersecting: boolean, top: number) =>
      act(() => watch.callback([{ isIntersecting, boundingClientRect: { top } as DOMRectReadOnly, rootBounds: { top: 0 } as DOMRectReadOnly }]))
    report(false, -20)
    expect(bar.hasAttribute('data-scrolled')).toBe(true)
    expect(bar.classList.contains('dark')).toBe(false)
    report(true, 300)
    expect(bar.hasAttribute('data-scrolled')).toBe(false)
    // Below the fold is not "passed under".
    report(false, 2000)
    expect(bar.hasAttribute('data-scrolled')).toBe(false)
  })
})
