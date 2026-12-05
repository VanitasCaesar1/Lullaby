import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { SkyPanel } from '@/components/art/SkyPanel'
import { SoftPageHeader } from '@/components/soft/soft-kit'
import { cn } from '@/lib/utils'
import { FrameClaimContext, PanelTargetContext, type FrameClaimKind } from './frame-claim'

/** The bar's height, and how far the panel runs up under it. */
const BAR_PX = 56

/**
 * The page frame inside the shell: a scroll area that holds the bar, the sky panel and a centred column.
 *
 * The bar is the scroll area's first child, sticky, with the panel pulled up under it. While the panel is under it the
 * bar is transparent and draws in the panel's night colours; a 1px sentinel at the top of the panel's dotted edge is
 * watched (`IntersectionObserver`, rooted on the scroll area and shrunk by the bar's height) and when it passes under
 * the bar, the bar gets `data-scrolled` and the inset's ground and rule. No scroll listener and no blur. Where
 * `IntersectionObserver` is missing (jsdom), the bar stays in its scrolled look.
 *
 * A page that has moved to the soft kit renders `SoftPage` (its own padding and spacing) and `SoftPageHeader` (its own
 * h1, subtitle and actions, portalled into the panel). Both announce themselves here, so the shell stops adding what
 * they bring. A page that has not moved yet still gets the route title as a soft h1 on the panel and page padding.
 * Children are never re-parented when a page claims the frame, so no effect or fetch runs twice.
 */
export function PageFrame({ title, width, bar, children }: { title: string; width: 'console' | 'account'; bar: ReactNode; children: ReactNode }) {
  const [claims, setClaims] = useState({ page: 0, header: 0 })
  const claim = useCallback((kind: FrameClaimKind, on: boolean) => {
    setClaims((c) => ({ ...c, [kind]: Math.max(0, c[kind] + (on ? 1 : -1)) }))
  }, [])

  const [main, setMain] = useState<HTMLElement | null>(null)
  const [sentinel, setSentinel] = useState<HTMLElement | null>(null)
  const [headerSlot, setHeaderSlot] = useState<HTMLElement | null>(null)
  const [scrolled, setScrolled] = useState(typeof IntersectionObserver === 'undefined')
  useEffect(() => {
    if (!main || !sentinel || typeof IntersectionObserver === 'undefined') return
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (!entry) return
        // Under the bar means above it: a sentinel below the fold has not passed it.
        const above = entry.boundingClientRect.top < (entry.rootBounds?.top ?? 0) + BAR_PX
        setScrolled(!entry.isIntersecting && above)
      },
      { root: main, rootMargin: `-${BAR_PX}px 0px 0px 0px` },
    )
    observer.observe(sentinel)
    return () => observer.disconnect()
  }, [main, sentinel])

  return (
    <FrameClaimContext.Provider value={claim}>
      <PanelTargetContext.Provider value={headerSlot}>
        <main id="main" ref={setMain} className="min-h-0 flex-1 overflow-y-auto">
          <div
            data-slot="shell-bar"
            data-scrolled={scrolled ? '' : undefined}
            className={cn(
              'sticky top-0 z-20 flex h-14 shrink-0 items-center gap-2 px-4 text-[var(--lx-fg)]',
              scrolled ? 'border-b border-[var(--lx-border)] bg-[var(--lx-surface)]' : 'dark',
            )}
          >
            {bar}
          </div>
          <SkyPanel width={width} headerRef={setHeaderSlot} sentinelRef={setSentinel} />
          <div className={cn('mx-auto w-full', width === 'console' ? 'max-w-[1200px]' : 'max-w-[880px]')}>
            {claims.header === 0 ? <SoftPageHeader claim={false} title={title} /> : null}
            <div className={claims.page === 0 ? 'px-4 pb-10 pt-6 md:px-6' : undefined}>{children}</div>
          </div>
        </main>
      </PanelTargetContext.Provider>
    </FrameClaimContext.Provider>
  )
}
