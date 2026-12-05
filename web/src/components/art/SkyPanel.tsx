import { useMemo, type Ref } from 'react'
import { moonPhase } from '@/lib/moon'
import { cn } from '@/lib/utils'
import { HalftoneMoon } from './HalftoneMoon'

/** About 130 stars from a fixed seed, so a screenshot is the same every time. Positions are percentages of the panel. */
const STARS = (() => {
  let a = 130
  const next = () => {
    // mulberry32
    a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
  return Array.from({ length: 130 }, () => ({
    x: next() * 100,
    y: next() * 92,
    r: 0.5 + next() * next() * 1.2,
    o: 0.25 + next() * 0.65,
  })).map((s) => ({ x: s.x.toFixed(2), y: s.y.toFixed(2), r: s.r.toFixed(2), o: s.o.toFixed(2) }))
})()

/** The height of the lower edge that breaks into dots (`h-14`), as the bar the panel runs under: both 56px. */
const EDGE = 56
const PITCH = 8

/**
 * The page's sky: a night picture above the page, with the page title on it (docs/designs/night-design-system.md, "The
 * sky panel"). The wrapper always carries `dark`, so every token under it draws in night colours whatever the page's
 * theme. The layers are `aria-hidden`; the header goes into `headerRef`'s element (the page frame portals it there) and
 * stays a sibling of the layers, so the title and the actions stay in the accessibility tree. `sentinelRef` is the 1px
 * mark at the top of the dotted edge that the page frame watches to tell when the panel has gone under the bar. Nothing
 * on it moves, and nothing on it is destructive.
 */
export function SkyPanel({
  width,
  headerRef,
  sentinelRef,
}: {
  width: 'console' | 'account'
  headerRef: Ref<HTMLDivElement>
  sentinelRef: Ref<HTMLDivElement>
}) {
  const phase = useMemo(() => moonPhase(new Date()), [])
  return (
    <div
      className={cn(
        'dark relative isolate -mt-14 flex text-[var(--lx-fg)] min-h-[200px] flex-col justify-end overflow-hidden pt-14 lg:min-h-[240px]',
        // Night's focus ring and outline-button edge fail on the lightest stop; the panel's own are cream.
        '[--lx-ring:var(--lx-fg)] [--lx-border-strong:var(--lx-fg)]',
        'bg-[linear-gradient(to_bottom,var(--lx-gray-1),var(--lx-site-sky)_38%,var(--lx-site-horizon)_72%,var(--lx-site-dusk))]',
      )}
    >
      <svg aria-hidden focusable="false" className="absolute inset-0 -z-10 size-full fill-[var(--lx-site-text)]">
        {STARS.map((s) => (
          <circle key={`${s.x},${s.y}`} cx={`${s.x}%`} cy={`${s.y}%`} r={s.r} opacity={s.o} />
        ))}
      </svg>
      <div className={cn('pointer-events-none absolute inset-x-0 top-0 -z-10 mx-auto h-full w-full', width === 'console' ? 'max-w-[1200px]' : 'max-w-[880px]')}>
        <div
          aria-hidden
          className="absolute -right-8 top-6 size-64 rounded-full bg-[radial-gradient(closest-side,color-mix(in_oklab,var(--lx-lit)_13%,transparent),transparent)] md:right-2 md:size-96"
        />
        <HalftoneMoon lit={phase.lit} waxing={phase.waxing} className="absolute right-4 top-16 size-16 md:right-14 md:size-[120px]" />
      </div>
      <div aria-hidden className="pointer-events-none absolute inset-x-0 bottom-0 -z-10 h-14">
        <div ref={sentinelRef} className="absolute inset-x-0 top-0 h-px" />
        <svg focusable="false" width="100%" height={EDGE} className="block fill-[var(--lx-sky-edge)]">
          <defs>
            <pattern id="sky-edge-dots" width={PITCH * 2} height={EDGE} patternUnits="userSpaceOnUse">
              {Array.from({ length: EDGE / PITCH }, (_, row) =>
                // A pattern tile clips its content, so each dot is also drawn one period to either side: the tile then
                // holds the parts of its neighbours' dots that reach into it.
                [-1, 0, 1].map((shift) => (
                  <circle
                    key={`${row}${shift}`}
                    cx={(row % 2 === 0 ? 0.5 : 1.5) * PITCH + shift * PITCH * 2}
                    cy={PITCH * row + PITCH / 2}
                    r={0.4 + row * 1.3}
                  />
                )),
              )}
            </pattern>
          </defs>
          <rect width="100%" height={EDGE} fill="url(#sky-edge-dots)" />
        </svg>
      </div>
      <div ref={headerRef} className={cn('mx-auto flex w-full items-end px-4 pb-16 pt-4 md:px-6', width === 'console' ? 'max-w-[1200px]' : 'max-w-[880px]')} />
    </div>
  )
}
