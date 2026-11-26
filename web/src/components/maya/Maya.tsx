import { useEffect, useId, useRef, useState } from 'react'
import { useReducedMotion } from '@/lib/use-reduced-motion'
import './maya.css'
import { cn } from '@/lib/utils'
import { AssistantEngine, FPS, frameDue, type AssistantExpression, type AssistantFrame, type AssistantState } from './engine'

/*
 * Copied from treato-clinic src/components/landing/maya/Maya.tsx (only the reduced-motion hook is local).
 * Maya, Treato's mascot, on the web: the apps' engine (`engine.ts`, copied unchanged) drawn as SVG. The view
 * mirrors treato-m-new `src/components/maya/avatar.tsx`: same layers, same mask, same props. Frames are
 * written straight to the SVG nodes, so a frame never re-renders React. The loop runs at 30 fps only while
 * Maya is on screen and the tab is visible; reduced motion draws one settled frame. Colours are the apps'
 * light assistant palette, in maya.css.
 */

const BADGE_RING = 4
/** Degrees of gaze at most; the apps use ±30 for the caret follow. */
const LOOK_MAX = 30

type Look = { x: number; y: number }

/** Seconds on Maya's own clock, which starts the first time she is on screen. */
const elapsed = (clock: { current: number | null }) => (clock.current === null ? 0 : (performance.now() - clock.current) / 1000)

export interface MayaProps {
  state: AssistantState
  size: number
  expression?: AssistantExpression
  /** A fixed gaze in degrees. */
  look?: Look
  /** Her eyes follow the visitor's pointer around the page. */
  followPointer?: boolean
  className?: string
  label?: string
}

type Nodes = Record<
  'body' | 'eye0' | 'eye1' | 'notch' | 'dot0' | 'dot1' | 'notify' | 'sheet' | 'lines' | 'handle' | 'ring' | 'thumb0' | 'palm0' | 'thumb1' | 'palm1' | 'badgeRing' | 'badgeDisc' | 'badgeCheck',
  SVGElement | null
>

const set = (el: SVGElement | null, attrs: Record<string, string | number>) => {
  if (!el) return
  for (const k in attrs) el.setAttribute(k, String(attrs[k]))
}

function paint(n: Nodes, f: AssistantFrame) {
  set(n.body, { d: f.body })
  set(n.eye0, { d: f.eyes[0], 'fill-opacity': f.eyeOpacity[0] })
  set(n.eye1, { d: f.eyes[1], 'fill-opacity': f.eyeOpacity[1] })
  set(n.notch, { cx: f.notify.cx, cy: f.notify.cy, r: f.notify.opacity > 0 ? f.notify.notch : 0, opacity: f.notify.opacity })
  set(n.dot0, { cx: f.dots[0].cx, cy: f.dots[0].cy, r: f.dots[0].r, opacity: f.dots[0].opacity })
  set(n.dot1, { cx: f.dots[1].cx, cy: f.dots[1].cy, r: f.dots[1].r, opacity: f.dots[1].opacity })
  set(n.notify, { cx: f.notify.cx, cy: f.notify.cy, r: f.notify.opacity > 0 ? f.notify.r : 0, opacity: f.notify.opacity })
  set(n.sheet, { d: f.page.sheet.d, opacity: f.page.sheet.opacity })
  set(n.lines, { d: f.page.lines.d, opacity: f.page.lines.opacity })
  set(n.handle, { d: f.lens.handle.d, opacity: f.lens.handle.opacity })
  set(n.ring, { d: f.lens.ring.d, opacity: f.lens.ring.opacity })
  set(n.thumb0, { d: f.hands[0].thumb.d, opacity: f.hands[0].thumb.opacity })
  set(n.palm0, { d: f.hands[0].palm.d, opacity: f.hands[0].palm.opacity })
  set(n.thumb1, { d: f.hands[1].thumb.d, opacity: f.hands[1].thumb.opacity })
  set(n.palm1, { d: f.hands[1].palm.d, opacity: f.hands[1].palm.opacity })
  const b = f.badge
  set(n.badgeRing, { cx: b.cx, cy: b.cy, r: b.r > 0 ? b.r + BADGE_RING : 0, opacity: b.opacity })
  set(n.badgeDisc, { cx: b.cx, cy: b.cy, r: b.r, opacity: b.opacity })
  set(n.badgeCheck, { d: b.check, opacity: b.opacity, 'stroke-width': b.strokeWidth })
}

export function Maya({ state, size, expression = 'neutral', look, followPointer = false, className, label = 'Maya' }: MayaProps) {
  const reduce = useReducedMotion()
  const maskId = `maya-${useId().replace(/[^a-zA-Z0-9-]/g, '')}`
  const [engine] = useState(() => new AssistantEngine(state, { play: true, expression }))
  // The server and the first client render draw the same frame: the entrance's first moment.
  const [first] = useState(() => engine.frame(0, { live: false }))
  const root = useRef<SVGSVGElement>(null)
  const nodes = useRef<Nodes>({} as Nodes)
  const clock = useRef<number | null>(null)
  const lookRef = useRef<Look | undefined>(look)
  const gaze = useRef<Look>({ x: 0, y: 0 })
  const [inView, setInView] = useState(false)

  // The SVG nodes each frame writes to, found once by their data-k names.
  useEffect(() => {
    root.current?.querySelectorAll<SVGElement>('[data-k]').forEach((el) => {
      nodes.current[el.dataset.k as keyof Nodes] = el
    })
  }, [])

  useEffect(() => {
    lookRef.current = look
  }, [look])

  // On screen? The entrance (a wave, a nod) starts the first time she is seen, not while scrolled away.
  useEffect(() => {
    const el = root.current
    if (!el) return
    const io = new IntersectionObserver(([e]) => setInView(e.isIntersecting), { threshold: 0.2 })
    io.observe(el)
    return () => io.disconnect()
  }, [])

  // State and expression changes; with reduced motion, one settled frame.
  useEffect(() => {
    const t = elapsed(clock)
    engine.set(state, t)
    engine.setExpression(expression, t)
    if (reduce) paint(nodes.current, engine.frame(Math.max(engine.settledAt(), t + 1), { live: false }))
  }, [engine, state, expression, reduce])

  // Eyes on the pointer: degrees from her centre, ±30 at about a third of the screen away.
  useEffect(() => {
    if (!followPointer || reduce) return
    const on = (e: PointerEvent) => {
      const r = root.current?.getBoundingClientRect()
      if (!r) return
      const reach = Math.max(240, innerWidth / 3)
      const clamp = (v: number) => Math.max(-LOOK_MAX, Math.min(LOOK_MAX, v))
      lookRef.current = { x: clamp(((e.clientX - (r.left + r.width / 2)) / reach) * LOOK_MAX), y: clamp(((e.clientY - (r.top + r.height / 2)) / reach) * LOOK_MAX) }
    }
    const off = () => (lookRef.current = look)
    addEventListener('pointermove', on, { passive: true })
    document.documentElement.addEventListener('pointerleave', off)
    return () => {
      removeEventListener('pointermove', on)
      document.documentElement.removeEventListener('pointerleave', off)
    }
  }, [followPointer, reduce, look])

  useEffect(() => {
    if (reduce || !inView) return
    if (clock.current === null) clock.current = performance.now()
    let raf = 0
    let last = 0
    const tick = (ts: number) => {
      raf = requestAnimationFrame(tick)
      if (document.visibilityState === 'hidden') return
      const lite = size < 40
      if (!frameDue(ts, last, lite ? FPS.lite : FPS.full)) return
      // The gaze glides to its target (about 150 ms) instead of jumping.
      const k = 1 - Math.exp(-(ts - (last || ts - 16)) / 50)
      last = ts
      const l = lookRef.current
      const g = gaze.current
      g.x += ((l?.x ?? 0) - g.x) * k
      g.y += ((l?.y ?? 0) - g.y) * k
      const steering = l !== undefined || Math.abs(g.x) + Math.abs(g.y) > 0.5
      paint(nodes.current, engine.frame(elapsed(clock), steering ? { live: true, lite, lookX: g.x, lookY: g.y } : { live: true, lite }))
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [engine, reduce, inView, size])

  const f = first
  const b = f.badge

  return (
    <svg ref={root} className={cn('maya', className)} width={size} height={size} viewBox="-150 -150 300 300" role="img" aria-label={label}>
      <defs>
        <mask id={maskId} maskUnits="userSpaceOnUse" x={-400} y={-400} width={800} height={800}>
          <rect x={-400} y={-400} width={800} height={800} fill="white" />
          <path data-k="eye0" d={f.eyes[0]} fillOpacity={f.eyeOpacity[0]} fill="black" />
          <path data-k="eye1" d={f.eyes[1]} fillOpacity={f.eyeOpacity[1]} fill="black" />
          <circle data-k="notch" r={0} fill="black" />
        </mask>
      </defs>
      <path data-k="body" className="maya__body" d={f.body} mask={`url(#${maskId})`} />
      <circle data-k="dot0" className="maya__body" cx={f.dots[0].cx} cy={f.dots[0].cy} r={f.dots[0].r} opacity={f.dots[0].opacity} />
      <circle data-k="dot1" className="maya__body" cx={f.dots[1].cx} cy={f.dots[1].cy} r={f.dots[1].r} opacity={f.dots[1].opacity} />
      <circle data-k="notify" className="maya__notify" r={0} />
      <path data-k="sheet" className="maya__paper" d={f.page.sheet.d} opacity={f.page.sheet.opacity} />
      <path data-k="lines" className="maya__paper-ink" d={f.page.lines.d} opacity={f.page.lines.opacity} />
      <path data-k="handle" className="maya__prop-ink" d={f.lens.handle.d} opacity={f.lens.handle.opacity} />
      <path data-k="ring" className="maya__lens" d={f.lens.ring.d} opacity={f.lens.ring.opacity} />
      <path data-k="thumb0" className="maya__hand" d={f.hands[0].thumb.d} opacity={f.hands[0].thumb.opacity} />
      <path data-k="palm0" className="maya__hand" d={f.hands[0].palm.d} opacity={f.hands[0].palm.opacity} />
      <path data-k="thumb1" className="maya__hand" d={f.hands[1].thumb.d} opacity={f.hands[1].thumb.opacity} />
      <path data-k="palm1" className="maya__hand" d={f.hands[1].palm.d} opacity={f.hands[1].palm.opacity} />
      <circle data-k="badgeRing" className="maya__badge-ring" cx={b.cx} cy={b.cy} r={b.r > 0 ? b.r + BADGE_RING : 0} opacity={b.opacity} />
      <circle data-k="badgeDisc" className="maya__badge" cx={b.cx} cy={b.cy} r={b.r} opacity={b.opacity} />
      <path data-k="badgeCheck" className="maya__check" d={b.check} opacity={b.opacity} strokeWidth={b.strokeWidth} />
    </svg>
  )
}

export type { AssistantState as MayaState, AssistantExpression as MayaExpression }
