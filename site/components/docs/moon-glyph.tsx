'use client'

import { useEffect, useState } from 'react'
import { moonPhase } from '@/components/sky/moon-phase'

/** The sentence for tonight's moon, as on the landing page. */
function sentence(name: string, lit: number) {
  const percent = Math.round(lit * 100)
  if (percent <= 1) return 'Tonight is a new moon.'
  if (percent >= 99) return "Tonight's moon is full."
  return `Tonight's moon is a ${name.toLowerCase()}, ${percent}% lit.`
}

/** The short form shown beside the glyph: one line in the sidebar's width. */
function short(name: string, lit: number) {
  const percent = Math.round(lit * 100)
  if (percent <= 1) return 'New moon'
  if (percent >= 99) return 'Full moon'
  return `${name}, ${percent}%`
}

/**
 * Tonight's moon, 16px, in the sidebar footer: the docs' one link back to the landing page's sky. The lit part is a
 * path (the limb on the lit side, then the terminator); the dark part is the same disc at low opacity. Computed in the
 * browser, because the site is built once and the moon is not.
 */
export function MoonGlyph() {
  const [now, setNow] = useState<{ cycle: number; lit: number; name: string } | null>(null)
  useEffect(() => {
    setNow(moonPhase(new Date()))
  }, [])
  if (now === null) return <span className="lx-moon" aria-hidden />

  const text = sentence(now.name, now.lit)
  const label = short(now.name, now.lit)
  const k = 1 - 2 * now.lit
  const rx = (7 * Math.abs(k)).toFixed(2)
  // Crescent: the terminator bulges toward the lit side. Gibbous: it bulges away from it.
  const sweep = k > 0 ? 0 : 1
  const lit = `M8 1A7 7 0 0 1 8 15A${rx} 7 0 0 ${sweep} 8 1Z`
  const waning = now.cycle > 0.5
  return (
    <span className="lx-moon" role="img" aria-label={text} title={text}>
      <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden focusable="false">
        <g transform={waning ? 'translate(16 0) scale(-1 1)' : undefined}>
          <circle cx="8" cy="8" r="7" fill="currentColor" fillOpacity="0.22" />
          <path d={lit} fill="currentColor" />
        </g>
      </svg>
      <span className="lx-moon-text">{label}</span>
    </span>
  )
}
