'use client'

import { useEffect, useState } from 'react'
import { type MoonPhase, moonPhase, moonSentence } from '@/components/sky/moon-phase'
import { HalftoneMoon } from './halftone-moon'
import styles from './landing.module.css'

/**
 * Tonight's moon beside the wordmark, printed as the page's other moons are, with its phase in words on hover. Drawn
 * after mount only: the page is a static export, and a phase baked in at build time would be wrong by the time anyone
 * read it. Its box is reserved, so nothing moves when it appears. A waning moon is lit from the left, so it is mirrored.
 */
export function NavMoon() {
  const [phase, setPhase] = useState<MoonPhase | null>(null)
  useEffect(() => setPhase(moonPhase(new Date())), [])
  if (!phase) return <span className={styles.navMoon} aria-hidden />
  const sentence = moonSentence(phase)
  return (
    <span className={styles.navMoon} role="img" aria-label={sentence} data-label={sentence}>
      <HalftoneMoon lit={phase.lit} cell={9} className={phase.cycle > 0.5 ? styles.waning : undefined} />
    </span>
  )
}
