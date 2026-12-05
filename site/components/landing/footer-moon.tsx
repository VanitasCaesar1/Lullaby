'use client'

import { useEffect, useState } from 'react'
import { moonPhase, moonSentence } from '@/components/sky/moon-phase'
import styles from './landing.module.css'

/**
 * Tonight's moon in words, the same sentence as the hero's note (components/sky/night-sky.tsx) and the header's moon.
 * Set after mount only: the page is a static export, and a date
 * baked in at build time would be wrong by the time anyone read it.
 */
export function FooterMoon() {
  const [text, setText] = useState('')
  useEffect(() => {
    setText(moonSentence(moonPhase(new Date())))
  }, [])
  return <p className={styles.footMoon}>{text}</p>
}
