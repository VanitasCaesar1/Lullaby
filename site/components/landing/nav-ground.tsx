'use client'

import { useEffect } from 'react'
import styles from './landing.module.css'

/**
 * Gives the fixed header its ground once the page has scrolled past the hero's first 120px. It renders a 1px sentinel
 * and watches it; the header (id `site-nav`) gets a `data-ground` attribute that the stylesheet reacts to. Without
 * JavaScript the header simply stays clear.
 */
export function NavGround() {
  useEffect(() => {
    const sentinel = document.getElementById('nav-sentinel')
    const header = document.getElementById('site-nav')
    if (!sentinel || !header) return
    const observer = new IntersectionObserver(([entry]) => {
      header.toggleAttribute('data-ground', entry ? !entry.isIntersecting : false)
    })
    observer.observe(sentinel)
    return () => observer.disconnect()
  }, [])
  return <div id="nav-sentinel" className={styles.sentinel} aria-hidden />
}
