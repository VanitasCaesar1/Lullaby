'use client'

import { useEffect, useRef, useState } from 'react'
import { CheckIcon, CopyIcon } from './icons'
import styles from './landing.module.css'

/**
 * Copies `text`. The icon and word change in place for two seconds; a separate live region says "Copied" to screen
 * readers, so the visible word can be hidden on narrow screens without losing the announcement.
 */
export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  async function copy() {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      clearTimeout(timer.current)
      timer.current = setTimeout(() => setCopied(false), 2000)
    } catch {
      // The clipboard can be refused (an insecure origin, a denied permission); the text stays selectable.
    }
  }
  return (
    <button type="button" className={styles.copy} onClick={copy} aria-label={label} data-copied={copied ? '' : undefined}>
      <span className={styles.copyIcons} aria-hidden>
        <CopyIcon className={styles.copyIdle} />
        <CheckIcon className={styles.copyDone} />
      </span>
      <span className={styles.copyWords} aria-hidden>
        <span className={styles.copyIdle}>Copy</span>
        <span className={styles.copyDone}>Copied</span>
      </span>
      <span role="status" className={styles.srOnly}>
        {copied ? 'Copied' : ''}
      </span>
    </button>
  )
}

/**
 * A code file's scrolling body. It takes focus so the keyboard can scroll it, and carries `data-more` while there is
 * code beyond its right edge, which the stylesheet turns into a 32px fade. The HTML is Shiki's output for constant
 * strings in this repository, rendered on the server, so the page reads without JavaScript.
 */
export function ScrollRegion({ label, html }: { label: string; html: string }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    const update = () => el.toggleAttribute('data-more', el.scrollWidth - el.clientWidth - el.scrollLeft > 1)
    update()
    const observer = new ResizeObserver(update)
    observer.observe(el)
    el.addEventListener('scroll', update, { passive: true })
    return () => {
      observer.disconnect()
      el.removeEventListener('scroll', update)
    }
  }, [])
  return (
    <div
      ref={ref}
      className={styles.fileBody}
      role="region"
      aria-label={label}
      tabIndex={0}
      dangerouslySetInnerHTML={{ __html: html }}
    />
  )
}
