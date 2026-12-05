import type { Metadata } from 'next'
import Link from 'next/link'
import { Wordmark } from '@/components/logo'
import { NightSky } from '@/components/sky/night-sky'
import styles from './not-found.module.css'

export const metadata: Metadata = { title: 'Page not found' }

/** The 404: the landing page's night, with its closing sky behind a short note and two ways back. */
export default function NotFound() {
  return (
    <div className={`lx-night ${styles.page}`}>
      <NightSky variant="closing" />
      <header className={`${styles.col} ${styles.head}`}>
        <Link href="/" className={styles.brand} aria-label="Lullaby home">
          <Wordmark />
        </Link>
      </header>
      <main className={`${styles.col} ${styles.main}`}>
        <div className={styles.copy} data-sky-calm>
          <h1>Nothing here but the night.</h1>
          <p>This address does not lead to a page. It may be old, or mistyped.</p>
          <div className={styles.actions}>
            <Link href="/docs" className={`${styles.btn} ${styles.btnCream}`}>
              Go to the docs
            </Link>
            <Link href="/" className={`${styles.btn} ${styles.btnGhost}`}>
              Back to the start
            </Link>
          </div>
        </div>
      </main>
    </div>
  )
}
