import { codeToHtml } from 'shiki'
import { lullabyNight } from '@/lib/shiki-themes'
import { CopyButton, ScrollRegion } from './copy-button'
import styles from './landing.module.css'

interface ListedFile {
  name: string
  lang: string
  code: string
  /** Marks command lines with a prompt, set with CSS so it is never selected or copied. */
  shell?: boolean
}

/**
 * Files of code read top to bottom in one frame, highlighted at build time. Nothing is hidden behind a tab, so it
 * works without JavaScript (only the copy buttons need it) and a phone shows all of it.
 */
export async function CodeListing({ label, files }: { label: string; files: ListedFile[] }) {
  const rendered = await Promise.all(
    files.map(async (file) => {
      const lines = file.code.split('\n')
      const html = await codeToHtml(file.code, {
        lang: file.lang,
        theme: lullabyNight,
        transformers: [
          {
            // The scrolling wrapper takes focus; shiki's own tabindex on the pre would be a second stop.
            pre(node) {
              delete node.properties.tabindex
            },
            line(node, line) {
              if (!file.shell) return
              const continued = (lines[line - 2] ?? '').trimEnd().endsWith('\\')
              // A comment line is not a command: no prompt.
              if (!continued && (lines[line - 1] ?? '').startsWith('#')) return
              this.addClassToHast(node, continued ? 'lx-cont' : 'lx-cmd')
            },
          },
        ],
      })
      return { ...file, html }
    }),
  )
  return (
    <div className={styles.listing} role="group" aria-label={label}>
      {rendered.map((file) => (
        <section key={file.name} className={styles.file}>
          <header className={styles.fileHead}>
            <h3 className={styles.fileName}>{file.name}</h3>
            <CopyButton text={file.code} label={`Copy ${file.name}`} />
          </header>
          <ScrollRegion label={file.name} html={file.html} />
        </section>
      ))}
    </div>
  )
}
