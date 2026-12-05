import { existsSync, readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'

/*
  Numbers the landing page quotes about the repository, counted when the page is built so they are never stale and
  never rounded. Server only: this module reads the file system, so import it from a server component and nowhere
  else. `next dev` and `next build` both run with the working directory at site/, one level below the repository.
*/

export interface RepoFacts {
  rustTests: number
  errorCodes: number
  browserSuites: number
  /** False when the repository was not on disk and the constants below stand in; the page then drops its footnote. */
  counted: boolean
}

/** The counts as of this writing, used only when the repository is not next to the site. */
const fallback: RepoFacts = { rustTests: 2993, errorCodes: 572, browserSuites: 11, counted: false }

function rustFiles(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'target' || entry.name === 'node_modules') continue
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...rustFiles(full))
    else if (entry.name.endsWith('.rs')) out.push(full)
  }
  return out
}

let cached: RepoFacts | undefined

export function repoFacts(): RepoFacts {
  if (cached) return cached
  try {
    const root = path.resolve(process.cwd(), '..')
    const crates = path.join(root, 'crates')
    const errors = path.join(root, 'contracts', 'errors.json')
    const flows = path.join(root, 'web', 'e2e', 'flows')
    if (!existsSync(crates) || !existsSync(errors) || !existsSync(flows)) return (cached = fallback)

    let rustTests = 0
    for (const file of rustFiles(crates)) {
      rustTests += readFileSync(file, 'utf8').match(/#\[(?:tokio::)?test\b/g)?.length ?? 0
    }
    const errorCodes = (JSON.parse(readFileSync(errors, 'utf8')) as unknown[]).length
    const browserSuites = readdirSync(flows).filter((name) => name.endsWith('.spec.ts')).length
    if (rustTests === 0 || errorCodes === 0 || browserSuites === 0) return (cached = fallback)
    return (cached = { rustTests, errorCodes, browserSuites, counted: true })
  } catch {
    return (cached = fallback)
  }
}
