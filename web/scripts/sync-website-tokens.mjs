/* eslint-disable no-console */
// Pull treato-website's committed app/tokens.css into treato-auth.
//
//   npm run design:sync          read the website and rewrite src/styles/website-tokens.css
//   npm run design:sync:check    read the website and exit 1 if that file is stale
//
// Adapted from treato-clinic scripts/sync-website-tokens.mjs. The website is found via LULLABY_WEBSITE_DIR, else
// <parent of this repo>/treato-website. Only committed files are read (git show HEAD:app/tokens.css and
// HEAD:app/globals.css); other sessions keep uncommitted work in that repo. The Docker build never runs this:
// the generated CSS is committed, so the image needs no sibling repository.
import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { buildSnapshot, renderWebsiteCss } from './website-tokens-lib.mjs'

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const target = path.join(webRoot, 'src/styles/website-tokens.css')
const check = process.argv.includes('--check')

function git(dir, ...args) {
  return execFileSync('git', ['-C', dir, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
}

function findWebsite() {
  if (process.env.LULLABY_WEBSITE_DIR) return path.resolve(process.env.LULLABY_WEBSITE_DIR)
  const common = path.resolve(webRoot, git(webRoot, 'rev-parse', '--git-common-dir').trim())
  return path.resolve(path.dirname(common), '..', 'treato-website')
}

const websiteDir = findWebsite()
if (!existsSync(websiteDir)) {
  console.error(`treato-website not found at ${websiteDir}. Set LULLABY_WEBSITE_DIR.`)
  process.exit(2)
}

const css = git(websiteDir, 'show', 'HEAD:app/tokens.css')
const globalsCss = git(websiteDir, 'show', 'HEAD:app/globals.css')
const commit = git(websiteDir, 'log', '-1', '--format=%H', '--', 'app/tokens.css').trim()
const tailwindThemeCss = await readFile(path.join(webRoot, 'node_modules/tailwindcss/theme.css'), 'utf8')
const next = renderWebsiteCss(buildSnapshot({ css, commit, globalsCss, tailwindThemeCss }))

if (check) {
  const have = await readFile(target, 'utf8').catch(() => '')
  if (have !== next) {
    console.error('src/styles/website-tokens.css is stale against treato-website HEAD.')
    console.error('Run npm run design:sync, review the diff, and commit.')
    process.exit(1)
  }
  console.log(`Website tokens are in sync (treato-website ${commit.slice(0, 9)}).`)
} else {
  await writeFile(target, next)
  console.log(`Wrote src/styles/website-tokens.css from treato-website ${commit.slice(0, 9)}.`)
}
