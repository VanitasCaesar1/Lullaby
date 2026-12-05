// The hero tile: the landing page's own sky, moon and headline, from the live site, without its lede and buttons
// (the bento writes its own line under the headline). Run from web/ so @playwright/test resolves:
//   cd web && node ../press/bento/hero.mjs ../press/bento/raw
import { createRequire } from 'node:module'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

// Playwright comes from the web/ folder this runs in.
const pw = await import(pathToFileURL(createRequire(path.join(process.cwd(), 'package.json')).resolve('@playwright/test')).href)
const webkit = pw.webkit ?? pw.default.webkit

const out = process.argv[2] ?? '.'
const browser = await webkit.launch()
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, colorScheme: 'dark' })
await page.goto('https://vanitascaesar1.github.io/lullaby/', { waitUntil: 'networkidle' })
await page.evaluate(() => document.fonts.ready)
await page.waitForTimeout(2500)
await page.evaluate(() => {
  const lede = [...document.querySelectorAll('p')].find((e) => e.textContent.includes('The sign-in service'))
  if (lede) lede.style.visibility = 'hidden'
  const cta = [...document.querySelectorAll('a')].find((e) => e.textContent.trim().startsWith('Quick start') && e.getBoundingClientRect().top > 300)
  if (cta) cta.parentElement.style.visibility = 'hidden'
  const nav = document.querySelector('header, nav')
  if (nav) nav.style.visibility = 'hidden'
})
await page.waitForTimeout(300)
await page.screenshot({ path: `${out}/hero.png`, clip: { x: 60, y: 120, width: 1380, height: 780 } })
await browser.close()
