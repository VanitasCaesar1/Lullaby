// Renders bento.html at 2x (3200 x 1800). Run from web/ so @playwright/test resolves:
//   cd web && node ../press/bento/render.mjs ../press/bento/bento.html ../press/bento/raw/bento@2x.png
import { createRequire } from 'node:module'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

// Playwright comes from the web/ folder this runs in.
const pw = await import(pathToFileURL(createRequire(path.join(process.cwd(), 'package.json')).resolve('@playwright/test')).href)
const webkit = pw.webkit ?? pw.default.webkit
const [html, out] = process.argv.slice(2)
const browser = await webkit.launch()
const page = await browser.newPage({ viewport: { width: 1600, height: 900 }, deviceScaleFactor: 2 })
await page.goto(pathToFileURL(path.resolve(html)).href, { waitUntil: 'load' })
await page.evaluate(() => document.fonts.ready)
await page.waitForTimeout(400)
await page.screenshot({ path: out })
await browser.close()
