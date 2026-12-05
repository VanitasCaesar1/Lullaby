/* eslint-disable no-console */
// Captures the real Lullaby screens for the bento (press/bento): the web app's own harness pieces (Vite dev server, WebKit,
// every API call answered from web/scripts/mocks, no backend) at 2x to 3x, edge to edge or cropped to one component.
//
//   node capture.mjs --web <path to a checkout's web/> --out <dir> [--only name,name] [shots.json]
//
// Needs the web app's node_modules (npm ci in <web>). Nothing in <web> is written. Each entry of shots.json:
//   { name, state?, url?, role?, locale?, width, height, scale, scheme?, selector?, pad?, clip?, css? }
// `css` is added to the page before the shot.
// `state` takes the url, role, locale, steps and api answers of that state in web/tests/visual/states.mjs; `selector`
// crops to the first element matching it (padded by `pad` CSS pixels); `clip` is {x, y, width, height} in CSS pixels.
import { mkdir, readFile } from 'node:fs/promises'
import net from 'node:net'
import path from 'node:path'
import { createRequire } from 'node:module'
import { pathToFileURL, fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const opt = (name, fallback) => (args.includes(name) ? args[args.indexOf(name) + 1] : fallback)
const webRoot = path.resolve(opt('--web', ''))
const outDir = path.resolve(opt('--out', path.join(here, 'captures')))
const only = opt('--only', '') ? opt('--only', '').split(',') : []
const shotsFile = args.filter((a, i) => !a.startsWith('--') && !['--web', '--out', '--only'].includes(args[i - 1])).pop() ?? path.join(here, 'shots.json')
if (!opt('--web', '')) throw new Error('give --web <path to web/>')

const req = createRequire(path.join(webRoot, 'package.json'))
const imp = (spec) => import(pathToFileURL(req.resolve(spec)).href)
const local = (rel) => import(pathToFileURL(path.join(webRoot, rel)).href)
const pw = await imp('@playwright/test')
const webkit = pw.webkit ?? pw.default.webkit
const { createServer } = await import(pathToFileURL(path.join(webRoot, 'node_modules/vite/dist/node/index.js')).href)
const { answer } = await local('scripts/mocks/index.mjs')
const { ADMIN_TOKEN, MEMBER_TOKEN, READ_ONLY_TOKEN, SUPPORT_TOKEN } = await local('scripts/mocks/fixtures.mjs')
const { createSession } = await local('scripts/mocks/session.mjs')
const { brandAsset, brandHead } = await local('scripts/mocks/branding.mjs')
const { signinRoutes } = await local('scripts/mocks/signin.mjs')
const { states } = await local('tests/visual/states.mjs')
const { VISUAL_DATE } = await local('scripts/mocks/clock.mjs')

const tokens = { admin: ADMIN_TOKEN, member: MEMBER_TOKEN, support: SUPPORT_TOKEN, read_only: READ_ONLY_TOKEN }
const stateByName = new Map(states.map((s) => [s.name, s]))

const freePort = () => new Promise((resolve, reject) => {
  const srv = net.createServer()
  srv.once('error', reject)
  srv.listen(0, '127.0.0.1', () => { const { port } = srv.address(); srv.close(() => resolve(port)) })
})

const shots = JSON.parse(await readFile(shotsFile, 'utf8')).filter((s) => !only.length || only.includes(s.name))
let server
let browser
const done = async (code) => { await browser?.close().catch(() => undefined); await server?.close().catch(() => undefined); process.exit(code) }
process.on('SIGINT', () => void done(130))
process.on('SIGTERM', () => void done(143))

try {
  const port = await freePort()
  server = await createServer({ root: webRoot, logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true, hmr: false } })
  await server.listen()
  const origin = `http://127.0.0.1:${port}`
  console.log(`vite dev server on ${origin} (stopped on exit)`)
  await mkdir(outDir, { recursive: true })
  browser = await webkit.launch({ headless: true })

  for (const shot of shots) {
    const st = shot.state ? stateByName.get(shot.state) : null
    if (shot.state && !st) throw new Error(`no state ${shot.state}`)
    const url = shot.url ?? st.url
    const role = shot.role ?? st?.role ?? 'anon'
    const locale = shot.locale ?? st?.locale ?? 'en'
    const context = await browser.newContext({
      viewport: { width: shot.width, height: shot.height },
      colorScheme: shot.scheme ?? 'light',
      deviceScaleFactor: shot.scale ?? 2,
      locale: locale === 'en' ? 'en-US' : `${locale}-IN`,
    })
    if (locale !== 'en') await context.addInitScript((l) => { try { localStorage.setItem('lullaby.locale', l) } catch { /* private mode */ } }, locale)
    const session = createSession(tokens[role] ?? '')
    await context.clock.setFixedTime(VISUAL_DATE)
    await context.route('**/*', async (route) => {
      const r = route.request()
      const u = new URL(r.url())
      if (u.origin !== origin) return route.abort()
      const type = r.resourceType()
      if (type === 'document') {
        const html = await (await fetch(`${origin}/index.html`)).text()
        const branded = html.replace('</head>', `${brandHead(u.pathname, u.searchParams.get('client_id'))}</head>`)
        return route.fulfill({ status: 200, contentType: 'text/html', body: await server.transformIndexHtml(u.pathname, branded) })
      }
      if (u.pathname.startsWith('/branding/assets/')) {
        const a = brandAsset(u.pathname)
        return a ? route.fulfill({ status: 200, contentType: a.contentType, body: a.body }) : route.fulfill({ status: 404, body: '' })
      }
      if (type === 'fetch' || type === 'xhr') {
        const key = `${r.method()} ${u.pathname}`
        if (st?.hold?.includes(key)) return undefined
        let body
        try { body = r.postDataJSON() } catch { body = undefined }
        const token = session.tokenOf(r.headers())
        let res = st?.api && key in st.api ? (st.api[key]?.status ? st.api[key] : { status: 200, body: st.api[key] }) : session.handle(r.method(), u.pathname, body)
        if (!res) for (const [m, pattern, handler] of signinRoutes) {
          if (m !== r.method()) continue
          const match = u.pathname.match(pattern)
          if (match) { res = handler(match, { token, body, search: u.search }); break }
        }
        res ??= answer(r.method(), u.pathname, token, u.search, body)
        if (!res) return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: 'not mocked' }) })
        return route.fulfill({ status: res.status, contentType: 'application/json', body: res.body === undefined ? undefined : JSON.stringify(res.body) })
      }
      return route.continue()
    })

    const page = await context.newPage()
    await page.goto(origin + url, { waitUntil: 'load' })
    await page.waitForLoadState('networkidle').catch(() => undefined)
    await page.evaluate(() => document.fonts.ready)
    await page.waitForTimeout(600)
    if (await page.locator('.sf').count()) await page.locator('.sf__card').first().waitFor({ state: 'visible', timeout: 10_000 }).catch(() => undefined)
    await page.evaluate(() => Promise.race([
      Promise.all(document.getAnimations().filter((a) => a.effect?.getTiming().iterations !== Infinity).map((a) => a.finished.catch(() => undefined))),
      new Promise((r) => setTimeout(r, 3000)),
    ])).catch(() => undefined)
    if (st?.steps) { await st.steps(page); await page.waitForTimeout(400) }
    await page.addStyleTag({ content: '*,*::before,*::after{caret-color:transparent!important;animation-play-state:paused!important;animation-delay:0s!important}' })
    if (shot.css) await page.addStyleTag({ content: shot.css })
    await page.evaluate(() => document.activeElement?.blur?.()) // the sign-in heading takes focus: no focus ring in a shot
    const file = path.join(outDir, `${shot.name}.png`)
    if (shot.selector) {
      // One selector, or several: the crop is the box that holds them all.
      const boxes = []
      for (const sel of [].concat(shot.selector)) {
        const box = await page.locator(sel).first().boundingBox()
        if (!box) throw new Error(`${shot.name}: nothing matches ${sel}`)
        boxes.push(box)
      }
      const x0 = Math.min(...boxes.map((b) => b.x))
      const y0 = Math.min(...boxes.map((b) => b.y))
      const x1 = Math.max(...boxes.map((b) => b.x + b.width))
      const y1 = Math.max(...boxes.map((b) => b.y + b.height))
      const pad = shot.pad ?? 0
      await page.screenshot({ path: file, clip: { x: Math.max(0, x0 - pad), y: Math.max(0, y0 - pad), width: x1 - x0 + 2 * pad, height: y1 - y0 + 2 * pad } })
    } else if (shot.clip) {
      await page.screenshot({ path: file, clip: shot.clip })
    } else {
      await page.screenshot({ path: file })
    }
    const landed = new URL(page.url()).pathname
    console.log(`${shot.name}: ${file} (landed ${landed})`)
    await context.close()
  }
  await done(0)
} catch (err) {
  console.error(err)
  await done(1)
}
