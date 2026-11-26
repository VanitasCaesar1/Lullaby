/* eslint-disable no-console */
// Screenshot harness for Lullaby screens. WebKit headless (never Chrome), the Vite dev server on a free port,
// and every API call answered from scripts/mocks (page.route). There is no backend: never start one.
//
//   node scripts/shots.mjs --name <you> [options] <route> [<route> ...]
//
//   node scripts/shots.mjs --name auth-foundation /dashboard /account/profile@admin /universal-login
//
// A route may end in @admin, @support, @read_only, @member or @anon to choose who is signed in. Default: /dashboard* is admin,
// /account/* is member, everything else is signed out. The app keeps no token: it signs in with the HttpOnly session
// cookie, which mocks/session.mjs fakes per browser context (the context starts signed in as the role, and POST
// /web/session signs it in). The mock API answers /profile from that. The run fails a page that leaves a token in
// localStorage or sends an Authorization header.
//
// Options: --name <n>        output folder /tmp/<n>-shots/ (default: lullaby)
//          --widths 1280,768 --schemes light,dark --height 900
//          --no-full         the viewport only (default captures the whole scrolled page)
//          --click <text>    after the page loads, click the first element with exactly this text (repeat to click in order,
//                            e.g. --click Roles --click Edit); the screenshot is the result. Applies to every route given.
//          --out <dir>       override the output folder
// MOCK_BRAND=acme runs with a custom deployment brand ("Acme", navy, split layout); /universal-login?client_id=acme-web
// adds that app's own branding over it (scripts/mocks/branding.mjs).
// Output: <route>-<role>-<width>-<scheme>.png. The summary lists console errors and every unmocked API request:
// add those to scripts/mocks/.
import { mkdir, writeFile } from 'node:fs/promises'
import net from 'node:net'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { webkit } from '@playwright/test'
import { createServer } from 'vite'
import { answer } from './mocks/index.mjs'
import { ADMIN_TOKEN, MEMBER_TOKEN, READ_ONLY_TOKEN, SUPPORT_TOKEN } from './mocks/fixtures.mjs'
import { createSession } from './mocks/session.mjs'
import { brandAsset, brandHead } from './mocks/branding.mjs'

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

function parseArgs(argv) {
  const opts = { name: 'lullaby', widths: [1280, 768], schemes: ['light', 'dark'], height: 900, full: true, out: '', click: [], routes: [] }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--name') opts.name = argv[++i]
    else if (a === '--widths') opts.widths = argv[++i].split(',').map(Number)
    else if (a === '--schemes') opts.schemes = argv[++i].split(',')
    else if (a === '--height') opts.height = Number(argv[++i])
    else if (a === '--out') opts.out = argv[++i]
    else if (a === '--click') opts.click.push(argv[++i])
    else if (a === '--no-full') opts.full = false
    else if (a.startsWith('--')) throw new Error(`unknown option ${a}`)
    else opts.routes.push(a)
  }
  if (opts.routes.length === 0) throw new Error('give at least one route, e.g. /dashboard')
  opts.out ||= `/tmp/${opts.name}-shots`
  return opts
}

function parseRoute(spec) {
  const m = spec.match(/^(.*?)(?:@(admin|member|anon|support|read_only))?$/)
  const url = m[1]
  const pathname = url.split(/[?#]/)[0]
  const role = m[2] ?? (pathname.startsWith('/dashboard') ? 'admin' : pathname.startsWith('/account/') ? 'member' : 'anon')
  const slug = (pathname.replace(/^\/|\/$/g, '').replace(/\//g, '-') || 'root') + (url.includes('?') ? '-q' : '')
  return { url, pathname, role, slug }
}

/**
 * Wait until the page has something to show: the hosted sign-in card when the page has the frame (a cold Vite
 * server can reload the page once while it optimises dependencies), then every entrance animation finished.
 * Endless animations (spinners, skeleton pulses) are not waited for.
 */
async function settled(page) {
  if (await page.locator('.sf').count()) {
    await page.locator('.sf__card').first().waitFor({ state: 'visible', timeout: 10_000 }).catch(() => undefined)
  }
  await page
    .evaluate(() =>
      Promise.race([
        Promise.all(
          document
            .getAnimations()
            .filter((a) => a.effect?.getTiming().iterations !== Infinity)
            .map((a) => a.finished.catch(() => undefined)),
        ),
        new Promise((resolve) => setTimeout(resolve, 3000)),
      ]),
    )
    .catch(() => undefined)
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.once('error', reject)
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address()
      srv.close(() => resolve(port))
    })
  })
}

const opts = parseArgs(process.argv.slice(2))
const routes = opts.routes.map(parseRoute)
const tokens = { admin: ADMIN_TOKEN, member: MEMBER_TOKEN, support: SUPPORT_TOKEN, read_only: READ_ONLY_TOKEN }

let server
let browser
let closing = false
async function shutdown(code) {
  if (closing) return
  closing = true
  await browser?.close().catch(() => undefined)
  await server?.close().catch(() => undefined)
  process.exit(code)
}
process.on('SIGINT', () => void shutdown(130))
process.on('SIGTERM', () => void shutdown(143))

const unmocked = new Set()
const problems = []

try {
  const port = await freePort()
  server = await createServer({
    root: webRoot,
    logLevel: 'error',
    server: { host: '127.0.0.1', port, strictPort: true, hmr: false },
  })
  await server.listen()
  const origin = `http://127.0.0.1:${port}`
  console.log(`vite dev server on ${origin} (stopped on exit)`)

  await mkdir(opts.out, { recursive: true })
  browser = await webkit.launch({ headless: true })
  const written = []

  for (const scheme of opts.schemes) {
    for (const width of opts.widths) {
      for (const role of new Set(routes.map((r) => r.role))) {
        const context = await browser.newContext({
          viewport: { width, height: opts.height },
          colorScheme: scheme,
          deviceScaleFactor: 1,
          locale: 'en-US',
        })
        const session = createSession(tokens[role] ?? '')
        await context.route('**/*', async (route) => {
          const req = route.request()
          const url = new URL(req.url())
          if (url.origin !== origin) return route.abort() // no network outside the dev server
          const type = req.resourceType()
          if (type === 'document') {
            // The dev proxy would send /account/*, /device and friends to a backend that is not there.
            const html = await (await fetch(`${origin}/index.html`)).text()
            // The brand, injected as the server does (crates/api/src/brand_page.rs); MOCK_BRAND picks it.
            const branded = html.replace('</head>', `${brandHead(url.pathname, url.searchParams.get('client_id'))}</head>`)
            return route.fulfill({ status: 200, contentType: 'text/html', body: await server.transformIndexHtml(url.pathname, branded) })
          }
          if (url.pathname.startsWith('/branding/assets/')) {
            const asset = brandAsset(url.pathname)
            return asset ? route.fulfill({ status: 200, contentType: asset.contentType, body: asset.body }) : route.fulfill({ status: 404, body: '' })
          }
          if (type === 'fetch' || type === 'xhr') {
            if (req.headers().authorization) problems.push(`${req.method()} ${url.pathname} sent an Authorization header`)
            let body
            try { body = req.postDataJSON() } catch { body = undefined }
            const res = session.handle(req.method(), url.pathname, body)
              ?? answer(req.method(), url.pathname, session.tokenOf(req.headers()), url.search)
            if (!res) {
              unmocked.add(`${req.method()} ${url.pathname}`)
              return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: `not mocked: ${req.method()} ${url.pathname}` }) })
            }
            return route.fulfill({ status: res.status, contentType: 'application/json', body: res.body === undefined ? undefined : JSON.stringify(res.body) })
          }
          return route.continue()
        })

        for (const r of routes.filter((x) => x.role === role)) {
          const page = await context.newPage()
          const label = `${r.url} [${role} ${width} ${scheme}]`
          page.on('pageerror', (e) => problems.push(`${label} pageerror: ${e.message}`))
          page.on('console', (m) => {
            if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) problems.push(`${label} console: ${m.text().slice(0, 200)}`)
          })
          await page.goto(origin + r.url, { waitUntil: 'load' })
          await page.waitForLoadState('networkidle').catch(() => undefined)
          await page.evaluate(() => document.fonts.ready)
          await page.waitForTimeout(500)
          await settled(page)
          for (const text of opts.click) {
            await page.getByText(text, { exact: true }).first().click()
            await page.waitForTimeout(400)
          }
          const stored = await page.evaluate(() => Object.keys(localStorage).filter((k) => /token/i.test(k)))
          if (stored.length) problems.push(`${label} localStorage holds ${stored.join(', ')}`)
          const landed = new URL(page.url()).pathname
          if (landed !== r.pathname) problems.push(`${label} landed on ${landed} (a guard redirected it)`)
          if (opts.full) {
            const h = await page.evaluate(() => {
              const main = document.querySelector('main')
              return Math.max(document.documentElement.scrollHeight, main ? main.scrollHeight + main.getBoundingClientRect().top : 0)
            })
            if (h > opts.height) {
              await page.setViewportSize({ width, height: Math.min(h, 4000) })
              await page.waitForTimeout(250)
            }
          }
          const file = path.join(opts.out, `${r.slug}-${role}-${width}-${scheme}.png`)
          await page.screenshot({ path: file })
          written.push(file)
          await page.close()
        }
        await context.close()
      }
    }
  }

  console.log(`\n${written.length} screenshots in ${opts.out}:`)
  for (const f of written) console.log(`  ${f}`)
  if (unmocked.size) console.log(`\nUnmocked API requests (answered 404; add them to scripts/mocks/):\n${[...unmocked].map((u) => `  ${u}`).join('\n')}`)
  if (problems.length) console.log(`\nProblems:\n${[...new Set(problems)].map((p) => `  ${p}`).join('\n')}`)
  await writeFile(path.join(opts.out, 'summary.txt'), `${written.join('\n')}\n`)
  await shutdown(0)
} catch (err) {
  console.error(err)
  await shutdown(1)
}
