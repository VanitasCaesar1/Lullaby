/* eslint-disable no-console */
// Throwaway (console agent): dialogs, sheets and tabs of the admin console. Not committed.
import { mkdir } from 'node:fs/promises'
import net from 'node:net'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { webkit } from '@playwright/test'
import { createServer } from 'vite'
import { answer } from './mocks/index.mjs'
import { ADMIN_TOKEN, MEMBER_TOKEN } from './mocks/fixtures.mjs'
import { createSession } from './mocks/session.mjs'
import { VISUAL_DATE } from './mocks/clock.mjs'

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const out = '/tmp/w2c-shots/states'
const tab = (n) => async (p) => { await p.getByRole('tab', { name: n }).click(); await p.waitForTimeout(500) }
const btn = (n, exact = true) => async (p) => { await p.getByRole('button', { name: n, exact }).first().click(); await p.waitForTimeout(500) }
const seq = (...fns) => async (p) => { for (const f of fns) await f(p) }

const scenarios = [
  { name: 'stepup-rotate', url: '/dashboard/applications', run: async (p) => { await p.getByRole('button', { name: /^Rotate secret of/ }).first().click(); await p.waitForTimeout(500) } },
  { name: 'stepup-suspend', url: '/dashboard/users', run: async (p) => { await p.getByRole('button', { name: /^Suspend / }).first().click(); await p.waitForTimeout(400); await p.getByRole('textbox').first().fill('Repeated failed sign-ins'); await p.waitForTimeout(300) } },
  { name: 'stepup-code', url: '/dashboard/secrets', run: async (p) => { await p.getByRole('button', { name: 'Rotate now' }).click(); await p.waitForTimeout(400); await p.getByRole('radio', { name: 'SMS or email' }).click(); await p.waitForTimeout(300); await p.getByRole('button', { name: 'Send code' }).click(); await p.waitForTimeout(500) } },
  { name: 'mfa-required', url: '/account/security?mfa=required', run: async () => {} },
]

const only = process.argv[2]
const port = await new Promise((res) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => res(port)) }) })
const server = await createServer({ root: webRoot, logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true, hmr: false } })
await server.listen()
const origin = `http://127.0.0.1:${port}`
await mkdir(out, { recursive: true })
const browser = await webkit.launch({ headless: true })
const tokens = { admin: ADMIN_TOKEN, member: MEMBER_TOKEN }
const problems = []
const unmocked = new Set()
try {
  for (const scheme of ['light', 'dark']) for (const width of [1280, 768]) {
    for (const role of ['admin']) {
      const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: scheme, locale: 'en-US' })
      const session = createSession(tokens[role])
      await context.clock.setFixedTime(VISUAL_DATE) // the moon and the mocks' timestamps: one fixed night (mocks/clock.mjs)
      await context.route('**/*', async (route) => {
        const req = route.request(); const url = new URL(req.url())
        if (url.origin !== origin) return route.abort()
        const type = req.resourceType()
        if (type === 'document') {
          const html = await (await fetch(`${origin}/index.html`)).text()
          return route.fulfill({ status: 200, contentType: 'text/html', body: await server.transformIndexHtml(url.pathname, html) })
        }
        if (type === 'fetch' || type === 'xhr') {
          let body
          try { body = req.postDataJSON() } catch { body = undefined }
          const res = session.handle(req.method(), url.pathname, body) ?? answer(req.method(), url.pathname, session.tokenOf(req.headers()))
          if (!res) { unmocked.add(`${req.method()} ${url.pathname}`); return route.fulfill({ status: 404, contentType: 'application/json', body: '{"error":"not mocked"}' }) }
          return route.fulfill({ status: res.status, contentType: 'application/json', body: res.body === undefined ? undefined : JSON.stringify(res.body) })
        }
        return route.continue()
      })
      for (const sc of scenarios.filter((s) => (!only || s.name.includes(only)))) {
        if (width === 768 && !/stepup-rotate|mfa-required/.test(sc.name)) continue
        const page = await context.newPage()
        page.on('pageerror', (e) => problems.push(`${sc.name} pageerror: ${e.message}`))
        page.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) problems.push(`${sc.name} console: ${m.text().slice(0, 200)}`) })
        await page.goto(origin + sc.url, { waitUntil: 'load' })
        await page.waitForLoadState('networkidle').catch(() => undefined)
        await page.evaluate(() => document.fonts.ready)
        await page.waitForTimeout(500)
        try { await sc.run(page) } catch (e) { problems.push(`${sc.name} step failed: ${String(e).slice(0, 160)}`) }
        const h = await page.evaluate(() => { const m = document.querySelector('main'); return m ? m.scrollHeight + m.getBoundingClientRect().top : 900 })
        if (h > 900 && /user-|org-sheet|groups-detail|apps-form|webhooks-form/.test(sc.name) === false && false) { await page.setViewportSize({ width, height: Math.min(h, 3000) }); await page.waitForTimeout(250) }
        await page.screenshot({ path: path.join(out, `${sc.name}-${width}-${scheme}.png`) })
        await page.close()
      }
      await context.close()
    }
  }
  if (unmocked.size) console.log('Unmocked:', [...unmocked])
  console.log('Problems:', [...new Set(problems)])
} finally {
  await browser.close(); await server.close(); process.exit(0)
}
