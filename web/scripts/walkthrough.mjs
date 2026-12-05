/* eslint-disable no-console */
// Records short walkthrough videos of the web app (WebKit headless, mocked API, same mocks as shots.mjs).
// Nothing reaches a backend: every API call is answered from scripts/mocks/.
//
//   node scripts/walkthrough.mjs [--name walkthrough] [--only signin|account|console] [--scheme light|dark]
//
// Writes /tmp/<name>-videos/<flow>-<scheme>.webm, plus .mp4 when ffmpeg is on PATH.
import { execFileSync } from 'node:child_process'
import { mkdir, readdir, rename, rm } from 'node:fs/promises'
import net from 'node:net'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { webkit } from '@playwright/test'
import { createServer } from 'vite'
import { answer } from './mocks/index.mjs'
import { signinRoutes } from './mocks/signin.mjs'
import { ADMIN_TOKEN, MEMBER_TOKEN } from './mocks/fixtures.mjs'
import { createSession } from './mocks/session.mjs'
import { VISUAL_DATE } from './mocks/clock.mjs'

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const args = process.argv.slice(2)
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d)
const name = opt('--name', 'walkthrough')
const only = opt('--only', '')
const scheme = opt('--scheme', 'light')
const out = `/tmp/${name}-videos`
const size = { width: 1280, height: 800 }

const beat = (p, ms = 900) => p.waitForTimeout(ms)
const type = async (p, label, value) => {
  const field = p.getByLabel(label, { exact: true })
  await field.click()
  await field.pressSequentially(value, { delay: 60 })
}
const press = (p, name) => p.getByRole('button', { name, exact: true }).first().click()
const nav = (p, name) => p.getByRole('link', { name, exact: true }).first().click()

/** [flow, start url, token, steps] */
const flows = [
  ['signin', '/universal-login', null, async (p) => {
    await beat(p, 1200)
    await type(p, 'Phone number or email address', 'asha@example.com')
    await press(p, 'Continue'); await beat(p, 1400)
    await type(p, 'Password', 'wrong')
    await press(p, 'Sign in'); await beat(p, 1800)
    await p.getByLabel('Password', { exact: true }).fill('')
    await type(p, 'Password', 'mfa')
    await press(p, 'Sign in'); await beat(p, 1600)
    await press(p, 'Use backup code'); await beat(p, 1400)
    await p.goto(p.url().split('/universal-login')[0] + '/universal-login'); await beat(p, 1000)
    await type(p, 'Phone number or email address', '+14155550111')
    await press(p, 'Continue'); await beat(p, 1400)
    await p.getByLabel('6-digit verification code').pressSequentially('000000', { delay: 120 }); await beat(p, 1800)
  }],
  ['account', '/account/profile', MEMBER_TOKEN, async (p) => {
    await beat(p, 1400)
    for (const link of ['Security', 'Sessions', 'Connected apps', 'Trusted devices', 'Recovery', 'Sign-in history', 'Organizations']) {
      await nav(p, link); await beat(p, 1500)
      await p.mouse.wheel(0, 400); await beat(p, 600); await p.mouse.wheel(0, -400)
    }
    await p.getByRole('button', { name: 'Manage', exact: true }).or(p.getByRole('link', { name: 'Manage', exact: true })).first().click().catch(() => undefined); await beat(p, 1500)
    for (const tab of ['Invitations', 'Security', 'Members']) {
      await p.getByRole('tab', { name: tab, exact: true }).click().catch(() => undefined); await beat(p, 1100)
    }
  }],
  ['console', '/dashboard', ADMIN_TOKEN, async (p) => {
    await beat(p, 1800)
    await nav(p, 'Users'); await beat(p, 1400)
    await p.getByRole('searchbox').or(p.getByPlaceholder(/Search by email/)).first().pressSequentially('sofia', { delay: 90 }); await beat(p, 1600)
    await p.getByPlaceholder(/Search by email/).fill(''); await beat(p, 1200)
    await p.getByRole('button', { name: 'Next' }).click().catch(() => undefined); await beat(p, 1200)
    await nav(p, 'Organizations'); await beat(p, 1400)
    await p.getByText('Northwind Traders', { exact: true }).first().click().catch(() => undefined); await beat(p, 1800)
    await p.keyboard.press('Escape'); await beat(p, 800)
    for (const link of ['Applications', 'Global sessions', 'Security events', 'Audit logs', 'Settings']) {
      await nav(p, link); await beat(p, 1500)
    }
  }],
]

const freePort = () => new Promise((res, rej) => {
  const s = net.createServer(); s.once('error', rej)
  s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => res(port)) })
})

let server
let browser
const problems = []
try {
  const port = await freePort()
  server = await createServer({ root: webRoot, logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true, hmr: false } })
  await server.listen()
  const origin = `http://127.0.0.1:${port}`
  await mkdir(out, { recursive: true })
  browser = await webkit.launch({ headless: true })

  for (const [flow, url, token, steps] of flows.filter(([f]) => !only || f === only)) {
    const tmp = path.join(out, `.${flow}`)
    await rm(tmp, { recursive: true, force: true })
    const context = await browser.newContext({ viewport: size, colorScheme: scheme, locale: 'en-US', recordVideo: { dir: tmp, size } })
    const session = createSession(token ?? '')
    await context.clock.setFixedTime(VISUAL_DATE) // the moon and the mocks' timestamps: one fixed night (mocks/clock.mjs)
    await context.route('**/*', async (route) => {
      const req = route.request()
      const u = new URL(req.url())
      if (u.origin !== origin) return route.abort()
      const kind = req.resourceType()
      if (kind === 'document') {
        const html = await (await fetch(`${origin}/index.html`)).text()
        return route.fulfill({ status: 200, contentType: 'text/html', body: await server.transformIndexHtml(u.pathname, html) })
      }
      if (kind === 'fetch' || kind === 'xhr') {
        const bearer = session.tokenOf(req.headers())
        let body
        try { body = req.postDataJSON() } catch { body = undefined }
        let res = session.handle(req.method(), u.pathname, body)
        if (!res) for (const [m, pattern, handler] of signinRoutes) {
          if (m !== req.method()) continue
          const match = u.pathname.match(pattern)
          if (match) { res = handler(match, { token: bearer, body, search: u.search }); break }
        }
        res ??= answer(req.method(), u.pathname, bearer)
        if (!res) return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: 'not mocked' }) })
        return route.fulfill({ status: res.status, contentType: 'application/json', body: res.body === undefined ? undefined : JSON.stringify(res.body) })
      }
      return route.continue()
    })
    const page = await context.newPage()
    page.setDefaultTimeout(5000) // a missing control fails fast instead of freezing the video for 30 s
    page.on('pageerror', (e) => problems.push(`${flow} pageerror: ${e.message}`))
    try {
      await page.goto(origin + url, { waitUntil: 'load' })
      await page.evaluate(() => document.fonts.ready)
      await steps(page)
      await beat(page, 800)
    } catch (err) {
      problems.push(`${flow} step failed: ${String(err.message).split('\n')[0]}`)
    }
    await context.close()
    const [video] = (await readdir(tmp)).filter((f) => f.endsWith('.webm'))
    const webm = path.join(out, `${flow}-${scheme}.webm`)
    await rename(path.join(tmp, video), webm)
    await rm(tmp, { recursive: true, force: true })
    try {
      execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-i', webm, '-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-movflags', '+faststart', webm.replace(/\.webm$/, '.mp4')])
    } catch { /* no ffmpeg: the .webm stays */ }
    console.log(`${flow}: ${webm}`)
  }
  if (problems.length) console.log(`Problems:\n${problems.map((x) => `  ${x}`).join('\n')}`)
} catch (err) {
  console.error(err)
  process.exitCode = 1
} finally {
  await browser?.close().catch(() => undefined)
  await server?.close().catch(() => undefined)
  process.exit(process.exitCode ?? 0)
}
