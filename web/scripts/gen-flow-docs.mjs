#!/usr/bin/env node
// Writes site/content/docs/reference/flows.mdx from the flow definitions (docs/designs/flows-and-contracts.md §1.5, item 41):
// one plain-text diagram per flow, the exceptions to the defaults, the public
// page ids, and the server routes each flow calls, all read from `web/src/flows/`.
//
//   node scripts/gen-flow-docs.mjs            write the file
//   node scripts/gen-flow-docs.mjs --check    fail when the file is not what the definitions make
//
// `npm run check:contracts` runs the check; `npm run docs:flows` writes the file. The definitions are TypeScript with
// React components in them, so they are loaded through Vite's module loader, unbuilt (the build drops their
// `exceptions`, which exist for this page).
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const outFile = path.resolve(webRoot, '..', 'site', 'content', 'docs', 'reference', 'flows.mdx')
const check = process.argv.includes('--check')

/** `FLOW_LIST` and `PAGE_IDS`, from the sources. */
async function loadDefinitions() {
  const server = await createServer({
    root: webRoot,
    configFile: false,
    appType: 'custom',
    logLevel: 'error',
    server: { middlewareMode: true, hmr: false, watch: null },
    optimizeDeps: { noDiscovery: true, include: [] },
    resolve: { alias: { '@': path.join(webRoot, 'src') } },
    oxc: { jsx: { runtime: 'automatic' } },
  })
  try {
    const { FLOW_LIST } = await server.ssrLoadModule('/src/flows/index.ts')
    const { PAGE_IDS } = await server.ssrLoadModule('/src/lib/pages.ts')
    return { flows: FLOW_LIST, pageIds: PAGE_IDS }
  } finally {
    await server.close()
  }
}

// ── Words ──────────────────────────────────────────────────────────────────────────────────────────────────────

const cell = (text) => String(text).replaceAll('|', '\\|').replaceAll('\n', ' ')
const code = (text) => `\`${text}\``

/** An outcome's target as the reader meets it: a step, or an ending. */
function target(next) {
  if (!('end' in next)) return `[${next.step}]`
  if (next.end === 'continue') return `continue(${next.flow}${next.step ? `, ${next.step}` : ''})`
  if (next.end === 'failed') return `failed(${next.code})`
  return next.end
}

/** The outcomes a step maps, then the flow's defaults it does not override. */
function edgesOf(flow, step) {
  const own = Object.entries(step.on)
  const inherited = Object.entries(flow.defaults).filter(([outcome]) => !(outcome in step.on))
  return { own, inherited }
}

/** One plain-text diagram: a box per step, an arrow per outcome the step maps. */
function diagram(flow) {
  const lines = []
  for (const step of flow.steps) {
    const label = `${step.id}${step.component ? '' : '  (no screen)'}`
    const bar = `+${'-'.repeat(label.length + 2)}+`
    lines.push(bar, `| ${label} |`, bar)
    const { own } = edgesOf(flow, step)
    if (own.length === 0) lines.push('    (the flow\'s defaults only)')
    const width = Math.max(0, ...own.map(([o]) => o.length))
    for (const [outcome, next] of own) lines.push(`    ${outcome.padEnd(width)}  -->  ${target(next)}`)
    lines.push('')
  }
  if (flow.id === 'finish') lines.push('(entered by `signed_in` from every other flow, with an access token)', '')
  return lines.join('\n').trimEnd()
}

const yesNo = (value) => (value ? 'yes' : 'no')

function flowSection(flow, pageOf) {
  const out = []
  out.push(`## ${flow.id}`, '')
  const entries = flow.entries?.length ? `, or, for another page, ${flow.entries.map(code).join(', ')}` : ''
  out.push(`**Page id:** ${flow.page ? code(flow.page) : `none of its own; it takes the calling page's (${pageOf})`}. **Starts at:** ${code(flow.start)}${entries}.`)
  if (flow.needsToken) out.push('It refuses to start without an access token.')
  out.push('', '```text', diagram(flow), '```', '')

  const defaults = Object.entries(flow.defaults)
  if (defaults.length > 0) {
    out.push('Where an outcome a step does not map goes (the flow\'s default):', '')
    for (const [outcome, next] of defaults) out.push(`- ${code(outcome)} leads to ${code(target(next))}`)
    out.push('')
  }

  out.push('| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |', '|---|---|---|---|---|')
  for (const step of flow.steps) {
    const calls = step.routes.length > 0 ? step.routes.map(code).join('<br>') : 'none'
    const lost = step.resumable ? 'none' : `${code(step.lostState.goTo)}${step.lostState.notice ? ', with the notice' : ''}`
    out.push(`| ${code(step.id)} | ${step.component ? 'yes' : 'no'} | ${cell(calls)} | ${yesNo(step.resumable)} | ${cell(lost)} |`)
  }
  out.push('')

  // What the table cannot say per row: the steps that share a rule.
  const list = (steps) => steps.map((s) => code(s.id)).join(', ')
  const gated = flow.steps.filter((s) => s.captcha)
  const resend = flow.steps.filter((s) => s.timers?.resend)
  const lockout = flow.steps.filter((s) => s.timers?.lockout)
  if (gated.length > 0) out.push(`When the server asks for the security check (\`captcha_required\`), these steps run their call once more with the widget's token: ${list(gated)}.`, '')
  for (const s of resend) out.push(`${code(s.id)}: another code can be asked for ${s.timers.resend} seconds after the last was sent.`, '')
  if (lockout.length > 0) out.push(`These steps show the countdown from \`retry_after\` after a rate limit or a locked account, in place of the default text: ${list(lockout)}.`, '')

  const exceptions = flow.steps.flatMap((s) => Object.entries(s.exceptions ?? {}).map(([when, what]) => [s.id, when, what]))
  if (exceptions.length > 0) {
    out.push('Where a step differs from the defaults above:', '', '| Step | Case | What happens |', '|---|---|---|')
    for (const [id, when, what] of exceptions) out.push(`| ${code(id)} | ${cell(when)} | ${cell(what)} |`)
    out.push('')
  }
  return out.join('\n')
}

function routeTable(flows) {
  const rows = new Map()
  for (const flow of flows) {
    for (const step of flow.steps) {
      for (const route of step.routes) {
        const seen = rows.get(route) ?? []
        if (!seen.includes(flow.id)) seen.push(flow.id)
        rows.set(route, seen)
      }
    }
  }
  const sorted = [...rows].sort(([a], [b]) => a.localeCompare(b))
  return sorted.map(([route, ids]) => `| ${code(route)} | ${ids.map(code).join(', ')} |`)
}

function render({ flows, pageIds }) {
  const pageFlows = (id) => flows.filter((f) => f.page === id).map((f) => code(f.id)).join(', ') || 'none yet'
  const out = []
  out.push('---', 'title: "Hosted sign-in flows"', 'description: "The hosted sign-in pages run from flow definitions."', '---', '')
  out.push('<!-- Generated from the flow definitions in web/src/flows/ by web/scripts/gen-flow-docs.mjs. Do not edit by hand: change the definitions, then run `npm run docs:flows` in web/. `npm run check:contracts` fails when this file is out of date. -->', '')
  out.push(
    'The hosted sign-in pages run from flow definitions. A flow is a set of steps; each step says which server route it',
    'calls, where each answer leads, and whether it survives a refresh. This page is the map: one diagram per flow, the',
    'routes each one calls, and the cases where a step differs from the defaults. It is written for an operator reading',
    'the counters ([Sign-in counters](../operations/telemetry.mdx)) or a proxy log, and for a contributor changing a step.',
    '',
  )

  out.push('## Reading a diagram', '')
  out.push(
    'Each box is a step, written `family/name`. The arrows under it are the answers it maps: `-->` leads to a step in',
    'square brackets or to an ending. A step that maps nothing for an answer follows the flow\'s default for it (listed under',
    'each diagram), and if there is none it stays where it is and shows the answer\'s words.',
    '',
    '- **Answers.** `ok` is a 2xx answer that completes the step. `requires_mfa`, `enrollment_required`,',
    '  `password_change_required` and `mfa_prompt` are the other 2xx answers a sign-in can give. A refusal is its error',
    '  code ([Error codes](./errors.mdx)). `method:<name>` and `view:<name>` are not server words: the first is the',
    '  method an answer allows, the second a sub-view of a step.',
    '- **Endings.** `signed_in` hands over to `finish`, the stage after the token. `continue(flow, step)` hands over to',
    '  another flow. `redirected` leaves for another site: an organization\'s SSO, the app, the account pages.',
    '  `cancelled` and `failed(code)` end the flow where the person is.',
    '- **No access token before the second factor.** The server decides what a sign-in still needs, in a fixed order:',
    '  every flow that gets `requires_mfa` or `enrollment_required` continues into `mfa`, and only then is a token',
    '  issued and `finish` run.',
    '',
  )

  out.push('## What every step does', '')
  out.push(
    'These are the defaults. A step lists only its exceptions.',
    '',
    '| Case | What happens |',
    '|---|---|',
    '| Refresh | Only `identify/identifier`, the waiting steps (a sign-in link was sent; an invitation) and the first step of a page that needs nothing but what the person types or the address still holds (the recovery pages\' first steps, the device code) survive. Every other step needs the address, a code request or a short-lived token that the page no longer has, so it goes back to the sign-in start with "That took too long. Sign in again." A recovery step goes back to its page\'s first step with "That took too long. Start again."; the consent, device and setup pages start again from what their address or cookie still holds. |',
    '| Back and Forward | Move between steps. A step that cannot be restored goes to its lost-state target by replacing the entry, so Back never returns to it. Leaving a flow\'s first step (identify, the page an emailed link opens) replaces its entry instead of adding one, so Back from the sign-in\'s first entry leaves the sign-in. |',
    '| Back after the server accepted a step | Goes to the earlier step\'s lost-state target (for example, Back from the authenticator code does not return to the password). |',
    '| A second tab | Each tab is independent. |',
    '| A wrong code | Stays; shows the code\'s text; keeps the field focused. |',
    '| A rate limit or a locked account | Shows the code\'s text with a countdown from `retry_after`; the submit is off until it ends. The countdown is announced when it starts and at 10 seconds. |',
    '| A network failure | Keeps what was typed; shows the network message; allows a retry. |',
    '| A step change | Focus moves to the new step\'s heading, Back and Forward included. |',
    '| An ending that leaves | Uses `location.replace`, so Back from the app does not re-enter a finished sign-in. |',
    '',
    'The browser keeps `{ v, flow, step }` for each step and nothing else: no address, no token. After an upgrade, an',
    'unknown `v`, flow or step restarts the flow.',
    '',
  )

  out.push('## Page ids', '')
  out.push(
    'The page id is public: it is `data-lx-page` on the element that carries `data-lx-part="root"`, so custom CSS can',
    'scope a part to one page (`[data-lx-page="sign-in"] [data-lx-part="panel"]`; see [Branding](../operations/branding.mdx)).',
    'The step id is internal (`data-lx-step` on the card, for the browser suite) and may change in any release.',
    '',
    '| Page id | Flows that carry it |',
    '|---|---|',
    ...pageIds.map((id) => `| ${code(id)} | ${pageFlows(id)} |`),
    '',
    'The `mfa` page id is set while the `mfa` flow runs, on whichever page hosts it. `signed-out` is reserved.',
    '',
  )

  for (const flow of flows) out.push(flowSection(flow, 'the page of the flow that ended `signed_in`'))

  out.push('## Routes by flow', '')
  out.push('Every server route the flows call, from the steps\' definitions.', '', '| Route | Flows |', '|---|---|', ...routeTable(flows), '')
  return toMdx(`${out.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd()}\n`)
}

/**
 * The page is MDX (the documentation site, site/content/docs): outside code fences and code spans, `{`, `}` and `<`
 * are escaped so MDX reads them as text, `<br>` becomes `<br />`, and a line that is an HTML comment becomes an MDX
 * comment. The frontmatter at the top is left as it is.
 */
function toMdx(markdown) {
  const lines = markdown.split('\n')
  let fence = null
  let frontmatter = lines[0] === '---'
  return lines
    .map((line, i) => {
      if (frontmatter) {
        if (i > 0 && line === '---') frontmatter = false
        return line
      }
      const open = line.match(/^\s*(`{3,}|~{3,})/)
      if (fence) {
        if (open && open[1][0] === fence[0] && open[1].length >= fence.length && line.trim() === open[1]) fence = null
        return line
      }
      if (open) {
        fence = open[1]
        return line
      }
      const comment = line.match(/^\s*<!--(.*)-->\s*$/)
      if (comment) return `{/*${comment[1].replaceAll('*/', '* /')}*/}`
      return line
        .split(/(`+[^`]*`+)/)
        .map((part, j) =>
          j % 2 === 1
            ? part
            : part
                .replace(/<br\s*\/?>/g, '\u0000')
                .replaceAll('{', '\\{')
                .replaceAll('}', '\\}')
                .replaceAll('<', '&lt;')
                .replaceAll('\u0000', '<br />'),
        )
        .join('')
    })
    .join('\n')
}

const generated = render(await loadDefinitions())

if (check) {
  let current = ''
  try {
    current = readFileSync(outFile, 'utf8')
  } catch { /* missing: reported below */ }
  if (current !== generated) {
    console.error('site/content/docs/reference/flows.mdx is out of date with web/src/flows/. Run `npm run docs:flows` in web/ and commit the result.')
    process.exit(1)
  }
  console.log('site/content/docs/reference/flows.mdx matches the flow definitions')
} else {
  writeFileSync(outFile, generated)
  console.log(`wrote ${path.relative(path.resolve(webRoot, '..'), outFile)}`)
}
