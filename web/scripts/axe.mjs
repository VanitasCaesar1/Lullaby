// The accessibility pass shared by the screenshot harness (scripts/shots.mjs) and the browser suite (e2e/axe.ts):
// axe-core with the WCAG 2.2 A and AA tags, failing on serious and critical violations. What is known and tolerated
// is listed in tests/visual/axe-known.json by the callers; this file only finds the violations.
import { readFile } from 'node:fs/promises'
import { createRequire } from 'node:module'

export const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']

const axeSource = () => readFile(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')

/**
 * axe's serious and critical WCAG 2.2 A/AA violations on the page, as "rule: target" lines.
 * axe is evaluated in the page, not added as a script tag, so a page's Content-Security-Policy cannot refuse it.
 */
export async function axeViolations(page) {
  // Let entrances finish first: axe measures colour through opacity, and a card mid-rise (signin-frame.css `sf-rise`
  // starts at 0.4) reads as low contrast. Endless animations (a spinner, a skeleton's pulse) never finish, so they
  // are not waited for.
  await page.evaluate(() =>
    Promise.all(
      document
        .getAnimations()
        .filter((a) => Number.isFinite(Number(a.effect?.getComputedTiming().endTime)))
        .map((a) => a.finished.catch(() => undefined)),
    ),
  )
  if (!(await page.evaluate(() => typeof window.axe !== 'undefined'))) await page.evaluate(await axeSource())
  const result = await page.evaluate(
    (tags) => window.axe.run(document, { runOnly: { type: 'tag', values: tags }, resultTypes: ['violations'] }),
    AXE_TAGS,
  )
  return result.violations
    .filter((v) => v.impact === 'serious' || v.impact === 'critical')
    .flatMap((v) => v.nodes.map((n) => `${v.id}: ${n.target.join(' ').replace(/_r_[0-9a-z]+_/g, '_r_')}`))
}
