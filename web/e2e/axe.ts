/**
 * The accessibility pass of the suite: axe-core on the page as it is right now, WCAG 2.2 A and AA, failing on
 * serious and critical violations. It reuses `axeViolations` from `scripts/axe.mjs` (the screenshot harness uses the
 * same function) and the list of known, tolerated violations in `tests/visual/axe-known.json`.
 */
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { expect, type Page } from '@playwright/test'
import { axeViolations } from '../scripts/axe.mjs'
import { WEB_ROOT } from './env'

let known: string[] | null = null

/** The known list holds "<state label> <rule>: <target>" lines; a step has no state label, so match the tail. */
function isKnown(violation: string): boolean {
  known ??= JSON.parse(readFileSync(path.join(WEB_ROOT, 'tests/visual/axe-known.json'), 'utf8')) as string[]
  return known.some((k) => k === violation || k.endsWith(` ${violation}`))
}

/** Fails the test with the rule and target of each serious or critical violation that is not known. */
export async function expectNoAxeViolations(page: Page, step: string): Promise<void> {
  const found = (await axeViolations(page)).filter((v) => !isKnown(v))
  expect(found, `axe (WCAG 2.2 A and AA, serious or critical) on ${step}`).toEqual([])
}
