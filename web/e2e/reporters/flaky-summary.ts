/**
 * Posts the tests that passed only on a retry to the run summary (`$GITHUB_STEP_SUMMARY`), so a flaky test is seen
 * and a person marks it `test.fixme` with an issue link. It changes no result: nothing is hidden automatically.
 */
import { appendFileSync } from 'node:fs'
import type { Reporter, TestCase, TestResult } from '@playwright/test/reporter'

export default class FlakySummary implements Reporter {
  private readonly flaky: string[] = []

  onTestEnd(test: TestCase, _result: TestResult): void {
    if (test.outcome() === 'flaky') this.flaky.push(`${test.parent.project()?.name ?? ''}: ${test.titlePath().slice(1).join(' > ')}`)
  }

  onEnd(): void {
    const file = process.env.GITHUB_STEP_SUMMARY
    if (!file) return
    const lines = this.flaky.length
      ? ['## Flaky browser tests', '', 'These passed only on a retry. Mark each `test.fixme` with a link to an issue.', '', ...this.flaky.map((t) => `- ${t}`), '']
      : ['## Flaky browser tests', '', 'None.', '']
    appendFileSync(file, `${lines.join('\n')}\n`)
  }
}
