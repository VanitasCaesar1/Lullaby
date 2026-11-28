/**
 * The hosted sign-in page as a person uses it, in one place. Until `data-lx-step` exists (flows-and-contracts.md item 38) a
 * step is found by its accessible names in English; item 42 swaps these locators for `data-lx-step` and
 * `data-lx-page`, and only this file changes. Specs never write a CSS class.
 */
import { expect, type Locator, type Page } from '@playwright/test'
import { expectNoAxeViolations } from '../axe'

export class Hosted {
  constructor(readonly page: Page) {}

  // ── Locators ─────────────────────────────────────────────────────────────────────────────────────────────────

  get identifier(): Locator { return this.page.getByLabel('Phone number or email address') }
  get codeField(): Locator { return this.page.getByLabel('6-digit verification code') }
  get passwordField(): Locator { return this.page.getByLabel('Password', { exact: true }) }
  get alert(): Locator { return this.page.getByRole('alert') }
  button(name: string | RegExp): Locator { return this.page.getByRole('button', { name }) }
  /** The step's heading: what a person reads to know where they are. */
  heading(name: string | RegExp): Locator { return this.page.getByRole('heading', { name }) }

  // ── Steps ────────────────────────────────────────────────────────────────────────────────────────────────

  /** Open the app's `/authorize` request and wait for the identify step. */
  async open(url: string): Promise<void> {
    await this.page.goto(url)
    await expect(this.identifier).toBeVisible()
  }

  async identify(identifier: string): Promise<void> {
    await this.identifier.fill(identifier)
    await this.button('Continue').click()
  }

  async enterCode(code: string): Promise<void> {
    await this.codeField.fill(code)
  }

  async signInWithPassword(password: string): Promise<void> {
    await this.passwordField.fill(password)
    await this.button('Sign in').click()
  }

  /** The sign-up step: name (optional), password and its confirmation, then Create account. */
  async register({ name, password, confirm = password }: { name?: string; password: string; confirm?: string }): Promise<void> {
    if (name) await this.page.getByLabel('Full name (optional)').fill(name)
    await this.page.getByLabel('New password', { exact: true }).fill(password)
    await this.page.getByLabel('Confirm password').fill(confirm)
    await this.button('Create account').click()
  }

  /** The step an axe pass names. */
  async axe(step: string): Promise<void> {
    await expectNoAxeViolations(this.page, step)
  }
}
