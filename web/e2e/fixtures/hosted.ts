/**
 * The hosted sign-in page as a person uses it, in one place. A step is found by its accessible names in English, and
 * `expectAt` checks where the flow is by `data-lx-page` (public, on the root) and `data-lx-step` (internal, on the card;
 * flows-and-contracts.md §1.4). Specs never write a CSS class.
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

  /** The page id (`data-lx-page`) and the step id (`data-lx-step`) the frame shows now. */
  async expectAt(page: string, step: string): Promise<void> {
    await expect(this.page.locator('[data-lx-part="root"]')).toHaveAttribute('data-lx-page', page)
    await expect(this.page.locator('[data-lx-part="card"]')).toHaveAttribute('data-lx-step', step)
  }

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
