/**
 * Organization single sign-on through the stub identity provider: a second Lullaby on loopback `http` (port 3106) that
 * the SSO organization points at (`[test_mode] allow_loopback_http_issuer`). The person leaves for the provider,
 * signs in there, and the handoff page finishes the app's request here. SAML stays in the Rust tests.
 */
import { IDP_ORIGIN, SSO_DOMAIN, SSO_ORG_SLUG, TEST_CODE } from '../env'
import { expect, test } from '../fixtures'
import { signUp } from '../fixtures/api'
import { Hosted } from '../fixtures/hosted'

/** From identify, through "Sign in with SSO" and the organization's identifier, to the provider's sign-in page. */
async function startSso(hosted: Hosted, url: string, slug = SSO_ORG_SLUG): Promise<void> {
  await hosted.open(url)
  await hosted.button('Sign in with SSO').click()
  await hosted.page.getByLabel('Organization identifier').fill(slug)
  await hosted.button('Continue with SSO').click()
}

test.describe('sso', () => {
  test('the person signs in at the provider and returns to the app', async ({ page, app, another, ip }) => {
    // The person has an account at the provider (a second Lullaby); the organization signs them in here from it.
    const identity = another('sso').replace('@example.test', `@${SSO_DOMAIN}`)
    await signUp(identity, { origin: IDP_ORIGIN, ip })
    const hosted = new Hosted(page)
    const req = app.request()
    await startSso(hosted, req.url)
    await page.waitForURL((u) => u.origin === IDP_ORIGIN)
    await hosted.identify(identity)
    await hosted.button('Use a code instead').click()
    await hosted.enterCode(TEST_CODE)
    const back = await app.returned(page, req)
    expect(back.error).toBeNull()
    expect((await app.exchange(req, back.code!)).access_token).toBeTruthy()
  })

  test('an address on the organization\'s domain is offered its single sign-on', async ({ page, app, another }) => {
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(another('member').replace('@example.test', `@${SSO_DOMAIN}`))
    await expect(hosted.heading('Sign in with your organization')).toBeVisible()
    await hosted.axe('sso/choice')
    await expect(hosted.button('Continue to your organization')).toBeVisible()
  })

  test('an organization that does not exist is refused on the page', async ({ page, app }) => {
    const hosted = new Hosted(page)
    await startSso(hosted, app.request().url, 'no-such-organization')
    await expect(hosted.alert).toBeVisible()
    expect(new URL(page.url()).origin).not.toBe(IDP_ORIGIN)
  })
})
