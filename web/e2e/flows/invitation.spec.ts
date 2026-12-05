/**
 * An organization invitation (`/invite/:token`): the emailed link sends a signed-out person to sign in, then accepts
 * the invitation for the account they signed in with. A different account is told so.
 */
import { DROPS_SECURE_COOKIES, dropsSecureCookiesOnLocalhost } from '../env'
import { expect, test } from '../fixtures'
import { call } from '../fixtures/api'
import { Hosted } from '../fixtures/hosted'

test.describe('invitation', () => {
  test.skip(({ browserName }) => dropsSecureCookiesOnLocalhost(browserName), DROPS_SECURE_COOKIES)

  async function invite(owner: { tokens: { access_token: string } }, inviteeEmail: string, ip: string, mailbox: import('../capture').Mailbox) {
    const since = Date.now() - 500
    const suffix = Math.random().toString(36).slice(2, 8)
    const org = await call('/organizations', { name: `Org ${suffix}`, slug: `org-${suffix}` }, { bearer: owner.tokens.access_token, ip })
    const orgId: string = org.id ?? org.organization?.id
    await call(`/organizations/${orgId}/invitations`, { identifier: inviteeEmail, kind: 'email', roles: ['member'] }, { bearer: owner.tokens.access_token, ip })
    return mailbox.link(inviteeEmail, '/invite/', since)
  }

  test('a signed-out invitee signs in and joins the organization', async ({ page, account, another, ip, mailbox }) => {
    const owner = await account()
    const invitee = await account({ email: another('invitee') })
    const link = await invite(owner, invitee.email, ip, mailbox)
    const hosted = new Hosted(page)
    await page.goto(link)
    await expect(hosted.identifier).toBeVisible()
    await hosted.identify(invitee.email)
    await hosted.signInWithPassword(invitee.password)
    await expect(hosted.heading(/You joined/)).toBeVisible()
    await hosted.axe('invitation/joined')
  })

  test('an invitation sent to another address is refused for the signed-in account', async ({ page, account, another, ip, mailbox }) => {
    const owner = await account()
    const invitee = await account({ email: another('invitee') })
    const stranger = await account({ email: another('stranger') })
    const link = await invite(owner, invitee.email, ip, mailbox)
    const hosted = new Hosted(page)
    await page.goto(link)
    await hosted.identify(stranger.email)
    await hosted.signInWithPassword(stranger.password)
    await expect(hosted.heading('Wrong account')).toBeVisible()
    await expect(hosted.button('Sign in with another account')).toBeVisible()
  })

  test('an invitation that does not exist says so', async ({ page, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await page.goto('/invite/not-a-real-invitation-token')
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await expect(hosted.heading("This invitation doesn't work")).toBeVisible()
  })
})
