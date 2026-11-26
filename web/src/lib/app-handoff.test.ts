import { describe, expect, it } from 'vitest'
import { HANDOFF_OPEN_MS, handoffApp, handoffView, heldHandoff, holdHandoff } from './app-handoff'

const LINK = 'treato-clinic://auth/callback?code=abc&state=xyz'

describe('handoffApp', () => {
  it('hands off only a listed desktop client, and only to its own scheme', () => {
    expect(handoffApp('treato-clinic-desktop', LINK)?.name).toBe('Treato Clinic')
    expect(handoffApp('treato-clinic-desktop', 'TREATO-CLINIC://auth/callback?code=a')?.name).toBe('Treato Clinic')
    expect(handoffApp('treato-clinic-desktop', 'https://clinic.treatoapp.com/cb?code=a')).toBeNull()
    expect(handoffApp('treato-clinic-desktop', 'javascript:alert(1)')).toBeNull()
    expect(handoffApp('treato-clinic-desktop', 'treato-health://cb?code=a')).toBeNull()
  })

  it('leaves every other client on the direct jump, custom scheme or not', () => {
    expect(handoffApp('treato-health', 'treato-health://cb?code=a')).toBeNull()
    expect(handoffApp('treato-clinic', LINK)).toBeNull()
    expect(handoffApp('', LINK)).toBeNull()
  })
})

describe('held hand-off', () => {
  it('keeps the link in memory for the page', () => {
    holdHandoff({ url: LINK, clientId: 'treato-clinic-desktop', at: 1 })
    expect(heldHandoff()).toEqual({ url: LINK, clientId: 'treato-clinic-desktop', at: 1 })
  })
})

describe('handoffView', () => {
  const at = 1_000_000
  const handoff = { url: LINK, clientId: 'treato-clinic-desktop', at }

  it('offers the app until shortly before the code expires', () => {
    expect(handoffView(handoff, at)).toBe('open')
    expect(handoffView(handoff, at + HANDOFF_OPEN_MS - 1)).toBe('open')
    expect(handoffView(handoff, at + HANDOFF_OPEN_MS)).toBe('expired')
  })

  it('says the app is being told when the link carries an error', () => {
    expect(handoffView({ ...handoff, url: 'treato-clinic://auth/callback?error=access_denied&state=x' }, at)).toBe('refused')
  })

  it('has nothing to offer when nothing is held', () => {
    expect(handoffView(null, at)).toBe('none')
  })
})
