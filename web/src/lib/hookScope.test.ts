import { describe, expect, it } from 'vitest'
import { hookOwner, hooksIn } from './hookScope'

import type { HookSubscription } from './api-helpers'

const base = { url: 'https://hooks.example.com', events: [], include_pii: false, enabled: true, description: null, created_at: '', updated_at: '' }
const platform: HookSubscription = { ...base, id: 'p', organization_id: null }
const absent: HookSubscription = { ...base, id: 'a' }
const org: HookSubscription = { ...base, id: 'o', organization_id: '0b6c5f7a-1111-4222-8333-444455556666' }

describe('hookScope', () => {
  it('a webhook with an organization id is the organization\'s', () => {
    expect(hookOwner(platform)).toBe('platform')
    expect(hookOwner(absent)).toBe('platform')
    expect(hookOwner(org)).toBe('organization')
  })
  it('filters the console list by owner', () => {
    const all = [platform, org, absent]
    expect(hooksIn(all, 'all')).toHaveLength(3)
    expect(hooksIn(all, 'platform')).toEqual([platform, absent])
    expect(hooksIn(all, 'organization')).toEqual([org])
  })
})
