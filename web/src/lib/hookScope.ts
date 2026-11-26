/**
 * Whose a webhook is, in the console list (`pages/dashboard/Webhooks.tsx`). A platform webhook has no `organization_id`;
 * an organization's has one, and a platform administrator may only suspend, lift and delete it (the server answers
 * `403 org_webhook_read_only` to anything else), so the page offers nothing more.
 */
import type { HookSubscription } from '@/lib/api-helpers'

export type HookOwner = 'platform' | 'organization'
export type OwnerFilter = 'all' | HookOwner

export function hookOwner(hook: Pick<HookSubscription, 'organization_id'>): HookOwner {
  return hook.organization_id ? 'organization' : 'platform'
}

export function hooksIn(hooks: HookSubscription[], filter: OwnerFilter): HookSubscription[] {
  return filter === 'all' ? hooks : hooks.filter((h) => hookOwner(h) === filter)
}
