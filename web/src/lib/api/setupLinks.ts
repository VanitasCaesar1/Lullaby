/**
 * The owner's calls for the IT setup link (enterprise SSO phase D, D10): read, issue, revoke. Issue and revoke are
 * guarded by an anchored `setup_link_manage` proof, sent as `X-Lullaby-Step-Up` (`stepUpHeaders`). The answer never
 * carries the link: it is in the email to the contact and nowhere else.
 */
import { authedFetch, errorFromResponse } from '@/lib/api'
import { stepUpHeaders } from '@/lib/api/console'
import type { SetupLinkStatus } from '@/lib/setupLinkAdmin'

async function json<T>(method: string, path: string, body?: unknown, extra?: Record<string, string>): Promise<T> {
  const res = await authedFetch(path, {
    method,
    headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...extra },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (!res.ok) throw await errorFromResponse(res)
  if (res.status === 204) return undefined as T
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

const path = (orgId: string) => `/organizations/${encodeURIComponent(orgId)}/setup-link`

export interface IssueSetupLink {
  contact_email: string
  intents: string[]
  days: number
}

export const setupLinkApi = {
  /** `link` is null when the organization has none; `available_intents` is what this build can serve. */
  get: (orgId: string) => json<{ link: SetupLinkStatus | null; available_intents: string[] }>('GET', path(orgId)),
  issue: (orgId: string, body: IssueSetupLink, proof?: string) =>
    json<SetupLinkStatus>('POST', path(orgId), body, stepUpHeaders(proof)),
  revoke: (orgId: string, proof?: string) => json<void>('DELETE', path(orgId), undefined, stepUpHeaders(proof)),
}
