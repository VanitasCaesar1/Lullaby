/**
 * The owner's calls for directory sync (SCIM, enterprise SSO phase E, E10b). Creating the directory and making or
 * revoking a token are guarded by an anchored `scim_manage` proof, sent as `X-Lullaby-Step-Up` (`stepUpHeaders`).
 * The token is in the answer that makes it and nowhere else.
 */
import { authedFetch, errorFromResponse } from '@/lib/api'
import { stepUpHeaders } from '@/lib/api/console'
import type { DirectoryGroup, DirectorySummary, DirectoryUser } from '@/lib/scimAdmin'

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

const path = (orgId: string, tail = '') => `/organizations/${encodeURIComponent(orgId)}/directory${tail}`

export const directoryApi = {
  get: (orgId: string) => json<DirectorySummary>('GET', path(orgId)),
  create: (orgId: string, proof?: string) =>
    json<{ id: string; base_url: string; state: string }>('POST', path(orgId), undefined, stepUpHeaders(proof)),
  createToken: (orgId: string, label: string, proof?: string) =>
    json<{ id: string; token: string; label: string | null; created_at: string }>(
      'POST', path(orgId, '/tokens'), label ? { label } : {}, stepUpHeaders(proof)),
  revokeToken: (orgId: string, tokenId: string, proof?: string) =>
    json<void>('DELETE', path(orgId, `/tokens/${encodeURIComponent(tokenId)}`), undefined, stepUpHeaders(proof)),
  users: (orgId: string, offset: number, limit = 25) =>
    json<{ total: number; users: DirectoryUser[] }>('GET', path(orgId, `/users?offset=${offset}&limit=${limit}`)),
  groups: (orgId: string, offset: number, limit = 25) =>
    json<{ total: number; groups: DirectoryGroup[] }>('GET', path(orgId, `/groups?offset=${offset}&limit=${limit}`)),
}
