import { useEffect, useState } from 'react'

/**
 * The name a person knows an app by, for "to continue to <name>". The static client config names the apps it
 * knows; for any other client the page reads it from the public GET /clients/:id/branding, which answers `name`
 * (a mock or an older answer may say `client_name`, so both are read). Until it answers, or when it cannot, the
 * name is empty: the page never shows a raw client id.
 */
export function brandingName(body: unknown): string {
  if (!body || typeof body !== 'object') return ''
  const { name, client_name: clientName } = body as { name?: unknown; client_name?: unknown }
  const pick = typeof name === 'string' && name.trim() ? name : typeof clientName === 'string' ? clientName : ''
  return pick.trim()
}

export function useAppName(clientId: string, known: string): string {
  const [fetched, setFetched] = useState('')
  useEffect(() => {
    if (!clientId || known) return
    let live = true
    fetch(`/clients/${encodeURIComponent(clientId)}/branding`)
      .then((res) => (res.ok ? res.json() : null))
      .then((body) => { if (live) setFetched(brandingName(body)) })
      .catch(() => undefined)
    return () => { live = false }
  }, [clientId, known])
  return known || fetched
}
