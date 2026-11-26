import { useEffect, useState } from 'react'
import { adminApi } from './api'
import type { Capabilities } from './consoleRoles'

let cached: Promise<Capabilities | null> | null = null

/** The matrix once per page load. A failed read is `null` (everything beyond Admin stays hidden) and is tried again
 * on the next load: the server answers every request itself, so this only decides what the console shows. */
function load(): Promise<Capabilities | null> {
  cached ??= adminApi
    .consoleRoles()
    .then((r) => r.capabilities)
    .catch(() => {
      cached = null
      return null
    })
  return cached
}

/** What each console capability needs (`GET /admin/console-roles`), or `null` while loading or when unavailable.
 * Read it for a console member only: an ordinary account's request is refused. */
export function useConsoleCapabilities(enabled = true): Capabilities | null {
  const [caps, setCaps] = useState<Capabilities | null>(null)
  useEffect(() => {
    if (!enabled) return
    let live = true
    void load().then((c) => live && setCaps(c))
    return () => {
      live = false
    }
  }, [enabled])
  return caps
}
