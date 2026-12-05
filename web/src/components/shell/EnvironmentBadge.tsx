import { useEffect, useState } from 'react'
import { ExternalLink } from 'lucide-react'
import { useAuth } from '@/lib/auth'
import { getEnvironment } from '@/lib/api-helpers'
import { setTitlePrefix } from '@/lib/document-title'
import { environmentBadge, peerConsoleHref, peerLabel, type EnvironmentInfo } from '@/lib/environment'
import { TintTag } from '@/components/soft/soft-kit'
import { safeUrl } from '@/lib/safeUrl'

/** One fetch per page load; the answer cannot change while the process runs. */
let cached: Promise<EnvironmentInfo | null> | null = null
function loadEnvironment(): Promise<EnvironmentInfo | null> {
  cached ??= getEnvironment().catch(() => {
    cached = null
    return null
  })
  return cached
}

/**
 * The deployment badge at the top of the sidebar on every console and account page (both layouts render it), the
 * `[DEV]` title prefix, and a link that opens the other deployment's console in a new tab. Only console members can
 * read `/admin/environment`; everyone else sees nothing and keeps the plain title. A failed read shows nothing:
 * the badge is a guide, never a gate.
 */
export function EnvironmentBadge() {
  const [{ isConsoleMember }] = useAuth()
  const [env, setEnv] = useState<EnvironmentInfo | null>(null)

  useEffect(() => {
    if (!isConsoleMember) return
    let live = true
    void loadEnvironment().then((e) => live && setEnv(e))
    return () => {
      live = false
    }
  }, [isConsoleMember])

  useEffect(() => {
    setTitlePrefix(env && env.name !== 'production' ? '[DEV] ' : '')
  }, [env])

  if (!env) return null
  const badge = environmentBadge(env)
  const href = safeUrl(peerConsoleHref(env.peer))
  return (
    <div className="flex items-center gap-2">
      <TintTag tone={badge.tone} title={badge.description} aria-label={badge.description} className="h-7 text-label">
        {badge.label}
      </TintTag>
      {href && env.peer && (
        <a
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          className="hidden items-center gap-1 text-label font-medium text-[var(--lx-accent-fg)] hover:underline md:inline-flex"
        >
          {peerLabel(env.peer)}
          <ExternalLink size={13} aria-hidden />
        </a>
      )}
    </div>
  )
}
