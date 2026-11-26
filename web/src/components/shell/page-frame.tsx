import { useCallback, useState, type ReactNode } from 'react'
import { SoftPageHeader } from '@/components/soft/soft-kit'
import { cn } from '@/lib/utils'
import { FrameClaimContext, type FrameClaimKind } from './frame-claim'

/**
 * The page frame inside the shell: a scroll area, a centred column, and a fallback.
 *
 * A page that has moved to the soft kit renders `SoftPage` (its own padding and spacing) and `SoftPageHeader`
 * (its own h1, subtitle and actions). Both announce themselves here, so the shell stops adding what they bring.
 * A page that has not moved yet still gets the route title as a soft h1 and page padding. Children are never
 * re-parented when a page claims the frame, so no effect or fetch runs twice.
 */
export function PageFrame({ title, width, children }: { title: string; width: 'console' | 'account'; children: ReactNode }) {
  const [claims, setClaims] = useState({ page: 0, header: 0 })
  const claim = useCallback((kind: FrameClaimKind, on: boolean) => {
    setClaims((c) => ({ ...c, [kind]: Math.max(0, c[kind] + (on ? 1 : -1)) }))
  }, [])

  return (
    <FrameClaimContext.Provider value={claim}>
      <main id="main" className="min-h-0 flex-1 overflow-y-auto">
        <div className={cn('mx-auto w-full', width === 'console' ? 'max-w-[1200px]' : 'max-w-[880px]')}>
          {claims.header === 0 ? <SoftPageHeader claim={false} title={title} className="px-4 pt-4 md:px-6 md:pt-5" /> : null}
          <div className={claims.page === 0 ? 'px-4 pb-10 pt-6 md:px-6' : undefined}>{children}</div>
        </div>
      </main>
    </FrameClaimContext.Provider>
  )
}
