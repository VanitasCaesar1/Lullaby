import { createContext, useContext, useLayoutEffect } from 'react'

/**
 * How a soft page tells the shell it brings its own padding (`SoftPage`) and its own h1 (`SoftPageHeader`).
 * The shell (page-frame.tsx) then drops the fallback title and padding it gives pages that have not moved yet.
 */
export type FrameClaimKind = 'page' | 'header'

export const FrameClaimContext = createContext<((kind: FrameClaimKind, on: boolean) => void) | null>(null)

/** A no-op outside the shell. */
export function usePageFrameClaim(kind: FrameClaimKind, enabled = true) {
  const claim = useContext(FrameClaimContext)
  useLayoutEffect(() => {
    if (!claim || !enabled) return
    claim(kind, true)
    return () => claim(kind, false)
  }, [claim, kind, enabled])
}
