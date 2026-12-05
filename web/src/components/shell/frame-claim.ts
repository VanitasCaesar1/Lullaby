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

/**
 * Where a page's header goes: the sky panel's header slot (docs/designs/night-design-system.md, "The sky panel").
 * `undefined` outside the shell, where `SoftPageHeader` draws in place; `null` in the shell until the slot exists,
 * when it draws nothing (so a header's actions never mount twice); the slot's element after.
 */
export const PanelTargetContext = createContext<HTMLElement | null | undefined>(undefined)
