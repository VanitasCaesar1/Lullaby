import { useCallback, useRef, useState, type ReactNode } from 'react'
import { Button } from '@/components/shadcn/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'

/*
 * A confirmation in the shadcn Dialog, to replace window.confirm. It lives in the account pages for now;
 * it belongs in the shared kit (src/components/soft or shadcn) once the three page groups have landed.
 */

export interface ConfirmOptions {
  title: string
  description?: ReactNode
  /** The action's own words ("Revoke", "Remove"), never a bare "OK". */
  confirmLabel: string
  cancelLabel?: string
  /** Destructive confirmations carry the error tone. */
  destructive?: boolean
}

/**
 * `const { confirm, dialog } = useConfirm()`: render `{dialog}` once in the page, and `await confirm({...})`
 * where window.confirm was. Resolves true on the confirm button, false on cancel, Escape or an outside click.
 */
export function useConfirm() {
  const [options, setOptions] = useState<ConfirmOptions | null>(null)
  const resolver = useRef<((ok: boolean) => void) | null>(null)

  const confirm = useCallback((next: ConfirmOptions) => {
    resolver.current?.(false)
    return new Promise<boolean>((resolve) => {
      resolver.current = resolve
      setOptions(next)
    })
  }, [])

  const settle = useCallback((ok: boolean) => {
    resolver.current?.(ok)
    resolver.current = null
    setOptions(null)
  }, [])

  const dialog = (
    <ConfirmDialog
      // Keep the last text on screen while the dialog fades out.
      options={options}
      onSettle={settle}
    />
  )
  return { confirm, dialog }
}

function ConfirmDialog({ options, onSettle }: { options: ConfirmOptions | null; onSettle: (ok: boolean) => void }) {
  // Remember the last options so the title does not blank while closing.
  const last = useRef<ConfirmOptions | null>(null)
  if (options) last.current = options
  const shown = options ?? last.current
  return (
    <Dialog open={options !== null} onOpenChange={(open) => { if (!open) onSettle(false) }}>
      <DialogContent showCloseButton={false}>
        <DialogHeader>
          <DialogTitle className="text-title-sm font-semibold leading-6">{shown?.title}</DialogTitle>
          {shown?.description ? <DialogDescription className="text-body-sm leading-5">{shown.description}</DialogDescription> : null}
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={() => onSettle(false)}>{shown?.cancelLabel ?? 'Cancel'}</Button>
          <Button variant={shown?.destructive ? 'destructive' : 'default'} onClick={() => onSettle(true)}>{shown?.confirmLabel}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
