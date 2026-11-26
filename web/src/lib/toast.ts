/**
 * Imperative toast bridge over sonner (rendered by <ToastHost>), copied from treato-clinic src/lib/toast.ts.
 * Call shape: toast.success('Saved'), toast.error('Could not save'), toast(msg, { action: { label, onClick } }).
 * Replaces HeroUI's toast; both providers are mounted until the last page has moved.
 */
import { toast as sonner } from 'sonner'

/** Returns the function that dismisses the toast. */
function toastCall(
  message: string,
  opts?: { action?: { label: string; onClick: () => void }; duration?: number },
): () => void {
  const id = sonner(message, {
    action: opts?.action ? { label: opts.action.label, onClick: opts.action.onClick } : undefined,
    duration: opts?.duration,
  })
  return () => {
    sonner.dismiss(id)
  }
}

export const toast = Object.assign(toastCall, {
  success: (message: string) => void sonner.success(message),
  error: (message: string) => void sonner.error(message),
  danger: (message: string) => void sonner.error(message),
  info: (message: string) => void sonner(message),
  message: (message: string) => void sonner(message),
})
