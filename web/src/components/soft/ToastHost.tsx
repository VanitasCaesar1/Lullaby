import { Toaster } from 'sonner'
import { useColorMode } from '@/lib/color-mode'

/** The sonner toaster (top right) on the soft tokens: a raised card with rounded corners and no outline. */
export function ToastHost() {
  const { mode } = useColorMode()
  return (
    <Toaster
      position="top-right"
      theme={mode}
      containerAriaLabel="Notifications"
      style={
        {
          '--normal-bg': 'var(--lx-surface)',
          '--normal-text': 'var(--lx-fg)',
          '--normal-border': 'transparent',
          '--success-bg': 'var(--lx-success-soft)',
          '--success-text': 'var(--lx-success-fg)',
          '--success-border': 'transparent',
          '--error-bg': 'var(--lx-danger-soft)',
          '--error-text': 'var(--lx-danger-fg)',
          '--error-border': 'transparent',
          '--border-radius': '20px',
        } as React.CSSProperties
      }
      toastOptions={{
        classNames: {
          toast: '!shadow-raised !font-[inherit] !text-body-sm',
          actionButton: '!rounded-full !bg-[var(--lx-solid)] !font-semibold !text-primary-foreground',
        },
      }}
    />
  )
}
