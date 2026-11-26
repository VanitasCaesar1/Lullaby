import { Toaster } from 'sonner'
import { useColorMode } from '@/lib/color-mode'

/** The sonner toaster (top right) on the soft tokens: a raised card with rounded corners and no outline. Copied from treato-clinic. */
export function ToastHost() {
  const { mode } = useColorMode()
  return (
    <Toaster
      position="top-right"
      theme={mode}
      containerAriaLabel="Notifications"
      style={
        {
          '--normal-bg': 'var(--surface-raised)',
          '--normal-text': 'var(--text-primary)',
          '--normal-border': 'transparent',
          '--success-bg': 'var(--c-positive-surface)',
          '--success-text': 'var(--c-positive)',
          '--success-border': 'transparent',
          '--error-bg': 'var(--c-error-surface)',
          '--error-text': 'var(--c-error)',
          '--error-border': 'transparent',
          '--border-radius': '20px',
        } as React.CSSProperties
      }
      toastOptions={{
        classNames: {
          toast: '!shadow-[var(--shadow-raised)] !font-[inherit] !text-[14px]',
          actionButton: '!rounded-full !bg-[var(--primary-fill)] !font-semibold !text-primary-foreground',
        },
      }}
    />
  )
}
