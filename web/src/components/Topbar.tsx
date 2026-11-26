import { Monitor, Moon, Sun } from 'lucide-react'
import { useAuth } from '@/lib/auth'
import { useColorMode, colorModeLabel, type ColorMode } from '@/lib/color-mode'
import { Button } from '@/components/shadcn/button'
import { EnvironmentBadge } from '@/components/shell/EnvironmentBadge'

interface TopbarProps {
  /** Where the person is: the admin console or their own account. */
  area: string
}

const NEXT: Record<ColorMode, ColorMode> = { system: 'light', light: 'dark', dark: 'system' }
const ICON = { system: Monitor, light: Sun, dark: Moon } as const

/**
 * The quiet bar above every console and account page: the area on the left, the colour mode and the signed-in
 * account on the right. The page title is the page's own (SoftPageHeader). No global search or notifications:
 * neither exists yet.
 */
export function Topbar({ area }: TopbarProps) {
  const [state] = useAuth()
  const { mode, cycleMode } = useColorMode()
  const ModeIcon = ICON[mode]

  const initials =
    state.user?.name?.[0]?.toUpperCase() ??
    state.user?.email?.[0]?.toUpperCase() ??
    state.user?.phone?.replace(/\D/g, '').slice(-1) ??
    'U'

  const displayName =
    state.user?.name || state.user?.email?.split('@')[0] || state.user?.phone || 'Your account'

  return (
    <header className="flex h-16 shrink-0 items-center justify-between gap-4 px-4 md:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <p className="m-0 truncate text-[15px] font-semibold text-[var(--soft-ink-2)]">{area}</p>
        <EnvironmentBadge />
      </div>

      <div className="flex items-center gap-2">
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={cycleMode}
          aria-label={`Colour mode: ${colorModeLabel[mode]}. Switch to ${colorModeLabel[NEXT[mode]]}`}
          title={`Colour mode: ${colorModeLabel[mode]}`}
          className="text-[var(--soft-ink-2)]"
        >
          <ModeIcon size={18} aria-hidden />
        </Button>
        <div className="flex items-center gap-2.5 rounded-full bg-[var(--surface-raised)] py-1 pe-4 ps-1 shadow-[var(--shadow-raised)]">
          <div
            className="flex size-8 shrink-0 items-center justify-center rounded-full bg-[var(--primary-fill)] text-[14px] font-semibold text-primary-foreground"
            aria-hidden="true"
          >
            {initials}
          </div>
          <div className="hidden min-w-0 md:block">
            <p className="m-0 max-w-[200px] truncate text-[14px] font-semibold leading-4 text-[var(--soft-ink)]">{displayName}</p>
            {state.user?.email && <p className="m-0 mt-0.5 max-w-[200px] truncate text-[12px] leading-4 text-[var(--soft-muted)]">{state.user.email}</p>}
          </div>
        </div>
      </div>
    </header>
  )
}
