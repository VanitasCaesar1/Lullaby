import { cn } from '@/lib/utils'

interface LogoProps {
  size?: 'sm' | 'md' | 'lg'
  showText?: boolean
  className?: string
}

export function Logo({ size = 'md', showText = true, className }: LogoProps) {
  const iconSize =
    size === 'lg' ? 'w-10 h-10 text-lg' :
    size === 'sm' ? 'w-7 h-7 text-xs' :
    'w-8 h-8 text-sm'

  const textSize =
    size === 'lg' ? 'text-xl' :
    size === 'sm' ? 'text-sm' :
    'text-base'

  return (
    <div className={cn('flex items-center gap-2.5', className)}>
      <div className={cn(
        'rounded-xl bg-[var(--primary-fill)] flex items-center justify-center shrink-0',
        iconSize
      )}>
        <svg viewBox="0 0 24 24" fill="none" className="w-[60%] h-[60%] text-primary-foreground" aria-hidden>
          <path d="M12 2L2 7v10l10 5 10-5V7L12 2z" fill="currentColor" opacity="0.3" />
          <path d="M12 2l10 5-10 5L2 7l10-5z" fill="currentColor" />
          <path d="M12 12v10l10-5V7l-10 5z" fill="currentColor" opacity="0.7" />
        </svg>
      </div>
      {showText && (
        <span className={cn('font-semibold text-[var(--soft-ink)] leading-tight', textSize)}>
          Treato ID
        </span>
      )}
    </div>
  )
}

export function LogoMark({ className }: { className?: string }) {
  return (
    <div className={cn('w-8 h-8 rounded-xl bg-[var(--primary-fill)] flex items-center justify-center', className)}>
      <svg viewBox="0 0 24 24" fill="none" className="w-[60%] h-[60%] text-primary-foreground" aria-hidden>
        <path d="M12 2L2 7v10l10 5 10-5V7L12 2z" fill="currentColor" opacity="0.3" />
        <path d="M12 2l10 5-10 5L2 7l10-5z" fill="currentColor" />
        <path d="M12 12v10l10-5V7l-10 5z" fill="currentColor" opacity="0.7" />
      </svg>
    </div>
  )
}
