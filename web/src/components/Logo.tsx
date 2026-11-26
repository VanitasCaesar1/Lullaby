import { useId } from 'react'
import { useProductName } from '@/lib/product'
import { cn } from '@/lib/utils'

/**
 * Lullaby's mark: a crescent moon on a rounded tile in the primary colour, so it follows an app's branding. The
 * name beside it is the server's product name (`[branding] product_name`, "Lullaby" by default).
 */
export function LogoMark({ className }: { className?: string }) {
  const mask = useId()
  return (
    <span
      className={cn(
        'inline-flex size-8 shrink-0 items-center justify-center rounded-[10px] bg-[var(--primary-fill)] text-[var(--on-primary)]',
        className,
      )}
      aria-hidden
    >
      <svg viewBox="0 0 24 24" className="size-[62%]" focusable="false">
        <mask id={mask}>
          <rect width="24" height="24" fill="#fff" />
          <circle cx="16.2" cy="8.4" r="7" fill="#000" />
        </mask>
        <circle cx="12" cy="12" r="9" fill="currentColor" mask={`url(#${mask})`} />
        <circle cx="17.6" cy="7.2" r="1.3" fill="currentColor" />
      </svg>
    </span>
  )
}

interface LogoProps {
  size?: 'sm' | 'md' | 'lg'
  showText?: boolean
  className?: string
}

export function Logo({ size = 'md', showText = true, className }: LogoProps) {
  const name = useProductName()
  const mark = size === 'lg' ? 'size-10 rounded-xl' : size === 'sm' ? 'size-7 rounded-[9px]' : 'size-8'
  const text = size === 'lg' ? 'text-xl' : size === 'sm' ? 'text-[15px]' : 'text-base'
  return (
    <span className={cn('inline-flex items-center gap-2.5', className)}>
      <LogoMark className={mark} />
      {showText ? <span className={cn('font-semibold leading-tight tracking-tight text-[var(--soft-ink)]', text)}>{name}</span> : null}
    </span>
  )
}
