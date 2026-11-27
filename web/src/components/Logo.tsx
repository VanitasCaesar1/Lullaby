import { useId } from 'react'
import { DEFAULT_PRODUCT_NAME, useDeploymentBrand } from '@/lib/branding'
import { safeUrl } from '@/lib/safeUrl'
import { cn } from '@/lib/utils'

/**
 * Lullaby's mark: a crescent moon on a rounded tile in the primary colour, so it follows the brand. A brand with its
 * own icon shows that instead (`Logo`).
 */
export function LogoMark({ className, name }: { className?: string; name?: string }) {
  const mask = useId()
  // A deployment with its own name and no icon gets its initial, not Lullaby's crescent.
  const initial = name && name !== DEFAULT_PRODUCT_NAME ? Array.from(name.trim())[0]?.toUpperCase() : null
  if (initial) {
    return (
      <span
        className={cn(
          'inline-flex size-8 shrink-0 items-center justify-center rounded-[10px] bg-[var(--primary-fill)] text-[15px] font-semibold text-[var(--on-primary)] [corner-shape:squircle]',
          className,
        )}
        aria-hidden
      >
        {initial}
      </span>
    )
  }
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
  const brand = useDeploymentBrand()
  const mark = size === 'lg' ? 'size-10 rounded-xl' : size === 'sm' ? 'size-7 rounded-[9px]' : 'size-8'
  const text = size === 'lg' ? 'text-xl' : size === 'sm' ? 'text-[15px]' : 'text-base'
  const icon = safeUrl(brand.iconUrl)
  return (
    <span className={cn('inline-flex items-center gap-2.5', className)}>
      {icon ? (
        <img src={icon} alt="" className={cn('shrink-0 object-cover [corner-shape:squircle]', mark)} referrerPolicy="no-referrer" />
      ) : (
        <LogoMark className={mark} name={brand.productName} />
      )}
      {showText ? <span className={cn('font-semibold leading-tight tracking-tight text-[var(--soft-ink)]', text)}>{brand.productName}</span> : null}
    </span>
  )
}
