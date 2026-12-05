import { useId } from 'react'
import { DEFAULT_PRODUCT_NAME, useDeploymentBrand } from '@/lib/branding'
import { safeUrl } from '@/lib/safeUrl'
import { cn } from '@/lib/utils'

/**
 * Lullaby's mark, the app icon: a cream keyhole asleep on a night sky (Borrro's docs/brand/icons, 27 Nov 2026). Its
 * colours are fixed, not the brand's: it is Lullaby's own identity. A brand with its own icon shows that instead
 * (`Logo`), and a deployment with its own name shows its initial.
 */
export function LogoMark({ className, name }: { className?: string; name?: string }) {
  const id = useId()
  // A deployment with its own name and no icon gets its initial, not Lullaby's crescent.
  const initial = name && name !== DEFAULT_PRODUCT_NAME ? Array.from(name.trim())[0]?.toUpperCase() : null
  if (initial) {
    return (
      <span
        className={cn(
          'inline-flex size-8 shrink-0 items-center justify-center rounded-mark bg-[var(--lx-solid)] text-body font-semibold text-[var(--lx-on-solid)] [corner-shape:squircle]',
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
      className={cn('inline-flex size-8 shrink-0 overflow-hidden rounded-mark [corner-shape:squircle]', className)}
      aria-hidden
    >
      <svg viewBox="0 0 1024 1024" className="size-full" focusable="false">
        <defs>
          <linearGradient id={`${id}-sky`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#070b24" />
            <stop offset=".55" stopColor="#0f1647" />
            <stop offset="1" stopColor="#2238c8" />
          </linearGradient>
          <radialGradient id={`${id}-body`} cx=".38" cy=".22" r=".95">
            <stop offset="0" stopColor="#fffdf7" />
            <stop offset=".5" stopColor="#fbeccb" />
            <stop offset="1" stopColor="#e2b874" />
          </radialGradient>
        </defs>
        <rect width="1024" height="1024" fill={`url(#${id}-sky)`} />
        <path
          d="M362,577 A210,210 0 1 1 662,577 C630,610 612,632 618,672 L690,796 Q708,852 642,852 H382 Q316,852 334,796 L406,672 C412,632 394,610 362,577Z"
          transform="translate(-61 -46) scale(1.12)"
          fill={`url(#${id}-body)`}
        />
        <g stroke="#121a4a" strokeWidth="46" strokeLinecap="round" fill="none">
          <path d="M370,490 q50,55 100,0" />
          <path d="M554,490 q50,55 100,0" />
        </g>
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
  const mark = size === 'lg' ? 'size-10 rounded-xl' : size === 'sm' ? 'size-7 rounded-mark' : 'size-8'
  // The wordmark is the display face at the title step (the sidebar's header); `lg` takes the heading step.
  const text = size === 'lg' ? 'text-heading' : 'text-title'
  const icon = safeUrl(brand.iconUrl)
  // The operator's own wordmark, when the deployment has one: the console stays in Lullaby's colours, and this is
  // where it carries the operator's identity (site/content/docs/design/surfaces.mdx).
  const logo = safeUrl(brand.logoUrl)
  const logoDark = safeUrl(brand.logoDarkUrl) ?? logo
  if (showText && logo) {
    return (
      <span className={cn('inline-flex min-w-0 items-center', className)} data-lx-part="logo">
        <img src={logo} alt={brand.productName} className="block max-h-8 max-w-40 object-contain dark:hidden" referrerPolicy="no-referrer" />
        <img src={logoDark ?? logo} alt={brand.productName} className="hidden max-h-8 max-w-40 object-contain dark:block" referrerPolicy="no-referrer" />
      </span>
    )
  }
  return (
    <span className={cn('inline-flex items-center gap-2.5', className)}>
      {icon ? (
        <img src={icon} alt="" className={cn('shrink-0 object-cover [corner-shape:squircle]', mark)} referrerPolicy="no-referrer" />
      ) : (
        <LogoMark className={mark} name={brand.productName} />
      )}
      {showText ? <span className={cn('font-display leading-tight text-[var(--lx-fg)]', text)}>{brand.productName}</span> : null}
    </span>
  )
}
