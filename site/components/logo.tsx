import { useId } from 'react'

/** Lullaby's mark: a cream keyhole asleep on a night sky. The same drawing as web/src/components/Logo.tsx. */
export function LogoMark({ className }: { className?: string }) {
  const id = useId()
  return (
    <svg viewBox="0 0 1024 1024" className={className} aria-hidden focusable="false">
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
      <rect width="1024" height="1024" rx="232" fill={`url(#${id}-sky)`} />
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
  )
}

/** The mark and the name, for the docs header and the site header. */
export function Logo({ className }: { className?: string }) {
  return (
    <span className={`inline-flex items-center gap-2 font-semibold tracking-tight ${className ?? ''}`}>
      <LogoMark className="size-6" />
      <span>Lullaby</span>
    </span>
  )
}
