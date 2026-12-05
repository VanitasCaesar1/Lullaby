import { useId } from 'react'
import styles from './logo.module.css'

/** The sleeper's outline in the mark's 1024-unit box (drawn with transform="translate(-61 -46) scale(1.12)"). */
export const sleeper =
  'M362,577 A210,210 0 1 1 662,577 C630,610 612,632 618,672 L690,796 Q708,852 642,852 H382 Q316,852 334,796 L406,672 C412,632 394,610 362,577Z'
/** Its closed eyes, in the same box without the transform. */
export const eyes = ['M370,490 q50,55 100,0', 'M554,490 q50,55 100,0']
/**
 * The box that holds the sleeper alone, cut to the drawing's own edges (head 277 to 748 across, crown to base 200 to
 * 908 down, after its transform) so that 1em of height is exactly the figure and its base can stand on a baseline.
 */
export const figureViewBox = '277.2 200.4 470.4 707.8'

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
        d={sleeper}
        transform="translate(-61 -46) scale(1.12)"
        fill={`url(#${id}-body)`}
      />
      <g stroke="#121a4a" strokeWidth="46" strokeLinecap="round" fill="none">
        {eyes.map((d) => (
          <path key={d} d={d} />
        ))}
      </g>
    </svg>
  )
}

/**
 * The sleeper alone, without its tile: for places that are already night, where the tile's dark blue would vanish
 * into the background. Cropped to the figure, so it sits on the text's baseline like a letter.
 */
export function LogoFigure({ className }: { className?: string }) {
  const id = useId()
  return (
    <svg viewBox={figureViewBox} className={className} aria-hidden focusable="false">
      <defs>
        <linearGradient id={`${id}-body`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#fffdf7" />
          <stop offset="1" stopColor="#efcf92" />
        </linearGradient>
      </defs>
      <path
        d={sleeper}
        transform="translate(-61 -46) scale(1.12)"
        fill={`url(#${id}-body)`}
      />
      <g stroke="#070b24" strokeWidth="46" strokeLinecap="round" fill="none">
        {eyes.map((d) => (
          <path key={d} d={d} />
        ))}
      </g>
    </svg>
  )
}

/**
 * Lullaby's wordmark for night grounds: the sleeper and the name in Fraunces, soft (styles: logo.module.css). The
 * sleeper is 1em tall and stands on the name's baseline. Size it with font-size.
 */
export function Wordmark({ className }: { className?: string }) {
  return (
    <span className={`${styles.wordmark} ${className ?? ''}`}>
      <LogoFigure className={styles.figure} />
      <span>Lullaby</span>
    </span>
  )
}

/**
 * The wordmark for the docs header: the tiled mark, the app's own icon, in both themes. The cream figure alone was
 * too small to read as a logo at the header's size, and vanishes on the light theme.
 */
export function Logo({ className }: { className?: string }) {
  return (
    <span className={`${styles.wordmark} ${className ?? ''}`}>
      <LogoMark className={styles.tile} />
      <span>Lullaby</span>
    </span>
  )
}
