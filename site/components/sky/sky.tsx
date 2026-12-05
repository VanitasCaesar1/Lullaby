import type { CSSProperties } from 'react'
import { withBase } from '@/lib/site'
import { starfield } from './art'
import styles from './sky.module.css'

type Vars = CSSProperties & Record<`--${string}`, string | number>

/** Still stars scattered over the box, denser toward the top. Decoration only. */
export function Stars({ seed, count, className }: { seed: number; count: number; className?: string }) {
  return (
    <div className={`${styles.stars} ${className ?? ''}`} aria-hidden>
      {starfield(seed, count, 100, 100).map(([x, y, r, o]) => (
        <span
          key={`${x}-${y}`}
          style={
            {
              left: `${x}%`,
              top: `${y}%`,
              width: r * 2,
              height: r * 2,
              '--o': o,
            } as Vars
          }
        />
      ))}
    </div>
  )
}

/** The moon: the halftone disc drawn by app/art/moon.svg, and its glow. Size and place come from the caller. */
export function Moon({ className, style }: { className?: string; style?: CSSProperties }) {
  return (
    <div className={`${styles.moon} ${className ?? ''}`} style={style} aria-hidden>
      <span className={styles.halo} />
      {/* A static image from the build (app/art/moon.svg); next/image adds nothing to an SVG. */}
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src={withBase('/art/moon.svg')} alt="" width={1400} height={1400} decoding="async" />
    </div>
  )
}
