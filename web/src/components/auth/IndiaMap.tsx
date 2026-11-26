import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'
import indiaDots from '@/assets/india-dots.png'

/**
 * India as dots. Ported from treato-website components/front/IndiaMap.tsx: the
 * same raster (public/images/india-dots.png, 1040x1143), city positions as
 * percentages of it. No city carries a "live" marker: Treato names no launch
 * city (founder, 22 Oct 2026). Used behind the sign-in card on the home page's sky
 * (founder, 2026-10-28: "add that india map stuff in bg"); each city's dot pulses
 * slowly, one after another.
 */
const CITIES: Array<{ name: string; x: number; y: number; side?: 'left' | 'right' }> = [
  { name: 'Delhi', x: 31.11, y: 28.32 },
  { name: 'Kolkata', x: 68.78, y: 48.0 },
  { name: 'Mumbai', x: 16.49, y: 59.37, side: 'left' },
  { name: 'Hyderabad', x: 35.44, y: 64.87, side: 'left' },
  { name: 'Bengaluru', x: 32.4, y: 79.28, side: 'left' },
  { name: 'Chennai', x: 41.45, y: 78.92 },
]
export function IndiaMap({ className, children }: { className?: string; children?: ReactNode }) {
  return (
    <div className={cn('relative aspect-[1040/1143]', className)}>
      <img
        src={indiaDots}
        alt=""
        width={1040}
        height={1143}
        decoding="async"
        className="absolute inset-0 size-full select-none"
        draggable={false}
      />
      {CITIES.map((city, i) => (
        <span
          key={city.name}
          aria-hidden
          className="india__city absolute flex items-center gap-1.5"
          style={{
            ['--i' as string]: i,
            top: `${city.y}%`,
            ...(city.side === 'left'
              ? { right: `${100 - city.x}%`, flexDirection: 'row-reverse' }
              : { left: `${city.x}%` }),
            transform: `translate(${city.side === 'left' ? '4px' : '-4px'}, -50%)`,
          }}
        >
          <span className="india__dot" />
          <span className="india__name">{city.name}</span>
        </span>
      ))}
      {children}
    </div>
  )
}
