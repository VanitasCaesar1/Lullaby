import { useMemo } from 'react'

type Dot = readonly [x: number, y: number, r: number]

/**
 * The moon at a given lit fraction, printed as a halftone: a 45° screen of dots, large and gold where the sun lights it,
 * small and faint where only earthshine reaches. A copy of the website's moon (site/components/landing/halftone-moon.tsx),
 * not shared: web/ and site/ are separate packages. The colours are tokens: the lit dots `--lx-lit`, the unlit
 * `--lx-fg-muted` at 0.32. The moon is lit from the right while waxing and from the left while waning, as seen from the
 * northern hemisphere. `cell` is the screen's pitch in the 100-unit drawing: coarser for a moon drawn small, so its dots
 * still read as dots. Decorative: `aria-hidden`.
 */
export function HalftoneMoon({ lit, waxing = true, cell = 4.4, className }: { lit: number; waxing?: boolean; cell?: number; className?: string }) {
  const { day, night } = useMemo(() => halftone(lit, waxing, cell), [lit, waxing, cell])
  const draw = (dots: Dot[]) => dots.map(([x, y, r]) => <circle key={`${x},${y}`} cx={x} cy={y} r={r} />)
  return (
    <svg viewBox="-50 -50 100 100" className={className} aria-hidden focusable="false">
      <g className="fill-[var(--lx-fg-muted)]" opacity="0.32">{draw(night)}</g>
      <g className="fill-[var(--lx-lit)]">{draw(day)}</g>
    </svg>
  )
}

const R = 44

/** The dot lists for one phase: the lit dots and the earthshine dots. Pure, so the component memoises it. */
export function halftone(lit: number, waxing: boolean, cell: number): { day: Dot[]; night: Dot[] } {
  const angle = Math.acos(1 - 2 * Math.min(Math.max(lit, 0), 1))
  const sx = (waxing ? 1 : -1) * Math.sin(angle)
  const sy = 0.35 * Math.sin(angle)
  const sz = -Math.cos(angle)
  const sl = Math.hypot(sx, sy, sz)
  const day: Dot[] = []
  const night: Dot[] = []
  const span = Math.ceil((R * Math.SQRT2) / cell) + 1
  const round = (n: number) => Math.round(n * 100) / 100
  for (let i = -span; i <= span; i++) {
    for (let j = -span; j <= span; j++) {
      // A square grid turned 45°, as a print screen is.
      const x = ((i - j) * cell) / Math.SQRT2
      const y = ((i + j) * cell) / Math.SQRT2
      if (Math.hypot(x, y) > R - cell * 0.3) continue
      const nx = x / R
      const ny = -y / R
      const nz = Math.sqrt(Math.max(0, 1 - nx * nx - ny * ny))
      const facing = (nx * sx + ny * sy + nz * sz) / sl
      const t = Math.min(Math.max((facing + 0.04) / 0.22, 0), 1)
      const light = t * t * (3 - 2 * t)
      // Grey seas: a few soft patches of lower albedo, fixed so every moon wears the same face.
      const seas =
        Math.exp(-((nx + 0.22) ** 2 + (ny - 0.32) ** 2) / 0.07) * 0.5 +
        Math.exp(-((nx - 0.18) ** 2 + (ny + 0.12) ** 2) / 0.045) * 0.42 +
        Math.exp(-((nx - 0.38) ** 2 + (ny - 0.42) ** 2) / 0.02) * 0.3
      // A fixed grain per dot, so the surface is not one flat tone.
      const grain = Math.sin(i * 12.9898 + j * 78.233) * 43758.5453
      const tone = light * (1 - seas * 0.8) * (0.35 + 0.65 * Math.sqrt(nz)) + (grain - Math.floor(grain) - 0.5) * 0.2 * light
      if (tone > 0.1) day.push([round(x), round(y), round((cell / 2) * (0.25 + 0.72 * Math.min(tone, 1)))])
      else night.push([round(x), round(y), round((cell / 2) * 0.38 * (0.6 + 0.4 * nz))])
    }
  }
  return { day, night }
}
