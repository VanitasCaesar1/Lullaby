/**
 * The moon at a given lit fraction, printed as a halftone: a 45° screen of dots, large and cream-gold where the sun
 * lights it, small and faint where only earthshine reaches. Drawn at build time with the same lighting as the hero's
 * shader (components/sky/night-shader.ts), lit from the right as a waxing moon is. `cell` is the screen's pitch in
 * the 100-unit drawing: coarser for a moon drawn small, so its dots still read as dots.
 */
export function HalftoneMoon({ lit, cell = 4.4, className }: { lit: number; cell?: number; className?: string }) {
  const R = 44
  const angle = Math.acos(1 - 2 * Math.min(Math.max(lit, 0), 1))
  const sx = Math.sin(angle)
  const sy = 0.35 * Math.sin(angle)
  const sz = -Math.cos(angle)
  const sl = Math.hypot(sx, sy, sz)
  const day: string[] = []
  const night: string[] = []
  const span = Math.ceil((R * Math.SQRT2) / cell) + 1
  for (let i = -span; i <= span; i++) {
    for (let j = -span; j <= span; j++) {
      // A square grid turned 45°, as a print screen is.
      const x = ((i - j) * cell) / Math.SQRT2
      const y = ((i + j) * cell) / Math.SQRT2
      const d = Math.hypot(x, y)
      if (d > R - cell * 0.3) continue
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
      const at = `${x.toFixed(2)},${y.toFixed(2)}`
      if (tone > 0.1) day.push(`${at},${((cell / 2) * (0.25 + 0.72 * Math.min(tone, 1))).toFixed(2)}`)
      else night.push(`${at},${((cell / 2) * 0.38 * (0.6 + 0.4 * nz)).toFixed(2)}`)
    }
  }
  const dots = (list: string[]) =>
    list.map((s) => {
      const [cx, cy, r] = s.split(',')
      return <circle key={s} cx={cx} cy={cy} r={r} />
    })
  const gradient = `moon-${Math.round(lit * 100)}-${cell}`
  return (
    <svg viewBox="-50 -50 100 100" className={className} aria-hidden focusable="false">
      <defs>
        <linearGradient id={gradient} x1="0.8" y1="0" x2="0.2" y2="1">
          <stop offset="0" stopColor="#fffdf7" />
          <stop offset="1" stopColor="#efcf92" />
        </linearGradient>
      </defs>
      <circle r={R + 5} fill="currentColor" />
      <g fill="#8fa2ff" opacity="0.32">{dots(night)}</g>
      <g fill={`url(#${gradient})`}>{dots(day)}</g>
    </svg>
  )
}
