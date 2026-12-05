// The moon's phase on a given date, for drawing tonight's moon. Accurate to within a day or so, which is all a
// drawing needs: the age since a known new moon, modulo the mean synodic month.

const synodicDays = 29.530588853
/** A new moon: 6 January 2000, 18:14 UTC. */
const knownNewMoon = Date.UTC(2000, 0, 6, 18, 14)

export interface MoonPhase {
  /** 0 at new moon, 0.5 at full, back to 1. */
  cycle: number
  /** The lit fraction of the disc, 0 to 1. */
  lit: number
  name: string
  /** A unit vector from the moon toward the sun as seen from the northern hemisphere: x right, y up, z toward us. */
  sun: [number, number, number]
}

export function moonPhase(date: Date): MoonPhase {
  const days = (date.getTime() - knownNewMoon) / 86_400_000
  const cycle = (((days / synodicDays) % 1) + 1) % 1
  const angle = cycle * 2 * Math.PI
  const lit = (1 - Math.cos(angle)) / 2
  // Waxing, the sun is to the moon's right; waning, to its left. A slight tilt up, as in an evening sky.
  const x = Math.sin(angle)
  const y = 0.35 * Math.abs(Math.sin(angle))
  const z = -Math.cos(angle)
  const l = Math.hypot(x, y, z)
  return { cycle, lit, name: phaseName(cycle), sun: [x / l, y / l, z / l] }
}

/** Tonight's moon in one sentence, as the footer and the header's moon say it. */
export function moonSentence(phase: MoonPhase) {
  if (phase.name === 'New moon') return 'Tonight is a new moon.'
  if (phase.name === 'Full moon') return 'Tonight\u2019s moon is full.'
  const name = phase.name.toLowerCase()
  const article = name.endsWith('quarter') ? 'at' : 'a'
  return `Tonight\u2019s moon is ${article} ${name}, ${Math.round(phase.lit * 100)}% lit.`
}

function phaseName(cycle: number) {
  const names = [
    'New moon',
    'Waxing crescent',
    'First quarter',
    'Waxing gibbous',
    'Full moon',
    'Waning gibbous',
    'Last quarter',
    'Waning crescent',
  ]
  return names[Math.round(cycle * 8) % 8] as string
}
