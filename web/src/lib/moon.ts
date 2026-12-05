// Tonight's moon for the sidebar's phase line and the sky panel (docs/designs/night-design-system.md, "New kit parts").
// The age since a known new moon, modulo the mean synodic month. The mean month can sit up to about 14 hours from the
// true phase, so near a boundary the name can differ from an almanac's by a day; the picture can't show the difference.
// The moon is drawn as seen from the northern hemisphere, by choice: the console has no idea where its reader is.

const SYNODIC_DAYS = 29.530588853
/** A new moon: 6 January 2000, 18:14 UTC. */
const KNOWN_NEW_MOON = Date.UTC(2000, 0, 6, 18, 14)

export const PHASE_NAMES = [
  'New moon',
  'Waxing crescent',
  'First quarter',
  'Waxing gibbous',
  'Full moon',
  'Waning gibbous',
  'Last quarter',
  'Waning crescent',
] as const

export type PhaseName = (typeof PHASE_NAMES)[number]

export interface MoonPhase {
  /** 0 at a new moon, 0.5 at a full moon, back to 1. */
  cycle: number
  /** The lit fraction of the disc, 0 to 1. */
  lit: number
  /** Growing (lit on the right, as seen from the northern hemisphere) rather than shrinking. */
  waxing: boolean
  name: PhaseName
}

export function moonPhase(date: Date): MoonPhase {
  const days = (date.getTime() - KNOWN_NEW_MOON) / 86_400_000
  const cycle = (((days / SYNODIC_DAYS) % 1) + 1) % 1
  const lit = (1 - Math.cos(cycle * 2 * Math.PI)) / 2
  return { cycle, lit, waxing: cycle < 0.5, name: PHASE_NAMES[Math.round(cycle * 8) % 8] }
}
