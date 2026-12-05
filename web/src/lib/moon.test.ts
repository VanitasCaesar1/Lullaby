import { describe, expect, it } from 'vitest'
import { moonPhase, PHASE_NAMES } from './moon'

// Published new and full moons (UTC, from the US Naval Observatory's tables). The mean month can sit up to about 14
// hours from the true phase, so each must land within a day: 1/29.53 of a cycle.
const DAY = 1 / 29.530588853
const NEW = ['2000-01-06T18:14Z', '2024-04-08T18:21Z', '2026-01-18T19:52Z', '2026-02-17T12:01Z']
const FULL = ['2000-01-21T04:40Z', '2024-04-23T23:49Z', '2026-01-03T10:03Z', '2026-02-01T22:09Z']
const away = (cycle: number, target: number) => Math.abs(((cycle - target + 1.5) % 1) - 0.5)

describe('moonPhase', () => {
  for (const when of NEW) {
    it(`finds the new moon of ${when} within a day`, () => {
      const p = moonPhase(new Date(when))
      expect(away(p.cycle, 0)).toBeLessThan(DAY)
      expect(p.lit).toBeLessThan(0.03)
    })
  }
  for (const when of FULL) {
    it(`finds the full moon of ${when} within a day`, () => {
      const p = moonPhase(new Date(when))
      expect(away(p.cycle, 0.5)).toBeLessThan(DAY)
      expect(p.lit).toBeGreaterThan(0.97)
    })
  }

  it('names the eight phases in order through one month', () => {
    const start = Date.parse('2026-01-18T19:52Z')
    const names = Array.from({ length: 8 }, (_, i) => moonPhase(new Date(start + ((i * 29.530588853) / 8) * 86_400_000)).name)
    expect(names).toEqual([...PHASE_NAMES])
  })

  it('waxes through the first half of the month and wanes through the second', () => {
    expect(moonPhase(new Date('2026-01-25T00:00Z')).waxing).toBe(true)
    expect(moonPhase(new Date('2026-02-10T00:00Z')).waxing).toBe(false)
  })

  it('stays between 0 and 1 for dates before the reference new moon', () => {
    const p = moonPhase(new Date('1990-06-15T00:00Z'))
    expect(p.cycle).toBeGreaterThanOrEqual(0)
    expect(p.cycle).toBeLessThan(1)
    expect(p.lit).toBeGreaterThanOrEqual(0)
    expect(p.lit).toBeLessThanOrEqual(1)
  })
})
