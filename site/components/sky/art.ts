// The night of Lullaby's mark as static pieces: its colours, the moon as an SVG (the fallback when the shader in
// night-shader.ts cannot run) and seeded star positions for the quieter sections. Every colour comes from the mark
// (app/icon.svg): its sky #0f1647 → #2238c8, the sleeper's cream #fffdf7 → #e2b874 and the ink of its closed eyes,
// #121a4a. Same seed, same picture, so the build is reproducible.

export const night = {
  ink: '#070b24',
  sky: '#0f1647',
  eyes: '#121a4a',
  dusk: '#2238c8',
  moonLight: '#fffdf7',
  moonMid: '#fbeccb',
  moonWarm: '#efcf92',
  moonEdge: '#e2b874',
  cream: '#fbf3e0',
  mist: '#b9c3ef',
} as const

/** A small seeded random generator (mulberry32): the same seed always draws the same sky. */
export function seeded(seed: number) {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const r1 = (n: number) => Math.round(n * 10) / 10

const MOON_BOX = 1400
const MOON_R = 440

/**
 * The moon's drawing in a 1400-unit box with a 440-unit disc in the middle: lit from the upper left, with the shadow
 * toward the lower right as a halftone screen whose dots grow until they merge at the limb. `halo` adds the glow.
 */
function moonParts(halo: boolean) {
  const c = MOON_BOX / 2
  const R = MOON_R
  const light = { x: c - R * 0.34, y: c - R * 0.38 }
  const step = 17
  const rowStep = step * 0.866
  const dots: string[] = []
  for (let row = 0, y = c - R; y <= c + R; row++, y += rowStep) {
    const offset = row % 2 ? step / 2 : 0
    for (let x = c - R + offset; x <= c + R; x += step) {
      if (Math.hypot(x - c, y - c) > R + step) continue
      const t = Math.min(1, Math.max(0, (Math.hypot(x - light.x, y - light.y) - R * 0.62) / (R * 0.95)))
      const radius = step * 0.6 * t ** 1.25
      if (radius < 0.7) continue
      dots.push(`<circle cx="${r1(x)}" cy="${r1(y)}" r="${r1(radius)}"/>`)
    }
  }
  // Seas: a few soft, slightly darker patches, as the eye finds on a full moon.
  const seas = [
    [c - 120, c - 70, 120, 92],
    [c + 70, c - 150, 84, 64],
    [c + 40, c + 60, 140, 96],
    [c - 170, c + 150, 70, 54],
    [c + 190, c - 10, 52, 70],
  ]
    .map(([x, y, rx, ry]) => `<ellipse cx="${x}" cy="${y}" rx="${rx}" ry="${ry}"/>`)
    .join('')
  const defs = [
    `<radialGradient id="moon-body" cx="0.36" cy="0.3" r="0.82"><stop offset="0" stop-color="${night.moonLight}"/><stop offset="0.45" stop-color="${night.moonMid}"/><stop offset="0.82" stop-color="${night.moonWarm}"/><stop offset="1" stop-color="${night.moonEdge}"/></radialGradient>`,
    `<radialGradient id="moon-halo"><stop offset="0.6" stop-color="${night.moonWarm}" stop-opacity="0.26"/><stop offset="0.72" stop-color="${night.moonWarm}" stop-opacity="0.1"/><stop offset="1" stop-color="${night.moonWarm}" stop-opacity="0"/></radialGradient>`,
    `<clipPath id="moon-disc"><circle cx="${c}" cy="${c}" r="${R}"/></clipPath>`,
    '<filter id="moon-soft" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="14"/></filter>',
  ].join('')
  const body = [
    halo ? `<circle cx="${c}" cy="${c}" r="${c}" fill="url(#moon-halo)"/>` : '',
    `<circle cx="${c}" cy="${c}" r="${R}" fill="url(#moon-body)"/>`,
    '<g clip-path="url(#moon-disc)">',
    `<g fill="#d9b679" opacity="0.4" filter="url(#moon-soft)">${seas}</g>`,
    `<g fill="#c8924a" opacity="0.62">${dots.join('')}</g>`,
    '</g>',
  ].join('')
  return { defs, body }
}

/** The moon as an SVG document, 1400 units square with the disc in its middle 63%. */
export function moonSvg({ halo = true }: { halo?: boolean } = {}) {
  const { defs, body } = moonParts(halo)
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${MOON_BOX} ${MOON_BOX}" width="${MOON_BOX}" height="${MOON_BOX}"><defs>${defs}</defs>${body}</svg>`
}

/** Star positions for a box `width` × `height`: [x, y, radius, brightness] each, denser toward the top. */
export function starfield(seed: number, count: number, width: number, height: number) {
  const rand = seeded(seed)
  return Array.from({ length: count }, () => {
    const x = rand() * width
    const y = rand() ** 1.5 * height
    const big = rand() > 0.88
    return [r1(x), r1(y), r1(big ? 1.4 + rand() * 0.9 : 0.6 + rand() * 0.7), r1(0.35 + rand() * 0.65)] as const
  })
}
