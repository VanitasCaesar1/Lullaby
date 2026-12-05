import { deflateSync } from 'node:zlib'

// The shader in night-shader.ts, run on the CPU at build time for the social images, so they show the same sky as
// the page. Keep the two in step: each function here mirrors the GLSL function of the same name.

type V3 = [number, number, number]

const INK: V3 = [0.027, 0.043, 0.141]
const SKY: V3 = [0.059, 0.086, 0.278]
const DUSK: V3 = [0.133, 0.22, 0.784]
const CREAM: V3 = [1.0, 0.992, 0.969]
const GOLD: V3 = [0.937, 0.812, 0.573]
const LAVENDER: V3 = [0.561, 0.635, 1.0]
/** Where the sun lights the moon from when no date is given: a waxing crescent, about a fifth lit. */
export const crescentSun: V3 = [0.72, 0.36, -0.6]

const fract = (x: number) => x - Math.floor(x)
const clamp = (x: number, a: number, b: number) => Math.min(b, Math.max(a, x))
const smoothstep = (e0: number, e1: number, x: number) => {
  const t = clamp((x - e0) / (e1 - e0), 0, 1)
  return t * t * (3 - 2 * t)
}
const mix = (a: number, b: number, t: number) => a + (b - a) * t
const mix3 = (a: V3, b: V3, t: number): V3 => [mix(a[0], b[0], t), mix(a[1], b[1], t), mix(a[2], b[2], t)]
const scale3 = (a: V3, k: number): V3 => [a[0] * k, a[1] * k, a[2] * k]
const add3 = (a: V3, b: V3): V3 => [a[0] + b[0], a[1] + b[1], a[2] + b[2]]

function hash(x: number, y: number) {
  let px = fract(x * 123.34)
  let py = fract(y * 456.21)
  const d = px * (px + 45.32) + py * (py + 45.32)
  px += d
  py += d
  return fract(px * py)
}

function noise(x: number, y: number) {
  const ix = Math.floor(x)
  const iy = Math.floor(y)
  const fx = x - ix
  const fy = y - iy
  const ux = fx * fx * (3 - 2 * fx)
  const uy = fy * fy * (3 - 2 * fy)
  return mix(mix(hash(ix, iy), hash(ix + 1, iy), ux), mix(hash(ix, iy + 1), hash(ix + 1, iy + 1), ux), uy)
}

function fbm(x: number, y: number) {
  let v = 0
  let a = 0.5
  for (let i = 0; i < 5; i++) {
    v += a * noise(x, y)
    // GLSL's mat2(1.6, 1.2, -1.2, 1.6) * p, column-major.
    const nx = 1.6 * x - 1.2 * y
    const ny = 1.2 * x + 1.6 * y
    x = nx
    y = ny
    a *= 0.5
  }
  return v
}

interface Uniforms {
  res: [number, number]
  time: number
  moon: V3
  sea: number
  floor: V3
  sun: V3
  /** Added to each cloud layer's seed, so a scene can show different clouds. */
  seed: number
  /** The loose clouds' strength past the moon: 1 full, 0 none. */
  band: number
  /** Where a cloud layer's top starts to fade, in its soft heights (the shader's uFade). */
  fade: number
  /** The box the stars keep away from: left, bottom, right, top, y up. */
  calm: [number, number, number, number]
}

function field(u: Uniforms, x: number, y: number, drift: number, seed: number) {
  const qx = x + drift
  const warp = noise(qx * 0.55 + seed, y * 0.55 + u.time * 0.015)
  return fbm(qx + warp * 1.1, y + seed)
}

// The cards show the moon as a static waxing crescent (lit on the right), the default sun below; the page shows
// tonight's real phase, so the two differ on most nights. That is intended: the image cannot know the date.
/** The shader's halftone(), at one device pixel per CSS pixel. */
function halftone(px: number, py: number, tone: number, cell: number) {
  // GLSL's mat2(0.7071, 0.7071, -0.7071, 0.7071) * p, column-major.
  const gx = (0.7071 * px - 0.7071 * py) / cell
  const gy = (0.7071 * px + 0.7071 * py) / cell
  const r = 0.72 * Math.sqrt(clamp(tone, 0, 1))
  const aa = 0.8 / cell
  return smoothstep(r + aa, r - aa, Math.hypot(fract(gx) - 0.5, fract(gy) - 0.5))
}

/** The density a step toward the moon, shrinking to nothing at its centre (see the shader's clouds()). */
function towardMoon(u: Uniforms, px: number, py: number, x: number, y: number, drift: number, seed: number) {
  const mx = u.moon[0] - px
  const my = u.moon[1] - py
  const reach = Math.max(Math.hypot(mx, my), u.moon[2] * 2)
  return field(u, x + (mx / reach) * 0.09, y + (my / reach) * 0.09, drift, seed)
}

function shadeCloud(u: Uniforms, px: number, py: number, d: number, d2: number, cover: number, dens: number, body: V3): [V3, number] {
  const diffuse = clamp(0.5 + (d - d2) * 6, 0, 1)
  const md = Math.hypot(u.moon[0] - px, u.moon[1] - py)
  const near = Math.exp(-md / (u.moon[2] * 4))
  const light = mix3(scale3(mix3(LAVENDER, CREAM, 0.25), 0.62), GOLD, near)
  const edge = 1 - smoothstep(cover + 0.02, cover + 0.16, d)
  let col = mix3(scale3(body, 0.8), mix3(scale3(body, 1.7), light, 0.3 + 0.45 * near), diffuse)
  col = add3(col, scale3(light, edge * (0.25 + 0.8 * near) * diffuse))
  col = scale3(col, mix(1, 0.9, smoothstep(cover + 0.1, cover + 0.4, d)))
  col = mix3(col, scale3(mix3(GOLD, CREAM, 0.35), 0.9), 0.5 * (1 - smoothstep(u.moon[2] * 0.9, u.moon[2] * 1.8, md)))
  const shadow = clamp((0.55 - diffuse) * 2.2, 0, 1) * dens
  // The shaded side never goes darker than this, so no pocket of cloud reads as rock.
  const floorBody = mix3(u.floor, [0.09, 0.13, 0.4], 0.6)
  const dark = scale3(body, 0.62)
  const shaded: V3 = [Math.max(dark[0], floorBody[0]), Math.max(dark[1], floorBody[1]), Math.max(dark[2], floorBody[2])]
  col = mix3(col, shaded, halftone(px, py, shadow * 0.38, 6) * 0.6)
  const fringe = smoothstep(cover - 0.07, cover, d) * (1 - dens)
  const dots = halftone(px, py, fringe * 0.9, 6) * 0.8
  const dotColour = mix3(scale3(body, 1.6), light, 0.45 + 0.4 * near)
  const alpha = dens + (1 - dens) * dots
  return [mix3(dotColour, col, dens / Math.max(alpha, 0.0001)), alpha]
}

function clouds(
  u: Uniforms,
  px: number,
  py: number,
  size: number,
  speed: number,
  seed: number,
  top: number,
  soft: number,
  body: V3,
): [V3, number] {
  const h = (py - top) / soft
  if (h > 2) return [[0, 0, 0], 0]
  seed += u.seed
  const x = (px / size) * 0.62
  const y = py / size
  const drift = u.time * speed
  let d = field(u, x, y, drift, seed)
  const cover = 0.36 + 0.34 * smoothstep(-1.2, 1.2, h - 1.3 * (d - 0.5))
  const gate = 1 - smoothstep(0.1, 0.18, Math.abs(d - cover))
  if (gate > 0) {
    d += gate * (0.16 * (noise(x * 5 + drift * 2, y * 5 + seed) - 0.5) + 0.06 * (noise(x * 14 + seed, y * 14 + seed) - 0.5))
  }
  let dens = smoothstep(cover, cover + 0.05, d)
  const fade = 1 - smoothstep(u.fade, 2, h)
  dens *= fade
  dens = Math.max(dens, smoothstep(-1, -2.4, h))
  const d2 = towardMoon(u, px, py, x, y, drift, seed)
  const [col, alpha] = shadeCloud(u, px, py, d, d2, cover, dens, body)
  return [col, Math.max(dens, alpha * fade)]
}

function cloudlets(u: Uniforms, px: number, py: number, centre: number, spread: number, body: V3): [V3, number] {
  if (u.band < 0.05) return [[0, 0, 0], 0]
  const limb = smoothstep(0.9, 1.05, Math.hypot(px - u.moon[0], py - u.moon[1]) / u.moon[2])
  if (limb <= 0) return [[0, 0, 0], 0]
  const w = Math.exp(-(((py - centre) / spread) ** 2)) * smoothstep(u.res[0] * 0.45, u.res[0] * 0.7, px)
  if (w < 0.03) return [[0, 0, 0], 0]
  const x = (px / 230) * 0.5
  const y = py / 230
  const drift = u.time * 0.02
  let d = field(u, x, y, drift, 6.6)
  const cover = 0.7 - 0.1 * w
  const gate = 1 - smoothstep(0.1, 0.18, Math.abs(d - cover))
  if (gate > 0) {
    d += gate * 0.06 * (noise(x * 6 + drift * 2, y * 6 + 6.6) - 0.5)
  }
  const dens = smoothstep(cover, cover + 0.05, d)
  const d2 = towardMoon(u, px, py, x, y, drift, 6.6)
  const [col, alpha] = shadeCloud(u, px, py, d, d2, cover, dens, body)
  return [col, alpha * smoothstep(0.03, 0.4, w) * u.band * limb]
}

/** The distance from a point to the outside of a box (left, bottom, right, top), 0 inside it. */
function sdBox(px: number, py: number, b: [number, number, number, number]) {
  return Math.hypot(Math.max(b[0] - px, px - b[2], 0), Math.max(b[1] - py, py - b[3], 0))
}

function stars(u: Uniforms, px: number, py: number, calm: number, md: number): V3 {
  let s: V3 = [0, 0, 0]
  const cx = Math.floor(px / 26)
  const cy = Math.floor(py / 26)
  const h = hash(cx, cy)
  if (h > 0.7) {
    const ax = (hash(cx + 7.1, cy + 7.1) - 0.5) * 18
    const ay = (hash(cx + 3.7, cy + 3.7) - 0.5) * 18
    const r = 0.45 + 0.85 * hash(cx + 1.9, cy + 1.9)
    const twinkle = 0.6 + 0.4 * Math.sin(u.time * (0.7 + 2.2 * hash(cx + 5.3, cy + 5.3)) + h * 40)
    const fx = px - (cx + 0.5) * 26 - ax
    const fy = py - (cy + 0.5) * 26 - ay
    const b = smoothstep(r + 0.9, r - 0.5, Math.hypot(fx, fy)) * twinkle * (0.3 + 0.7 * hash(cx + 9, cy + 9))
    s = add3(s, scale3(mix3(CREAM, LAVENDER, 0.5 * hash(cx + 2.2, cy + 2.2)), b * mix(0.3, 1, calm)))
  }
  const c2x = Math.floor(px / 150)
  const c2y = Math.floor(py / 150)
  const h2 = hash(c2x + 11, c2y + 11)
  if (h2 > 0.55) {
    const dx = px - (c2x + 0.5) * 150 - (hash(c2x + 4.4, c2y + 4.4) - 0.5) * 110
    const dy = py - (c2y + 0.5) * 150 - (hash(c2x + 8.8, c2y + 8.8) - 0.5) * 110
    const twinkle = 0.65 + 0.35 * Math.sin(u.time * (0.5 + hash(c2x, c2y)) + h2 * 20)
    const core = Math.exp(-(dx * dx + dy * dy) / 2.4)
    const spikes =
      Math.exp(-Math.abs(dx) * 0.9 - Math.abs(dy) * 0.22) + Math.exp(-Math.abs(dy) * 0.9 - Math.abs(dx) * 0.22)
    s = add3(s, scale3(mix3(CREAM, GOLD, 0.6), (core + 0.5 * spikes) * twinkle * calm * smoothstep(u.moon[2] * 2, u.moon[2] * 2.6, md)))
  }
  return s
}

function shade(u: Uniforms, px: number, py: number): V3 {
  const hgt = u.res[1]
  const [mxC, myC, mr] = u.moon
  const y = py / hgt
  let col = mix3(scale3(DUSK, 0.6), SKY, smoothstep(0, 0.5, y))
  col = mix3(col, INK, smoothstep(0.5, 1, y))

  const md = Math.hypot(px - mxC, py - myC)
  const sun = u.sun
  const lit = (1 + sun[2] / Math.hypot(...sun)) / 2
  const gx = mxC + sun[0] * mr * 0.55
  const gy = myC + sun[1] * mr * 0.55
  const edge = Math.max(Math.hypot(px - gx, py - gy) - mr * 0.45, 0)
  const glow = (0.2 * Math.exp(-edge / (mr * 0.45)) + 0.08 * Math.exp(-edge / (mr * 2.6))) * (0.8 + lit)
  col = add3(col, scale3(mix3(GOLD, CREAM, 0.3), glow))
  col = add3(col, scale3(GOLD, 0.14 * halftone(px, py, (glow - 0.05) * 4 * smoothstep(mr * 1.02, mr * 1.3, md), 6)))
  const horizon = smoothstep(u.sea + 200, u.sea + 30, py) * smoothstep(u.sea - 30, u.sea + 30, py)
  col = mix3(col, scale3(LAVENDER, 0.5), halftone(px, py, horizon * 0.45, 6) * 0.25)

  const fade = smoothstep(mr * 1.02, mr * 1.8, md) * smoothstep(u.sea * 0.7, u.sea * 1.5, py)
  const calm = smoothstep(0, 90, sdBox(px, py, u.calm))
  if (fade > 0) col = add3(col, scale3(stars(u, px, py, calm, md), fade))

  if (md < mr + 2) {
    const nx = (px - mxC) / mr
    const ny = (py - myC) / mr
    const nz = Math.sqrt(Math.max(0, 1 - nx * nx - ny * ny))
    const ll = Math.hypot(...sun)
    const facing = (nx * sun[0] + ny * sun[1] + nz * sun[2]) / ll
    const day = smoothstep(-0.02, 0.1, facing)
    const seas = smoothstep(0.42, 0.62, fbm(nx * 1.8 + 3.1, ny * 1.8 + 3.1))
    const grain = fbm(nx * 9 + 1.3, ny * 9 + 1.3)
    const albedo = 1 - 0.18 * seas - 0.08 * grain
    let dayColour = scale3(mix3(mix3(GOLD, CREAM, 0.5), CREAM, smoothstep(0.7, 0.97, albedo)), 0.92 + 0.14 * smoothstep(0, 0.5, facing))
    dayColour = mix3(dayColour, CREAM, 0.35 * smoothstep(0.75, 1, Math.hypot(nx, ny)) * day)
    const earthshine = add3(scale3(col, 0.62), scale3([0.05, 0.06, 0.11], 0.8 + 0.4 * albedo))
    const mc = mix3(earthshine, dayColour, day)
    col = mix3(col, mc, smoothstep(mr + 0.8, mr - 0.8, md))
  }

  const loose = cloudlets(u, px, py, myC - mr * 0.8, mr * 0.65, [0.08, 0.11, 0.34])
  col = mix3(col, loose[0], loose[1])
  const far = clouds(u, px, py, 260, 0.01, 1.7, u.sea + 70, 65, scale3(DUSK, 0.6))
  col = mix3(col, far[0], far[1] * 0.95)
  const mid = clouds(u, px, py, 340, 0.016, 4.3, u.sea + 40, 70, [0.09, 0.13, 0.4])
  col = mix3(col, mid[0], mid[1])
  const near = clouds(u, px, py, 460, 0.024, 9.1, u.sea - 40, 70, mix3(scale3(u.floor, 1.4), [0.09, 0.13, 0.4], 0.5))
  col = mix3(col, near[0], near[1])

  col = mix3(col, u.floor, smoothstep(90, 0, py))
  col = mix3(col, INK, smoothstep(hgt - 70, hgt, py))
  return col
}

/** One frame of the night sky as a PNG, `width` × `height`, moon and cloud sea placed as on the page. */
export function renderNightPng(opts: {
  width: number
  height: number
  moon: V3
  sea: number
  floor: V3
  time: number
  sun?: V3
  /** Whether the loose clouds drift past the moon (the hero's), default off. */
  band?: boolean
  /** A box the stars keep away from, as the page's copy: left, bottom, right, top with y up. Default: none. */
  calm?: [number, number, number, number]
}) {
  const { width, height } = opts
  const sun = opts.sun ?? crescentSun
  const l = Math.hypot(...sun)
  const u: Uniforms = {
    res: [width, height],
    time: opts.time,
    moon: opts.moon,
    sea: opts.sea,
    floor: opts.floor,
    sun: [sun[0] / l, sun[1] / l, sun[2] / l],
    seed: 0,
    band: opts.band ? 1 : 0,
    fade: 0.9,
    calm: opts.calm ?? [-1e4, -1e4, -1e4, -1e4],
  }
  const stride = width * 3 + 1
  const raw = Buffer.alloc(stride * height)
  for (let row = 0; row < height; row++) {
    raw[row * stride] = 0
    // PNG rows run top down; the shader's y runs bottom up. Sample at the pixel's centre, as gl_FragCoord does.
    const py = height - row - 0.5
    for (let col = 0; col < width; col++) {
      const c = shade(u, col + 0.5, py)
      const dither = (hash(col + 0.5, py) - 0.5) / 255
      const o = row * stride + 1 + col * 3
      raw[o] = Math.round(clamp(c[0] + dither, 0, 1) * 255)
      raw[o + 1] = Math.round(clamp(c[1] + dither, 0, 1) * 255)
      raw[o + 2] = Math.round(clamp(c[2] + dither, 0, 1) * 255)
    }
  }
  return encodePng(width, height, raw)
}

const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
  return c >>> 0
})

function crc32(buf: Buffer) {
  let c = 0xffffffff
  for (const byte of buf) c = (crcTable[(c ^ byte) & 0xff] as number) ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}

function chunk(type: string, data: Buffer) {
  const len = Buffer.alloc(4)
  len.writeUInt32BE(data.length)
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data])
  const crc = Buffer.alloc(4)
  crc.writeUInt32BE(crc32(body))
  return Buffer.concat([len, body, crc])
}

/** An 8-bit RGB PNG from rows that each start with filter byte 0. */
function encodePng(width: number, height: number, raw: Buffer) {
  const header = Buffer.alloc(13)
  header.writeUInt32BE(width, 0)
  header.writeUInt32BE(height, 4)
  header[8] = 8
  header[9] = 2
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', header),
    chunk('IDAT', deflateSync(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ])
}
