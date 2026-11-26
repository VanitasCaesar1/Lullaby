/*
 * A tiny pixel-art OPD, drawn on a canvas at 1 logical pixel per art pixel and scaled up crisp
 * (image-rendering: pixelated). Patients walk in, stop at reception, wait under the token TV, go in
 * when their token is called, see the doctor (who works on a Treato laptop) and leave with their
 * prescription. Pure drawing and simulation; the React wrappers own the canvas and the clock.
 */

export type Ctx = CanvasRenderingContext2D

/** 3x5 digits for the token board and signs. */
const DIGITS: Record<string, string[]> = {
  '0': ['111', '101', '101', '101', '111'],
  '1': ['010', '110', '010', '010', '111'],
  '2': ['111', '001', '111', '100', '111'],
  '3': ['111', '001', '111', '001', '111'],
  '4': ['101', '101', '111', '001', '001'],
  '5': ['111', '100', '111', '001', '111'],
  '6': ['111', '100', '111', '101', '111'],
  '7': ['111', '001', '010', '010', '010'],
  '8': ['111', '101', '111', '101', '111'],
  '9': ['111', '101', '111', '001', '111'],
  O: ['111', '101', '101', '101', '111'],
  P: ['111', '101', '111', '100', '100'],
  D: ['110', '101', '101', '101', '110'],
  R: ['110', '101', '110', '101', '101'],
  N: ['1001', '1101', '1011', '1001', '1001'],
  W: ['10001', '10001', '10101', '10101', '01010'],
  ' ': ['000', '000', '000', '000', '000'],
}

export function text(g: Ctx, s: string, x: number, y: number, color: string) {
  g.fillStyle = color
  let cx = x
  for (const ch of s) {
    const rows = DIGITS[ch] ?? DIGITS[' ']
    rows.forEach((row, ry) => [...row].forEach((c, rx) => c === '1' && g.fillRect(cx + rx, y + ry, 1, 1)))
    cx += rows[0].length + 1
  }
}

const SKIN = ['#8d5a3b', '#a8693f', '#c38a5c', '#7a4a2e']
const HAIR = ['#1b1410', '#2b1d14', '#3a2a1f', '#6b6b6b']
const CLOTH = ['#e2558e', '#2aa4a0', '#e0a526', '#3a76f0', '#c0392b', '#7a5af5', '#16a34a', '#f97316']

export interface Look {
  skin: string
  hair: string
  top: string
  bottom: string
  kind: 'man' | 'woman' | 'kid' | 'elder'
}

export function randomLook(seed: number): Look {
  const r = (n: number) => Math.floor(((Math.sin(seed * 9301 + n * 49297) + 1) / 2) * 1000)
  const kinds: Look['kind'][] = ['man', 'woman', 'woman', 'man', 'kid', 'elder']
  const kind = kinds[r(1) % kinds.length]
  return {
    skin: SKIN[r(2) % SKIN.length],
    hair: kind === 'elder' ? '#d4d4d4' : HAIR[r(3) % HAIR.length],
    top: CLOTH[r(4) % CLOTH.length],
    bottom: kind === 'woman' ? CLOTH[(r(4) + 3) % CLOTH.length] : ['#334155', '#1e293b', '#475569', '#57534e'][r(5) % 4],
    kind,
  }
}

/**
 * A person, 7 wide and 13 tall (a kid is 10), feet at (x, y). `frame` swaps the legs while walking;
 * `sit` folds them; `paper` puts a white Rx in the hand.
 */
export function person(g: Ctx, look: Look, x: number, y: number, o: { frame?: number; sit?: boolean; paper?: boolean; facing?: 1 | -1 } = {}) {
  const h = look.kind === 'kid' ? 10 : 13
  const top = y - h
  const px = (dx: number, dy: number, c: string, w = 1, hh = 1) => {
    g.fillStyle = c
    g.fillRect(x + dx, top + dy, w, hh)
  }
  // head
  px(2, 0, look.hair, 3, 1)
  px(1, 1, look.hair, 1, 2)
  px(2, 1, look.skin, 3, 3)
  if (look.kind === 'woman') px(5, 1, look.hair, 1, 4)
  if (look.kind === 'elder') px(5, 1, look.hair, 1, 2)
  // body
  const bodyH = look.kind === 'kid' ? 3 : 5
  px(1, 4, look.top, 5, bodyH)
  if (look.kind === 'woman') px(1, 4 + bodyH, look.top, 5, 1) // saree drape over the waist
  px(0, 5, look.skin, 1, 2)
  px(6, 5, look.skin, 1, 2)
  if (o.paper) px(o.facing === -1 ? -1 : 7, 6, '#ffffff', 2, 2)
  // legs
  const legY = 4 + bodyH + (look.kind === 'woman' ? 1 : 0)
  const legH = h - legY
  if (o.sit) {
    px(1, legY, look.bottom, 5, 2)
    px(o.facing === -1 ? 0 : 4, legY + 2, look.bottom, 2, Math.max(1, legH - 2))
    return
  }
  if (look.kind === 'woman') {
    px(1, legY, look.bottom, 5, legH - 1)
    px(1 + ((o.frame ?? 0) % 2), h - 1, '#1f2937', 2, 1)
    px(4 - ((o.frame ?? 0) % 2), h - 1, '#1f2937', 2, 1)
    return
  }
  const f = (o.frame ?? 0) % 2
  px(1 + f, legY, look.bottom, 2, legH)
  px(4 - f, legY, look.bottom, 2, legH)
  if (look.kind === 'elder') px(7, legY - 3, '#8b5e34', 1, legH + 3) // walking stick
}

/** Dr. Asha Rao: white coat, stethoscope, seated at her desk. */
export function doctor(g: Ctx, x: number, y: number, typing: number) {
  const top = y - 13
  const px = (dx: number, dy: number, c: string, w = 1, hh = 1) => {
    g.fillStyle = c
    g.fillRect(x + dx, top + dy, w, hh)
  }
  px(2, 0, '#1b1410', 3, 1)
  px(1, 1, '#1b1410', 1, 4)
  px(5, 1, '#1b1410', 1, 4)
  px(2, 1, '#a8693f', 3, 3)
  px(1, 4, '#f8fafc', 5, 6)
  px(3, 5, '#334155', 1, 3) // stethoscope
  px(2, 7, '#334155', 3, 1)
  px(0, 6 + (typing % 2), '#a8693f', 1, 1)
  px(6, 6 + ((typing + 1) % 2), '#a8693f', 1, 1)
}

export function receptionist(g: Ctx, x: number, y: number, t: number) {
  person(g, { skin: '#c38a5c', hair: '#1b1410', top: '#3a76f0', bottom: '#1e293b', kind: 'woman' }, x, y, { sit: true, facing: 1 })
  g.fillStyle = '#c38a5c'
  g.fillRect(x + 7, y - 7 + (Math.floor(t / 300) % 2), 1, 1)
}

/** A desk screen showing Treato: blue window, white rows, a token tile. */
export function treatoScreen(g: Ctx, x: number, y: number, w: number, h: number, t: number) {
  g.fillStyle = '#0f172a'
  g.fillRect(x - 1, y - 1, w + 2, h + 2)
  g.fillStyle = '#eaf1fe'
  g.fillRect(x, y, w, h)
  g.fillStyle = '#3a76f0'
  g.fillRect(x, y, w, 2)
  for (let r = 0; r < Math.floor((h - 3) / 2); r++) {
    g.fillStyle = r === Math.floor(t / 700) % Math.max(1, Math.floor((h - 3) / 2)) ? '#3a76f0' : '#ffffff'
    g.fillRect(x + 1, y + 3 + r * 2, w - 2, 1)
  }
}
