import { useEffect, useRef, type RefObject } from 'react'
import { useReducedMotion } from '@/lib/use-reduced-motion'
import { doctor, person, randomLook, receptionist, text, treatoScreen, type Ctx, type Look } from './pixel'

/*
 * Copied from treato-clinic src/components/landing/PixelOpd.tsx (reduced-motion hook is local; the header ticker is left out).
 * The footer's pixel OPD, on a loop: a patient walks in, stops at reception (a Treato screen on the
 * desk), takes a chair under the token TV, goes into Dr. Rao's room when the TV shows their token,
 * sits while she writes the Rx on her Treato laptop, picks up medicines at the pharmacy and leaves.
 * 300 × 80 art pixels, scaled up crisp. Runs only while on screen; reduced motion draws one still.
 */

const W = 300
const H = 80
const FLOOR = 72
const SPEED = 20 // art pixels a second
const X = {
  enter: -10,
  reception: 58,
  chairs: [86, 98, 110, 122, 134],
  door1: 150,
  patientChair: 176,
  door2: 238,
  pharmacy: 258,
  leave: W + 12,
}

type Phase = 'enter' | 'reception' | 'toSeat' | 'seated' | 'toRoom' | 'consult' | 'toPharmacy' | 'pharmacy' | 'leave'
interface Patient {
  id: number
  look: Look
  x: number
  target: number
  phase: Phase
  wait: number
  token: number
  seat: number
  paper: boolean
}

export function usePixelLoop(canvas: RefObject<HTMLCanvasElement | null>, draw: (g: Ctx, t: number, dt: number) => void, deps: unknown[] = []) {
  const reduce = useReducedMotion()
  useEffect(() => {
    const el = canvas.current
    const g = el?.getContext('2d')
    if (!el || !g) return
    g.imageSmoothingEnabled = false
    let raf = 0
    let last = 0
    let visible = false
    const io = new IntersectionObserver(([e]) => {
      visible = e.isIntersecting
      if (visible && !raf && !reduce) raf = requestAnimationFrame(frame)
    })
    io.observe(el)
    const frame = (now: number) => {
      raf = 0
      const dt = last ? Math.min(0.05, (now - last) / 1000) : 0
      last = now
      draw(g, now, dt)
      if (visible && !reduce) raf = requestAnimationFrame(frame)
      else last = 0
    }
    // One still frame first, so the scene is there even before it moves (and for reduced motion).
    draw(g, 0, 0)
    return () => {
      cancelAnimationFrame(raf)
      io.disconnect()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canvas, reduce, ...deps])
}

function scenery(g: Ctx, t: number) {
  // wall, skirting, floor
  g.fillStyle = '#eef3fb'
  g.fillRect(0, 0, W, FLOOR)
  g.fillStyle = '#dbe5f4'
  g.fillRect(0, FLOOR - 3, W, 3)
  // floor tiles with a soft shine
  g.fillStyle = '#c9d6ea'
  g.fillRect(0, FLOOR, W, H - FLOOR)
  for (let x = 0; x < W; x += 10) {
    g.fillStyle = '#b9c8e1'
    g.fillRect(x, FLOOR, 1, H - FLOOR)
  }
  g.fillStyle = '#dbe5f4'
  g.fillRect(0, FLOOR + 1, W, 1)
  // wall clock with a moving hand
  g.fillStyle = '#ffffff'
  g.fillRect(56, 14, 9, 9)
  g.fillStyle = '#334155'
  g.fillRect(56, 14, 9, 1)
  g.fillRect(56, 22, 9, 1)
  g.fillRect(56, 14, 1, 9)
  g.fillRect(64, 14, 1, 9)
  g.fillRect(60, 16, 1, 3)
  const hand = Math.floor(t / 1000) % 4
  g.fillStyle = '#e11d48'
  g.fillRect(60 + [0, 1, 0, -1][hand] * 2, 18 + [-1, 0, 1, 0][hand] * 2, 1, 1)
  // OPD sign over the entrance
  g.fillStyle = '#0c1830'
  g.fillRect(3, FLOOR - 37, 17, 8)
  text(g, 'OPD', 5, FLOOR - 36, '#8fb0f7')
  // entrance door with a green "open" light
  g.fillStyle = '#9fb3d3'
  g.fillRect(2, FLOOR - 26, 18, 26)
  g.fillStyle = '#cfdaee'
  g.fillRect(4, FLOOR - 24, 14, 24)
  g.fillStyle = '#10b981'
  g.fillRect(10, FLOOR - 29, 2, 2)
  // window with sky
  g.fillStyle = '#9fb3d3'
  g.fillRect(26, 10, 22, 16)
  g.fillStyle = '#bfe0ff'
  g.fillRect(27, 11, 20, 14)
  g.fillStyle = '#ffffff'
  g.fillRect(30 + (Math.floor(t / 900) % 8), 14, 6, 2)
  // reception desk + receptionist + Treato screen
  receptionist(g, 40, FLOOR - 6, t)
  treatoScreen(g, 47, FLOOR - 24, 9, 7, t)
  g.fillStyle = '#3a76f0'
  g.fillRect(30, FLOOR - 14, 26, 14)
  g.fillStyle = '#2e5ec0'
  g.fillRect(30, FLOOR - 14, 26, 2)
  g.fillStyle = '#ffffff'
  g.fillRect(36, FLOOR - 9, 14, 1)
  // plant
  g.fillStyle = '#16a34a'
  g.fillRect(70, FLOOR - 14, 5, 6)
  g.fillRect(68, FLOOR - 11, 3, 3)
  g.fillRect(74, FLOOR - 12, 3, 3)
  g.fillStyle = '#b45309'
  g.fillRect(69, FLOOR - 8, 7, 8)
  // waiting chairs
  for (const cx of X.chairs) {
    g.fillStyle = '#94a3b8'
    g.fillRect(cx - 1, FLOOR - 10, 9, 2)
    g.fillRect(cx + 7, FLOOR - 16, 2, 8)
    g.fillRect(cx, FLOOR - 8, 1, 8)
    g.fillRect(cx + 6, FLOOR - 8, 1, 8)
  }
  // partition with the doctor's door, and a name plate
  g.fillStyle = '#c3d1e8'
  g.fillRect(X.door1 - 2, 0, 4, FLOOR - 24)
  g.fillRect(X.door2 - 2, 0, 4, FLOOR - 24)
  g.fillStyle = '#0c1830'
  g.fillRect(X.door1 + 4, FLOOR - 34, 13, 7)
  text(g, 'DR', X.door1 + 6, FLOOR - 33, '#ffffff')
  // doctor's room: back wall tint, diploma, desk, laptop with Treato
  g.fillStyle = '#e6eefa'
  g.fillRect(X.door1 + 2, 0, X.door2 - X.door1 - 4, FLOOR - 3)
  g.fillStyle = '#fbbf24'
  g.fillRect(206, 16, 12, 9)
  g.fillStyle = '#fff7e0'
  g.fillRect(207, 17, 10, 7)
  // ceiling strip and pendant lamps with a warm pool of light
  g.fillStyle = '#dde6f3'
  g.fillRect(0, 0, W, 3)
  for (const lx of [76, 178, 226, 262]) {
    g.fillStyle = '#94a3b8'
    g.fillRect(lx, 3, 1, 5)
    g.fillStyle = '#334155'
    g.fillRect(lx - 3, 8, 7, 2)
    g.fillStyle = Math.floor(t / 1600 + lx) % 7 === 0 ? '#fde68a' : '#fef3c7'
    g.fillRect(lx - 2, 10, 5, 1)
    g.fillStyle = 'rgba(254, 243, 199, 0.35)'
    g.fillRect(lx - 6, 11, 13, 2)
    g.fillStyle = 'rgba(254, 243, 199, 0.18)'
    g.fillRect(lx - 9, 13, 19, 3)
  }
}

function roomFront(g: Ctx, t: number, typing: boolean) {
  doctor(g, 206, FLOOR - 7, typing ? Math.floor(t / 140) : 0)
  g.fillStyle = '#8b5e34'
  g.fillRect(190, FLOOR - 14, 34, 3)
  g.fillRect(192, FLOOR - 11, 2, 11)
  g.fillRect(220, FLOOR - 11, 2, 11)
  // laptop: open lid with a Treato screen
  g.fillStyle = '#cbd5e1'
  g.fillRect(196, FLOOR - 15, 10, 1)
  treatoScreen(g, 197, FLOOR - 22, 8, 6, typing ? t : 0)
  // patient chair
  g.fillStyle = '#94a3b8'
  g.fillRect(X.patientChair - 1, FLOOR - 10, 9, 2)
  g.fillRect(X.patientChair - 2, FLOOR - 16, 2, 8)
  g.fillRect(X.patientChair, FLOOR - 8, 1, 8)
  g.fillRect(X.patientChair + 6, FLOOR - 8, 1, 8)
  // pharmacy counter with a green cross and a pharmacist
  person(g, { skin: '#8d5a3b', hair: '#1b1410', top: '#16a34a', bottom: '#1e293b', kind: 'man' }, 266, FLOOR - 6, { sit: true, facing: -1 })
  g.fillStyle = '#e2e8f0'
  g.fillRect(248, FLOOR - 13, 30, 13)
  g.fillStyle = '#16a34a'
  g.fillRect(260, FLOOR - 10, 6, 2)
  g.fillRect(262, FLOOR - 12, 2, 6)
}

function tv(g: Ctx, token: number | null, t: number) {
  g.fillStyle = '#0c1830'
  g.fillRect(96, 8, 34, 20)
  g.fillStyle = '#16223a'
  g.fillRect(98, 10, 30, 16)
  text(g, 'NOW', 100, 12, '#8fb0f7')
  if (token !== null) text(g, String(token).padStart(2, '0'), 110, 19, Math.floor(t / 400) % 2 ? '#ffffff' : '#bfe0ff')
  g.fillStyle = '#10b981'
  g.fillRect(125, 12, 1, 1)
  g.fillStyle = '#475569'
  g.fillRect(112, 28, 2, 3)
}

export function PixelOpd({ className }: { className?: string }) {
  const ref = useRef<HTMLCanvasElement>(null)
  const sim = useRef({ patients: [] as Patient[], nextId: 1, nextToken: 14, spawnIn: 0.4, serving: 13 as number | null })

  usePixelLoop(ref, (g, t, dt) => {
    const s = sim.current
    // Spawn a new patient now and then, while there is a chair to take.
    s.spawnIn -= dt
    const seatsTaken = new Set(s.patients.filter((p) => p.seat >= 0).map((p) => p.seat))
    if (s.spawnIn <= 0 && s.patients.length < 7 && seatsTaken.size < X.chairs.length) {
      s.patients.push({ id: s.nextId, look: randomLook(s.nextId), x: X.enter, target: X.reception, phase: 'enter', wait: 0, token: 0, seat: -1, paper: false })
      s.nextId++
      s.spawnIn = 2.2 + ((s.nextId * 7) % 5) * 0.35
    }
    // Call the next token when the doctor's room is free.
    const roomBusy = s.patients.some((p) => p.phase === 'toRoom' || p.phase === 'consult')
    if (!roomBusy) {
      const next = s.patients.filter((p) => p.phase === 'seated').sort((a, b) => a.token - b.token)[0]
      if (next) {
        next.phase = 'toRoom'
        next.target = X.patientChair
        next.seat = -1
        s.serving = next.token
      }
    }
    for (const p of s.patients) {
      const moving = Math.abs(p.target - p.x) > 0.5
      if (moving) p.x += Math.sign(p.target - p.x) * Math.min(Math.abs(p.target - p.x), SPEED * dt)
      else if (p.wait > 0) p.wait -= dt
      else if (p.phase === 'enter') {
        p.phase = 'reception'
        p.wait = 0.9
      } else if (p.phase === 'reception') {
        const free = X.chairs.findIndex((_, i) => !s.patients.some((q) => q.seat === i))
        p.token = s.nextToken++
        p.seat = free < 0 ? 0 : free
        p.phase = 'toSeat'
        p.target = X.chairs[p.seat] + 1
      } else if (p.phase === 'toSeat') p.phase = 'seated'
      else if (p.phase === 'toRoom') {
        p.phase = 'consult'
        p.wait = 2.6
      } else if (p.phase === 'consult') {
        p.phase = 'toPharmacy'
        p.paper = true
        p.target = X.pharmacy - 10
      } else if (p.phase === 'toPharmacy') {
        p.phase = 'pharmacy'
        p.wait = 0.8
      } else if (p.phase === 'pharmacy') {
        p.phase = 'leave'
        p.target = X.leave
      }
    }
    s.patients = s.patients.filter((p) => !(p.phase === 'leave' && p.x >= X.leave - 0.5))

    g.clearRect(0, 0, W, H)
    scenery(g, t)
    tv(g, s.serving, t)
    const consulting = s.patients.some((p) => p.phase === 'consult')
    roomFront(g, t, consulting)
    for (const p of s.patients) {
      // a small shadow under everyone standing
      const standing = !(p.phase === 'seated' || p.phase === 'consult')
      if (standing) {
        g.fillStyle = 'rgba(12, 24, 48, 0.18)'
        g.fillRect(Math.round(p.x), FLOOR, 7, 1)
      }
    }
    for (const p of s.patients) {
      const walking = Math.abs(p.target - p.x) > 0.5
      const sit = p.phase === 'seated' || p.phase === 'consult'
      person(g, p.look, Math.round(p.x), sit ? FLOOR - 6 : FLOOR, {
        frame: walking ? Math.floor(t / 170) : 0,
        sit,
        paper: p.paper,
      })
      // the called patient carries their token above them on the way in
      if (p.phase === 'toRoom') {
        const bx = Math.round(p.x) - 2
        const by = FLOOR - 24
        g.fillStyle = '#3a76f0'
        g.fillRect(bx, by, 11, 8)
        g.fillRect(bx + 4, by + 8, 2, 1)
        text(g, String(p.token).padStart(2, '0'), bx + 2, by + 2, '#ffffff')
      }
    }
  })

  return <canvas ref={ref} width={W} height={H} className={className} role="img" aria-label="A pixel clinic: patients check in, wait for their token on the TV, see the doctor and leave with their prescription." />
}
