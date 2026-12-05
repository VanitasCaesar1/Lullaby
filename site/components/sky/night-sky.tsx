'use client'

import { useEffect, useRef, useState, type CSSProperties } from 'react'
import { moonPhase, type MoonPhase } from './moon-phase'
import { fragmentShader, vertexShader } from './night-shader'
import { Moon } from './sky'
import styles from './sky.module.css'

type Variant = 'hero' | 'closing'

/** Where the moon and the cloud sea sit in a canvas of w × h CSS px (y up from the bottom). */
type V3 = [number, number, number]

interface Scene {
  moon: V3
  sea: number
  floor: V3
  /** Strength of the loose clouds past the moon, 0 to 1. */
  band: number
  /** Where each cloud layer's top starts to fade (the shader's uFade): lower is a longer, softer fade. */
  fade: number
  /** Which clouds: the closing shows different ones from the hero. */
  seed: number
}

const clamp = (x: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, x))

/**
 * The hero is the rising moon over a sea of cloud with loose clouds brushing its lower edge. The closing is the same
 * sky a little later: a bigger moon setting into the sea, drawn behind the clouds, and no loose ones.
 */
function scene(variant: Variant, w: number, h: number): Scene {
  const narrow = w < 720
  if (variant === 'hero') {
    const r = narrow ? 52 : clamp(Math.min(w, h) * 0.135, 84, 148)
    const cx = narrow ? w - r - 44 : Math.min(w * 0.77, w / 2 + 452)
    const sea = narrow ? 92 : 112
    // On a landscape screen the copy is centred and the moon rides level with its middle (a touch above), low enough
    // that the loose clouds under it run into the cloud sea and leave no empty band of sky between them; never so low
    // that the far layer (70px above the sea) reaches past a quarter of the disc. On a portrait one the copy sits low,
    // so the moon keeps the sky above it.
    const portrait = h > w
    const cy = narrow
      ? h - r - 104
      : portrait
        ? h - Math.max(h * 0.27, r + 128)
        : Math.max(h * 0.52, sea + 70 + r * 0.75)
    const band = narrow ? 0 : w < 1100 ? 0.5 : 1
    return { moon: [cx, cy, r], sea, floor: [0.043, 0.063, 0.208], band, fade: 0.9, seed: 0 }
  }
  const r = narrow ? 84 : clamp(Math.min(w, h) * 0.2, 110, 190)
  const sea = narrow ? 130 : 170
  return { moon: [w * (narrow ? 0.7 : 0.74), sea + r * 0.55, r], sea, floor: [0.059, 0.086, 0.278], band: 0, fade: narrow ? 0 : 0.9, seed: 4.4 }
}

/** The moon's annotation: a line and a sentence to the left of the disc, in the part of the sky the clouds leave clear. */
function annotation(phase: MoonPhase) {
  if (phase.name === 'New moon') return 'Tonight is a new moon.'
  if (phase.name === 'Full moon') return 'Tonight\u2019s moon is full.'
  const name = phase.name.toLowerCase()
  const article = name.endsWith('quarter') ? 'at' : 'a'
  return (
    <>
      Tonight&rsquo;s moon is {article} {name}, <span className={styles.figure}>{Math.round(phase.lit * 100)}%</span> lit.
    </>
  )
}

/** Where the annotation's sentence ends, and how high it sits, in CSS px from the section's top left. */
function notePlace(w: number, h: number, moon: V3) {
  const [cx, cy, r] = moon
  const rise = 0.42
  const line = w < 720 ? 24 : 40
  // The limb's x at that height, then 10px out, the line, and 10px more.
  const limb = cx - r * Math.sqrt(1 - rise * rise)
  return { x: limb - 10 - line - 10, y: h - cy - r * rise }
}

/**
 * The night sky behind a section, drawn by a WebGL shader (night-shader.ts): drifting moonlit clouds, tonight's moon
 * in its real phase and twinkling stars. It runs at 30 frames a second only while on screen and the tab is visible,
 * holds still on a single frame for reduced motion, and falls back to the section's own gradient and a static moon
 * without WebGL. The hero annotates its moon with the phase. A `[data-sky-calm]` element inside the section (the
 * copy) keeps the bright stars away from itself.
 */
export function NightSky({ variant }: { variant: Variant }) {
  const ref = useRef<HTMLCanvasElement>(null)
  const [failed, setFailed] = useState(false)
  const [ready, setReady] = useState(false)
  const [placed, setPlaced] = useState<{ w: number; h: number; moon: V3; phase: MoonPhase }>()

  useEffect(() => {
    const canvas = ref.current
    if (!canvas) return
    const gl = canvas.getContext('webgl', {
      alpha: false,
      antialias: false,
      depth: false,
      stencil: false,
      powerPreference: 'low-power',
    })
    const program = gl && link(gl)
    if (!gl || !program) {
      setFailed(true)
      return
    }
    gl.useProgram(program)
    const buffer = gl.createBuffer()
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer)
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW)
    const aPos = gl.getAttribLocation(program, 'aPos')
    gl.enableVertexAttribArray(aPos)
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 0, 0)
    const u = (name: string) => gl.getUniformLocation(program, name)
    const uRes = u('uRes')
    const uScale = u('uScale')
    const uTime = u('uTime')
    const uMoon = u('uMoon')
    const uSea = u('uSea')
    const uFloor = u('uFloor')
    const uSun = u('uSun')
    const uBand = u('uBand')
    const uFade = u('uFade')
    const uCalm = u('uCalm')
    const uSeed = u('uSeed')
    // The page is static, so the phase is worked out here, in the reader's browser, for their date.
    const phase = moonPhase(new Date())

    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)')
    // A still frame shows the sky some way into its drift, not at its seed.
    const stillTime = 42
    const start = performance.now()
    let raf = 0
    let last = 0
    let visible = false
    let time = stillTime

    const calmElement = () => canvas.parentElement?.querySelector<HTMLElement>('[data-sky-calm]') ?? null

    const layout = () => {
      const rect = canvas.getBoundingClientRect()
      const w = Math.max(1, rect.width)
      const h = Math.max(1, rect.height)
      const scale = Math.min(window.devicePixelRatio || 1, w < 720 ? 1 : 1.25)
      canvas.width = Math.round(w * scale)
      canvas.height = Math.round(h * scale)
      gl.viewport(0, 0, canvas.width, canvas.height)
      const { moon, sea, floor, band, fade, seed } = scene(variant, w, h)
      gl.uniform2f(uRes, w, h)
      gl.uniform1f(uScale, scale)
      gl.uniform3f(uMoon, ...moon)
      gl.uniform1f(uSea, sea)
      gl.uniform3f(uFloor, ...floor)
      gl.uniform3f(uSun, ...phase.sun)
      gl.uniform1f(uBand, band)
      gl.uniform1f(uFade, fade)
      gl.uniform1f(uSeed, seed)
      // The copy's box in the canvas's own coordinates, y up. With no copy marked, an empty box far off the canvas.
      const copy = calmElement()?.getBoundingClientRect()
      if (copy) gl.uniform4f(uCalm, copy.left - rect.left, rect.bottom - copy.bottom, copy.right - rect.left, rect.bottom - copy.top)
      else gl.uniform4f(uCalm, -1e4, -1e4, -1e4, -1e4)
      if (variant === 'hero') setPlaced({ w, h, moon, phase })
    }
    const draw = () => {
      gl.uniform1f(uTime, time)
      gl.drawArrays(gl.TRIANGLES, 0, 3)
    }
    const tick = (now: number) => {
      raf = requestAnimationFrame(tick)
      if (now - last < 1000 / 30) return
      last = now
      time = stillTime + (now - start) / 1000
      draw()
    }
    const play = () => {
      const run = visible && !reduce.matches && !document.hidden
      if (run && !raf) raf = requestAnimationFrame(tick)
      if (!run && raf) {
        cancelAnimationFrame(raf)
        raf = 0
      }
    }

    layout()
    draw()
    setReady(true)
    // The canvas resizing re-places the sky; so does the copy changing size, as when its font arrives.
    const resized = new ResizeObserver(() => {
      layout()
      draw()
    })
    resized.observe(canvas)
    const copy = calmElement()
    if (copy) resized.observe(copy)
    const seen = new IntersectionObserver(([entry]) => {
      visible = entry?.isIntersecting ?? false
      play()
    })
    seen.observe(canvas)
    document.addEventListener('visibilitychange', play)
    reduce.addEventListener('change', play)
    const lost = (event: Event) => {
      event.preventDefault()
      setFailed(true)
    }
    canvas.addEventListener('webglcontextlost', lost)

    return () => {
      cancelAnimationFrame(raf)
      resized.disconnect()
      seen.disconnect()
      document.removeEventListener('visibilitychange', play)
      reduce.removeEventListener('change', play)
      canvas.removeEventListener('webglcontextlost', lost)
      gl.deleteBuffer(buffer)
      gl.deleteProgram(program)
    }
  }, [variant])

  // Without WebGL the moon is an image placed with the same numbers the shader would have used.
  const [still, setStill] = useState<{ left: number; top: number; size: number }>()
  useEffect(() => {
    const canvas = ref.current
    if (!failed || !canvas) return
    const place = () => {
      const rect = canvas.getBoundingClientRect()
      const [cx, cy, r] = scene(variant, rect.width, rect.height).moon
      // The moon's image is a square whose middle 63% is the disc.
      const size = (2 * r) / 0.63
      setStill({ left: cx - size / 2, top: rect.height - cy - size / 2, size })
    }
    place()
    const resized = new ResizeObserver(place)
    resized.observe(canvas)
    return () => resized.disconnect()
  }, [failed, variant])

  const note = placed && ready && !failed ? notePlace(placed.w, placed.h, placed.moon) : undefined

  return (
    <>
      <canvas
        ref={ref}
        className={styles.canvas}
        data-ready={ready && !failed ? '' : undefined}
        data-variant={variant}
        aria-hidden
      />
      {failed && still && (
        <Moon
          className={styles.fallbackMoon}
          style={{ left: still.left, top: still.top, width: still.size }}
        />
      )}
      {placed && note && (
        <p className={styles.note} style={{ top: note.y, '--end': `${note.x}px` } as CSSProperties}>
          {annotation(placed.phase)}
        </p>
      )}
    </>
  )
}

function link(gl: WebGLRenderingContext) {
  const compile = (type: number, source: string) => {
    const shader = gl.createShader(type)
    if (!shader) return null
    gl.shaderSource(shader, source)
    gl.compileShader(shader)
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      console.error(gl.getShaderInfoLog(shader))
      return null
    }
    return shader
  }
  const vs = compile(gl.VERTEX_SHADER, vertexShader)
  const fs = compile(gl.FRAGMENT_SHADER, fragmentShader)
  const program = gl.createProgram()
  if (!vs || !fs || !program) return null
  gl.attachShader(program, vs)
  gl.attachShader(program, fs)
  gl.linkProgram(program)
  return gl.getProgramParameter(program, gl.LINK_STATUS) ? program : null
}
