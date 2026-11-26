import { useEffect, useState, type ComponentType } from 'react'
import { BookOpen, FileText, FlaskConical, IndianRupee, Pill, Tv, UserCheck } from 'lucide-react'
import { useReducedMotion } from '@/lib/use-reduced-motion'

/*
 * The left of the sign-in page on wide screens, for the clinic apps only: a greeting for the time of day, then a
 * clinic's day arriving as notifications (a booked patient checks in from her phone, a token is called, an Rx
 * prints, the pharmacy dispenses, a lab result lands, UPI comes in, the day closes). Each new one drops in on top
 * and the older ones settle and fade. After treato-clinic's AuthPitch (founder-approved, 28 Oct 2026), in CSS only:
 * a sample clinic, and every moment is something the clinic app does today. Reduced motion: four still notes.
 */

type Tone = 'blue' | 'teal' | 'green' | 'orange'

interface Moment {
  tone: Tone
  icon: ComponentType<{ className?: string; 'aria-hidden'?: boolean }>
  title: string
  sub: string
}

const DAY: Moment[] = [
  { tone: 'blue', icon: UserCheck, title: 'Kavita Joshi checked in', sub: 'Token 15, from her own phone' },
  { tone: 'teal', icon: Tv, title: 'Token 13 to Cabin 1', sub: 'The waiting-room TV chimed' },
  { tone: 'blue', icon: FileText, title: 'Rx printed for Sunita Verma', sub: 'Azithral 500 · Dolo 650' },
  { tone: 'green', icon: Pill, title: 'Dispensed at the pharmacy', sub: 'Stock went down by itself' },
  { tone: 'green', icon: FlaskConical, title: 'CBC results in', sub: 'Attached to Priya Nair’s file' },
  { tone: 'orange', icon: IndianRupee, title: '₹500 received by UPI', sub: 'Ramesh Kumar · consultation' },
  { tone: 'orange', icon: BookOpen, title: 'Day closed · ₹5,250', sub: 'Z-report printed for the drawer' },
]

const SHOWN = 4
const EVERY = 2600

/** "Good morning" etc. from the visitor's clock, after hydration. */
function useGreeting() {
  const [hello, setHello] = useState('Welcome back.')
  useEffect(() => {
    const h = new Date().getHours()
    const t = window.setTimeout(() => setHello(h < 12 ? 'Good morning.' : h < 17 ? 'Good afternoon.' : 'Good evening.'), 0)
    return () => window.clearTimeout(t)
  }, [])
  return hello
}

export function AuthPitch({ name }: { name: string }) {
  const reduce = useReducedMotion()
  const hello = useGreeting()
  // `n` counts moments shown so far; the stack is the latest SHOWN of them, newest first, plus one leaving.
  const [n, setN] = useState(SHOWN)
  useEffect(() => {
    if (reduce) return
    const id = window.setInterval(() => {
      if (document.visibilityState === 'visible') setN((v) => v + 1)
    }, EVERY)
    return () => window.clearInterval(id)
  }, [reduce])
  const count = reduce ? SHOWN : SHOWN + 1
  const stack = Array.from({ length: count }, (_, i) => n - 1 - i).map((k, i) => ({ k, i, m: DAY[((k % DAY.length) + DAY.length) % DAY.length] }))

  return (
    <section className="sf__pitch" aria-label={name}>
      <p className="sf__title">
        {hello}
        <br />
        <span className="sf__em">Your OPD is waiting.</span>
      </p>

      <div className="sf__feed" aria-hidden>
        <p className="sf__feed-head">
          <i className="sf__live" /> Today at Rao Family Clinic
        </p>
        <ol className="sf__stack">
          {stack.map(({ k, i, m }) => (
            <li key={k} className="sf__note" style={{ ['--i' as string]: i }} data-leaving={i === SHOWN ? '' : undefined}>
              <span className={`sf__gloss sf__gloss--${m.tone}`}>
                <m.icon aria-hidden />
              </span>
              <span className="sf__note-text">
                <b>{m.title}</b>
                <span>{m.sub}</span>
              </span>
              <time>{i === 0 ? 'now' : `${i * 2}m`}</time>
            </li>
          ))}
        </ol>
      </div>
    </section>
  )
}
