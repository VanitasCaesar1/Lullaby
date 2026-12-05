import { starfield } from '@/components/sky/art'

const width = 1600
const height = 320
/** Seeded, so the same stars appear on every build. Drawn once, at the top of the page. */
const stars = starfield(7, 64, width, height)

/**
 * The docs' night, dark theme only: the sky's blue rising at the top of the page with a sparse field of stars in it,
 * one picture that scrolls away with the page. Below it the reading column has a flat ground. Behind everything
 * (z-index -1), so it can never sit under text.
 */
export function DocsSky() {
  return (
    <div className="docs-sky" aria-hidden>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        width="100%"
        height={height}
        preserveAspectRatio="xMidYMin slice"
        focusable="false"
      >
        <g fill="#fbf3e0">
          {stars.map(([x, y, r, a]) => (
            <circle key={`${x}-${y}`} cx={x} cy={y} r={r} fillOpacity={a} />
          ))}
        </g>
      </svg>
    </div>
  )
}
