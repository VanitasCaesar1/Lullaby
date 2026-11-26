/**
 * Time-series charts for the console, drawn as plain SVG on the Soft UI tokens. The clinic's Insights page uses
 * recharts; this app draws its own so it ships no chart dependency (`Sparkline` in the soft kit is the same idea).
 *
 * One component, two forms: `bars` (stacked, one column per bucket) and `area` (a line per series over a fading fill on
 * the first). Hover or the arrow keys show a tooltip; a screen reader gets the same numbers as a table.
 */
import { useEffect, useId, useRef, useState } from 'react'
import { cn } from '@/lib/utils'

export interface ChartSeries {
  key: string
  label: string
  /** A CSS colour: a token, e.g. `var(--primary-fill)`. */
  color: string
}

export interface ChartRow {
  /** Short axis and tooltip title, e.g. `12 Oct`. */
  label: string
  values: Record<string, number>
}

const MARGIN = { top: 10, right: 8, bottom: 26, left: 40 }

/** A round axis maximum at or above `max` and four ticks from zero to it. */
export function niceScale(max: number): { top: number; ticks: number[] } {
  const rough = Math.max(1, max / 4)
  const pow = 10 ** Math.floor(Math.log10(rough))
  const step = [1, 2, 5, 10].map((m) => m * pow).find((v) => v >= rough) ?? 10 * pow
  return { top: step * 4, ticks: [0, 1, 2, 3, 4].map((i) => i * step) }
}

function useWidth() {
  const ref = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(0)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    setWidth(el.clientWidth)
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(([entry]) => setWidth(Math.round(entry.contentRect.width)))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  return [ref, width] as const
}

const compact = new Intl.NumberFormat('en-IN', { notation: 'compact', maximumFractionDigits: 1 })

export function TimeChart({
  kind, rows, series, ariaLabel, valueFormat, height = 220, className,
}: {
  kind: 'bars' | 'area'
  rows: ChartRow[]
  series: ChartSeries[]
  ariaLabel: string
  /** Tooltip and table value, default a plain integer. */
  valueFormat?: (n: number) => string
  height?: number
  className?: string
}) {
  const [ref, width] = useWidth()
  const [active, setActive] = useState<number | null>(null)
  const gradient = `fade-${useId().replaceAll(':', '')}`
  const fmtValue = valueFormat ?? ((n: number) => n.toLocaleString('en-IN'))

  const innerW = Math.max(0, width - MARGIN.left - MARGIN.right)
  const innerH = height - MARGIN.top - MARGIN.bottom
  const n = rows.length
  const totals = rows.map((r) => (kind === 'bars'
    ? series.reduce((sum, s) => sum + (r.values[s.key] ?? 0), 0)
    : Math.max(0, ...series.map((s) => r.values[s.key] ?? 0))))
  const { top, ticks } = niceScale(Math.max(0, ...totals))
  const band = n > 0 ? innerW / n : 0
  const x = (i: number) => MARGIN.left + (kind === 'bars' ? band * (i + 0.5) : n > 1 ? (innerW * i) / (n - 1) : innerW / 2)
  const y = (v: number) => MARGIN.top + innerH - (v / top) * innerH
  const every = Math.max(1, Math.ceil(n / Math.max(1, Math.floor(innerW / 72))))

  const pick = (clientX: number, el: Element) => {
    const box = el.getBoundingClientRect()
    const rel = clientX - box.left - MARGIN.left
    const i = kind === 'bars' ? Math.floor(rel / band) : Math.round((rel / Math.max(1, innerW)) * (n - 1))
    setActive(n === 0 ? null : Math.min(n - 1, Math.max(0, i)))
  }

  const tip = active !== null ? rows[active] : null
  const tipLeft = active !== null ? Math.min(Math.max(x(active), 80), Math.max(80, width - 80)) : 0

  return (
    <div ref={ref} className={cn('relative w-full', className)} style={{ height }}>
      {width > 0 && (
        <svg
          width={width}
          height={height}
          role="img"
          aria-label={ariaLabel}
          tabIndex={0}
          className="block overflow-visible rounded-xl outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary-fill)]"
          onPointerMove={(e) => pick(e.clientX, e.currentTarget)}
          onPointerLeave={() => setActive(null)}
          onBlur={() => setActive(null)}
          onKeyDown={(e) => {
            if (e.key === 'ArrowRight') { e.preventDefault(); setActive((a) => Math.min(n - 1, (a ?? -1) + 1)) }
            else if (e.key === 'ArrowLeft') { e.preventDefault(); setActive((a) => Math.max(0, (a ?? n) - 1)) }
            else if (e.key === 'Escape') setActive(null)
          }}
        >
          <defs>
            <linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={series[0]?.color} stopOpacity={0.24} />
              <stop offset="100%" stopColor={series[0]?.color} stopOpacity={0} />
            </linearGradient>
          </defs>

          {ticks.map((t) => (
            <g key={t}>
              <line x1={MARGIN.left} x2={width - MARGIN.right} y1={y(t)} y2={y(t)} stroke="var(--soft-line)" strokeWidth={1} />
              <text x={MARGIN.left - 8} y={y(t)} textAnchor="end" dominantBaseline="middle" fontSize={12} fill="var(--soft-muted)">
                {compact.format(t)}
              </text>
            </g>
          ))}

          {rows.map((r, i) => (i % every === 0 ? (
            <text key={r.label + i} x={x(i)} y={height - 6} textAnchor="middle" fontSize={12} fill="var(--soft-muted)">{r.label}</text>
          ) : null))}

          {active !== null && kind === 'bars' && (
            <rect x={MARGIN.left + band * active} y={MARGIN.top} width={band} height={innerH} rx={8} fill="var(--soft-tray-fill)" />
          )}
          {active !== null && kind === 'area' && (
            <line x1={x(active)} x2={x(active)} y1={MARGIN.top} y2={MARGIN.top + innerH} stroke="var(--line-strong)" strokeWidth={1.5} />
          )}

          {kind === 'bars' && rows.map((r, i) => {
            const w = Math.max(2, Math.min(band * 0.68, 28))
            let base = 0
            const live = series.filter((s) => (r.values[s.key] ?? 0) > 0)
            return live.map((s, k) => {
              const v = r.values[s.key] ?? 0
              const h = Math.max(1.5, y(base) - y(base + v))
              // Only the top segment of a stack is rounded, so a thin one reads as part of the column, not a dot.
              const top = k === live.length - 1
              const el = <rect key={`${i}-${s.key}`} x={x(i) - w / 2} y={y(base + v)} width={w} height={h} rx={top ? Math.min(5, w / 2) : 0} fill={s.color} />
              base += v
              return el
            })
          })}

          {kind === 'area' && n > 0 && series.map((s, si) => {
            const pts = rows.map((r, i) => [x(i), y(r.values[s.key] ?? 0)] as const)
            const line = pts.map(([px, py], i) => `${i ? 'L' : 'M'}${px.toFixed(1)},${py.toFixed(1)}`).join(' ')
            return (
              <g key={s.key}>
                {si === 0 && n > 1 && <path d={`${line} L${x(n - 1)},${y(0)} L${x(0)},${y(0)} Z`} fill={`url(#${gradient})`} />}
                <path d={line} fill="none" stroke={s.color} strokeWidth={2.5} strokeLinejoin="round" strokeLinecap="round" />
                {active !== null && <circle cx={x(active)} cy={y(rows[active].values[s.key] ?? 0)} r={4.5} fill={s.color} stroke="var(--soft-card)" strokeWidth={2} />}
              </g>
            )
          })}
        </svg>
      )}

      {tip && (
        <div
          aria-hidden
          className="pointer-events-none absolute top-0 z-10 min-w-32 -translate-x-1/2 rounded-2xl bg-[var(--soft-card)] px-3 py-2 text-[13px] leading-5 shadow-[var(--shadow-raised)]"
          style={{ left: tipLeft }}
        >
          <p className="m-0 font-semibold">{tip.label}</p>
          {series.map((s) => (
            <p key={s.key} className="m-0 flex items-center justify-between gap-4 text-[var(--soft-ink-2)]">
              <span className="inline-flex items-center gap-1.5">
                <span aria-hidden className="size-2 rounded-full" style={{ background: s.color }} />
                {s.label}
              </span>
              <span className="font-semibold tabular-nums text-[var(--soft-ink)]">{fmtValue(tip.values[s.key] ?? 0)}</span>
            </p>
          ))}
        </div>
      )}

      <table className="sr-only">
        <caption>{ariaLabel}</caption>
        <thead>
          <tr><th scope="col">Period</th>{series.map((s) => <th key={s.key} scope="col">{s.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={r.label + i}><th scope="row">{r.label}</th>{series.map((s) => <td key={s.key}>{fmtValue(r.values[s.key] ?? 0)}</td>)}</tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** A colour key under or beside a chart. */
export function ChartLegend({ series }: { series: ChartSeries[] }) {
  return (
    <div className="flex flex-wrap items-center gap-4 text-[13px] text-[var(--soft-ink-2)]">
      {series.map((s) => (
        <span key={s.key} className="inline-flex items-center gap-1.5">
          <span aria-hidden className="size-2.5 rounded-full" style={{ background: s.color }} />
          {s.label}
        </span>
      ))}
    </div>
  )
}
