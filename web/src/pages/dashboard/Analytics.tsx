import { useEffect, useMemo, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Activity, ShieldCheck, TrendingUp, UserPlus } from 'lucide-react'
import {
  analyticsApi, type ActiveUsersSeries, type MfaSeries, type SignInsSeries, type SignupsSeries,
} from '@/lib/api/console'
import { Kpi } from '@/components/panelui/kpi'
import { RollingNumber } from '@/components/panelui/rolling-number'
import {
  Card, CardTitleRow, EmptyState, SegmentedControl, Skeleton, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag, Tray,
} from '@/components/soft/soft-kit'
import { ChartLegend, TimeChart, type ChartRow, type ChartSeries } from '@/components/dashboard/charts'
import { describeError } from '@/lib/errors'
import { getLocale } from '@/lib/i18n'
import { fmt } from '@/lib/utils'

type Days = '7' | '30' | '90' | '365'

const RANGES: ReadonlyArray<{ value: Days; label: string }> = [
  { value: '7', label: '7 days' },
  { value: '30', label: '30 days' },
  { value: '90', label: '90 days' },
  { value: '365', label: '12 months' },
]

const METHOD_LABEL: Record<string, string> = {
  password: 'Password',
  phone_otp: 'Phone code',
  email_otp: 'Email code',
  magic_link: 'Email link',
  passkey: 'Passkey',
  sso: 'Single sign-on',
  ldap: 'LDAP',
  device_code: 'Device code',
  impersonation: 'Impersonation',
  unknown: 'Not recorded',
}

const BLUE: ChartSeries = { key: 'count', label: 'Accounts', color: 'var(--lx-solid)' }
const OUTCOMES: ChartSeries[] = [
  { key: 'success', label: 'Succeeded', color: 'var(--lx-success-fg)' },
  { key: 'failure', label: 'Failed', color: 'var(--lx-danger-fg)' },
]
const ENROLMENTS: ChartSeries[] = [
  { key: 'new_totp', label: 'Authenticator app', color: 'var(--lx-solid)' },
  { key: 'new_passkey', label: 'Passkey', color: 'var(--lx-info-fg)' },
]
const ADOPTION: ChartSeries = { key: 'rate', label: 'Accounts with a second factor', color: 'var(--lx-solid)' }

const NUMBER: Intl.NumberFormatOptions = { maximumFractionDigits: 0 }
const percent = (n: number) => `${n.toLocaleString(getLocale(), { maximumFractionDigits: 1 })}%`

/** `YYYY-MM-DD` of `d` in UTC. */
const isoDay = (d: Date) => d.toISOString().slice(0, 10)

function rangeOf(days: number) {
  const to = new Date()
  const from = new Date(to.getTime() - (days - 1) * 86_400_000)
  return { from: isoDay(from), to: isoDay(to) }
}

const dayLabel = (iso: string) => new Date(`${iso}T00:00:00Z`).toLocaleDateString(getLocale(), { day: 'numeric', month: 'short', timeZone: 'UTC' })
const monthLabel = (iso: string) => new Date(`${iso}T00:00:00Z`).toLocaleDateString(getLocale(), { month: 'short', year: '2-digit', timeZone: 'UTC' })

/** More than ~4 months of days is too many columns: sum them by week (the label is the week's first day). */
function weekly(rows: Array<{ date: string; values: Record<string, number> }>): Array<{ date: string; values: Record<string, number> }> {
  if (rows.length <= 120) return rows
  const out: Array<{ date: string; values: Record<string, number> }> = []
  rows.forEach((r, i) => {
    if (i % 7 === 0) out.push({ date: r.date, values: { ...r.values } })
    else for (const [k, v] of Object.entries(r.values)) out[out.length - 1].values[k] = (out[out.length - 1].values[k] ?? 0) + v
  })
  return out
}

const toChart = (rows: Array<{ date: string; values: Record<string, number> }>, label = dayLabel): ChartRow[] =>
  weekly(rows).map((r) => ({ label: label(r.date), values: r.values }))

interface Panel<T> { data: T | null; error: string | null }
const empty = <T,>(): Panel<T> => ({ data: null, error: null })

export default function Analytics() {
  const [days, setDays] = useState<Days>('30')
  const [loading, setLoading] = useState(true)
  const [signups, setSignups] = useState<Panel<SignupsSeries>>(empty())
  const [active, setActive] = useState<Panel<ActiveUsersSeries>>(empty())
  const [signIns, setSignIns] = useState<Panel<SignInsSeries>>(empty())
  const [mfa, setMfa] = useState<Panel<MfaSeries>>(empty())

  useEffect(() => {
    let live = true
    const n = Number(days)
    const range = rangeOf(n)
    setLoading(true)
    const run = async <T,>(call: Promise<T>, set: (p: Panel<T>) => void) => {
      try { const data = await call; if (live) set({ data, error: null }) } catch (err) {
        if (live) set({ data: null, error: describeError(err, 'Couldn\'t load this chart.') })
      }
    }
    Promise.all([
      run(analyticsApi.signups(range), setSignups),
      run(analyticsApi.activeUsers(range, n <= 90 ? 'day' : 'month'), setActive),
      run(analyticsApi.signIns(range), setSignIns),
      run(analyticsApi.mfa(range), setMfa),
    ]).finally(() => { if (live) setLoading(false) })
    return () => { live = false }
  }, [days])

  const signupRows = useMemo(() => toChart((signups.data?.series ?? []).map((p) => ({ date: p.date, values: { count: p.count } }))), [signups.data])
  const activeRows = useMemo(() => {
    const monthly = active.data?.granularity === 'month'
    const rows = (active.data?.series ?? []).map((p) => ({ date: p.date, values: { count: p.count } }))
    return monthly ? rows.map((r) => ({ label: monthLabel(r.date), values: r.values })) : toChart(rows)
  }, [active.data])
  const signInRows = useMemo(() => toChart((signIns.data?.days ?? []).map((d) => ({ date: d.date, values: { success: d.success, failure: d.failure } }))), [signIns.data])
  const enrolmentRows = useMemo(() => toChart((mfa.data?.series ?? []).map((p) => ({ date: p.date, values: { new_totp: p.new_totp, new_passkey: p.new_passkey } }))), [mfa.data])
  const adoptionRows = useMemo<ChartRow[]>(() => (mfa.data?.series ?? []).map((p) => ({ label: dayLabel(p.date), values: { rate: p.adoption_rate } })), [mfa.data])

  const totals = signIns.data?.totals
  const attempts = totals ? totals.success + totals.failure : 0
  const successRate = totals && attempts > 0 ? (totals.success / attempts) * 100 : null
  const label = RANGES.find((r) => r.value === days)?.label ?? ''

  const kpis = [
    signups.data && { icon: UserPlus, label: 'New accounts', value: signups.data.total, sub: `in the last ${label}`, unit: '' },
    active.data && { icon: Activity, label: 'Active today', value: active.data.latest.dau, sub: `${fmt.number(active.data.latest.mau)} in the last 30 days`, unit: '' },
    totals && { icon: TrendingUp, label: 'Sign-in success', value: successRate === null ? 0 : Math.round(successRate), sub: `${fmt.number(totals.success)} of ${fmt.number(attempts)} attempts`, unit: '%' },
    mfa.data && { icon: ShieldCheck, label: 'Two-step adoption', value: Math.round(mfa.data.current.adoption_rate), sub: `${fmt.number(mfa.data.current.with_totp)} authenticator · ${fmt.number(mfa.data.current.with_passkey)} passkeys`, unit: '%' },
  ].filter(Boolean) as Array<{ icon: typeof Activity; label: string; value: number; sub: string; unit: string }>

  return (
    <SoftPage>
      <SoftPageHeader
        title="Analytics"
        subtitle="Accounts, sign-ins and two-step verification over time. Every number is counted from the database; days are UTC."
        actions={<SegmentedControl label="Range" items={RANGES} value={days} onChange={setDays} />}
      />

      {loading && kpis.length === 0 ? (
        <div role="status" aria-busy="true" aria-label="Loading analytics" className="flex flex-col gap-6">
          <Tray className="grid grid-cols-2 gap-2.5 xl:grid-cols-4">
            {Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-[8.5rem]" />)}
          </Tray>
          <Skeleton className="h-72" />
          <Skeleton className="h-72" />
        </div>
      ) : (
        <>
          {kpis.length > 0 && (
            <Tray>
              <div role="group" aria-label="Headline numbers" className="grid grid-cols-2 gap-2.5 xl:grid-cols-4">
                {kpis.map((k) => (
                  <Kpi key={k.label} surface className="min-h-[8.5rem] gap-1.5 p-4">
                    <Kpi.Header>
                      <Kpi.Icon><k.icon /></Kpi.Icon>
                      <Kpi.Title>{k.label}</Kpi.Title>
                    </Kpi.Header>
                    <Kpi.Value className="text-heading font-semibold leading-9">
                      <RollingNumber value={k.value} format={NUMBER} locales={getLocale()} duration={500} />
                      {k.unit ? <span className="ml-0.5 text-title-sm font-medium text-[var(--lx-fg-muted)]">{k.unit}</span> : null}
                    </Kpi.Value>
                    <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">{k.sub}</p>
                  </Kpi>
                ))}
              </div>
            </Tray>
          )}

          <div className="grid items-start gap-6 xl:grid-cols-2">
            <SoftSection
              title="Sign-ups"
              footnote="Accounts created per day. An account that was deleted isn't counted."
            >
              <Card className="flex flex-col gap-4">
                <CardTitleRow title="New accounts" subtitle={signups.data ? `${fmt.number(signups.data.total)} in the last ${label}` : undefined} />
                <ErrorMessage error={signups.error} />
                {signups.data && (signups.data.total === 0
                  ? <EmptyState title="No sign-ups in this range" />
                  : <TimeChart kind="bars" rows={signupRows} series={[{ ...BLUE, label: 'New accounts' }]} ariaLabel={`New accounts per day, last ${label}`} />)}
              </Card>
            </SoftSection>

            <SoftSection
              title="Active users"
              footnote="An account counts when it signs in. An app that stays signed in on a refresh token isn't visible here."
            >
              <Card className="flex flex-col gap-4">
                <CardTitleRow
                  title={active.data?.granularity === 'month' ? 'Active each month' : 'Active each day'}
                  subtitle={active.data ? `${fmt.number(active.data.latest.dau)} today · ${fmt.number(active.data.latest.mau)} in 30 days` : undefined}
                />
                <ErrorMessage error={active.error} />
                {active.data && (active.data.series.every((p) => p.count === 0)
                  ? <EmptyState title="No sign-ins in this range" />
                  : <TimeChart kind="bars" rows={activeRows} series={[{ ...BLUE, label: 'Active accounts' }]} ariaLabel={`Active accounts, last ${label}`} />)}
              </Card>
            </SoftSection>
          </div>

          <SoftSection
            title="Sign-ins"
            footnote="Every attempt, successful or not, by how the person signed in. A sign-in path that records no method shows as Not recorded."
          >
            <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
              <Card className="flex flex-col gap-4">
                <CardTitleRow title="Per day" action={<ChartLegend series={OUTCOMES} />} />
                <ErrorMessage error={signIns.error} />
                {signIns.data && (attempts === 0
                  ? <EmptyState title="No sign-ins in this range" />
                  : <TimeChart kind="bars" rows={signInRows} series={OUTCOMES} ariaLabel={`Sign-ins per day, last ${label}`} />)}
              </Card>
              <div className="flex flex-col gap-2.5">
                <h3 className="m-0 px-1 text-body font-semibold leading-5">By method</h3>
                {signIns.data && signIns.data.methods.length > 0 ? (
                  <SoftList>
                    {signIns.data.methods.map((m) => {
                      const all = m.success + m.failure
                      const rate = all > 0 ? (m.success / all) * 100 : 0
                      return (
                        <SoftListRow
                          key={m.method}
                          className="min-h-12"
                          title={METHOD_LABEL[m.method] ?? m.method}
                          subtitle={`${fmt.number(m.success)} succeeded · ${fmt.number(m.failure)} failed`}
                          trailing={<TintTag tone={m.failure === 0 || rate >= 90 ? 'positive' : rate >= 60 ? 'warning' : 'error'}>{percent(rate)}</TintTag>}
                        />
                      )
                    })}
                  </SoftList>
                ) : (
                  <Card><EmptyState title="No sign-ins in this range" /></Card>
                )}
              </div>
            </div>
          </SoftSection>

          <SoftSection
            title="Two-step verification"
            footnote="Accounts that have an authenticator app or a passkey now, by the day the first one was added. An account that turned its factor off isn't counted."
          >
            <div className="grid items-start gap-4 xl:grid-cols-2">
              <Card className="flex flex-col gap-4">
                <CardTitleRow
                  title="Adoption"
                  subtitle={mfa.data ? `${percent(mfa.data.current.adoption_rate)} of ${fmt.number(mfa.data.current.users)} accounts today` : undefined}
                />
                <ErrorMessage error={mfa.error} />
                {mfa.data && <TimeChart kind="area" rows={adoptionRows} series={[ADOPTION]} valueFormat={percent} ariaLabel={`Share of accounts with a second factor, last ${label}`} />}
              </Card>
              <Card className="flex flex-col gap-4">
                <CardTitleRow title="New enrolments" action={<ChartLegend series={ENROLMENTS} />} />
                {mfa.data && (mfa.data.series.every((p) => p.new_totp + p.new_passkey === 0)
                  ? <EmptyState title="No new factors in this range" />
                  : <TimeChart kind="bars" rows={enrolmentRows} series={ENROLMENTS} ariaLabel={`New authenticator apps and passkeys, last ${label}`} />)}
              </Card>
            </div>
          </SoftSection>
        </>
      )}
    </SoftPage>
  )
}
