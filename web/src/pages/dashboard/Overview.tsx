import { useState, useEffect } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Link } from 'react-router'
import { useAuth } from '@/lib/auth'
import { can } from '@/lib/consoleRoles'
import { useConsoleCapabilities } from '@/lib/useConsoleCapabilities'
import { adminApi, type EnhancedStats, type SecurityEvent, type DetailedHealth } from '@/lib/api'
import { Kpi } from '@/components/panelui/kpi'
import { RollingNumber } from '@/components/panelui/rolling-number'
import {
  Card, EmptyState, Skeleton, SoftList, SoftListRow, SoftMeter, SoftPage, SoftPageHeader, SoftRows, SoftSection, StatusDot, type TagTone, TintTag, Tray,
} from '@/components/soft/soft-kit'
import { linkClass } from '@/components/dashboard/shared'
import { cn, fmt } from '@/lib/utils'
import {
  Users, Activity, AppWindow, Building2, TrendingUp, ShieldCheck, Smartphone, UserPlus, Server, Monitor, Globe, type LucideIcon,
} from 'lucide-react'

const NUMBER: Intl.NumberFormatOptions = { maximumFractionDigits: 0 }

const sectionLink = cn(linkClass, 'inline-flex min-h-9 items-center rounded-full px-2 text-body-sm hover:bg-[var(--lx-hover)] hover:no-underline')

const severityTone = (s: string): TagTone => (s === 'critical' ? 'error' : s === 'warning' ? 'warning' : 'neutral')

export default function Overview() {
  const [{ user: me }] = useAuth()
  const capabilities = useConsoleCapabilities()
  // The security events list is a Support-level read: a Read-only account sees the totals without it.
  const canEvents = can(me?.role, 'security_events.read', capabilities)
  const [stats, setStats] = useState<EnhancedStats | null>(null)
  const [events, setEvents] = useState<SecurityEvent[]>([])
  const [health, setHealth] = useState<DetailedHealth | null>(null)
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState<string[]>([])

  useEffect(() => {
    const fail = (what: string) => (err: any) => setErrors((e) => [...e, `${what}: ${err?.message || 'failed'}`])
    Promise.all([
      adminApi.enhancedStats().then(setStats).catch(fail('Statistics')),
      adminApi.health().then(setHealth).catch(fail('Health')),
    ]).finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    if (!canEvents) return
    adminApi.securityEvents({ limit: 12 }).then((r) => setEvents(r.events.slice(0, 12))).catch((err: any) => setErrors((e) => [...e, `Security events: ${err?.message || 'failed'}`]))
  }, [canEvents])

  const kpis: { icon: LucideIcon; label: string; value: number; unit?: string; sub: string }[] = stats ? [
    { icon: Users, label: 'Total users', value: stats.total_users, sub: `${fmt.number(stats.active_users)} active · ${fmt.number(stats.suspended_users)} suspended` },
    { icon: Activity, label: 'Active sessions', value: stats.active_sessions, sub: 'right now' },
    { icon: AppWindow, label: 'Applications', value: stats.total_apps, sub: 'OAuth clients' },
    { icon: Building2, label: 'Organizations', value: stats.total_orgs, sub: `${fmt.number(stats.total_groups)} groups` },
    { icon: UserPlus, label: 'New today', value: stats.registrations_today, sub: `${fmt.number(stats.registrations_this_week)} this week · ${fmt.number(stats.registrations_this_month)} this month` },
    { icon: TrendingUp, label: 'Logins today', value: stats.logins_today, sub: `${fmt.number(stats.failed_logins_today)} failed` },
    { icon: ShieldCheck, label: '2FA adoption', value: Math.round(stats.mfa_adoption_rate), unit: '%', sub: `${fmt.number(stats.users_with_totp)} TOTP · ${fmt.number(stats.users_with_passkeys)} passkeys` },
    { icon: Smartphone, label: 'Phone users', value: stats.phone_users, sub: `${fmt.number(stats.verified_emails)} verified emails` },
  ] : []

  const maxBrowser = stats ? Math.max(0, ...stats.top_browsers.map((b) => b.count)) : 0

  return (
    <SoftPage>
      <SoftPageHeader title="Overview" subtitle="Accounts, sign-ins and the state of the service." />

      {errors.length > 0 && <ErrorMessage error={`Some panels could not load. ${errors.join(' · ')}`} />}

      {loading ? (
        <div role="status" aria-busy="true" aria-label="Loading overview" className="flex flex-col gap-6">
          <Tray className="grid grid-cols-2 gap-2.5 xl:grid-cols-4">
            {Array.from({ length: 8 }, (_, i) => <Skeleton key={i} className="h-[8.5rem]" />)}
          </Tray>
          <div className="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
            <Skeleton className="h-80" />
            <Skeleton className="h-80" />
          </div>
        </div>
      ) : (
        <>
          {stats && (
            <Tray>
              <div role="group" aria-label="Headline numbers" className="grid grid-cols-2 gap-2.5 xl:grid-cols-4">
                {kpis.map((k) => (
                  <Kpi key={k.label} surface className="min-h-[8.5rem] gap-1.5 p-4">
                    <Kpi.Header>
                      <Kpi.Icon><k.icon /></Kpi.Icon>
                      <Kpi.Title>{k.label}</Kpi.Title>
                    </Kpi.Header>
                    <Kpi.Value className="text-heading font-semibold leading-9">
                      <RollingNumber value={k.value} format={NUMBER} locales="en-IN" duration={500} />
                      {k.unit ? <span className="ml-0.5 text-title-sm font-medium text-[var(--lx-fg-muted)]">{k.unit}</span> : null}
                    </Kpi.Value>
                    <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">{k.sub}</p>
                  </Kpi>
                ))}
              </div>
            </Tray>
          )}

          <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
            <div className="flex min-w-0 flex-col gap-6">
              {stats && (
                <SoftSection title="Today" footnote="Counts since midnight. Failed sign-ins include wrong passwords and codes.">
                  <Card className="flex flex-col gap-5">
                    <SoftRows
                      rows={[
                        { label: 'Logins', value: fmt.number(stats.logins_today) },
                        { label: 'Failed', value: fmt.number(stats.failed_logins_today) },
                        { label: 'MFA rate', value: fmt.percent(stats.mfa_adoption_rate) },
                      ]}
                    />
                    {stats.top_browsers.length > 0 && (
                      <div className="flex flex-col gap-3 border-t border-[var(--lx-border)] pt-4">
                        <h3 className="m-0 text-body font-semibold leading-5">Sessions by browser</h3>
                        {stats.top_browsers.slice(0, 5).map((b) => (
                          <SoftMeter key={b.name} label={b.name} value={b.count} max={maxBrowser} display={fmt.number(b.count)} />
                        ))}
                      </div>
                    )}
                  </Card>
                </SoftSection>
              )}

              {health && (
                <SoftSection
                  title="System health"
                  // admin_stats.rs answers version "1.0.0" and uptime 0 as placeholders; show them only once the server reports a real uptime.
                  footnote={health.uptime_secs > 0 ? `Version ${health.version} · up ${formatUptime(health.uptime_secs)}` : undefined}
                >
                  <SoftList>
                    <HealthRow label="Overall" status={health.status} icon={Server} />
                    <HealthRow label="Database" status={health.components.database.status} latency={health.components.database.latency_ms} icon={Monitor} />
                    <HealthRow label="Cache (Dragonfly)" status={health.components.cache.status} latency={health.components.cache.latency_ms} icon={Globe} />
                  </SoftList>
                </SoftSection>
              )}
            </div>

            {canEvents && <SoftSection title="Security events" action={<Link to="/dashboard/security-events" className={sectionLink}>View all</Link>}>
              {events.length === 0 ? (
                <Card><EmptyState title="No recent events" /></Card>
              ) : (
                <SoftList>
                  {events.map((evt) => (
                    <SoftListRow
                      key={evt.id}
                      className="min-h-12"
                      title={evt.action}
                      subtitle={`${fmt.relative(evt.timestamp)} · ${evt.ip_address}`}
                      trailing={<TintTag tone={severityTone(evt.severity)}>{evt.severity}</TintTag>}
                    />
                  ))}
                </SoftList>
              )}
            </SoftSection>}
          </div>
        </>
      )}
    </SoftPage>
  )
}

function HealthRow({ label, status, latency, icon: Icon }: { label: string; status: string; latency?: number; icon: LucideIcon }) {
  const ok = status === 'up' || status === 'healthy'
  const warn = status === 'degraded' || status === 'unavailable'
  return (
    <SoftListRow
      leading={<Icon />}
      title={label}
      detail={latency !== undefined ? `${latency}ms` : undefined}
      trailing={<StatusDot tone={ok ? 'positive' : warn ? 'warning' : 'error'} label={status} className="w-24 shrink-0" />}
    />
  )
}

function formatUptime(secs: number): string {
  const d = Math.floor(secs / 86400)
  const h = Math.floor((secs % 86400) / 3600)
  const m = Math.floor((secs % 3600) / 60)
  return d > 0 ? `${d}d ${h}h` : h > 0 ? `${h}h ${m}m` : `${m}m`
}
