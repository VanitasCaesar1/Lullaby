import { useState, useEffect } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { adminApi, type LdapConfig, type LdapStatus, type LdapTestResult } from '@/lib/api'
import { Input } from '@/components/shadcn/input'
import { Card, Notice, Skeleton, SoftPage, SoftPageHeader, SoftRows, SoftSection } from '@/components/soft/soft-kit'
import { Field } from '@/components/dashboard/shared'
import { CheckCircle, XCircle, AlertCircle } from 'lucide-react'

/**
 * LDAP / Active Directory. The server reads this configuration from config.toml and its
 * environment (handlers/ldap.rs); it has no route to change it, so the page shows it and can
 * test it. Changing it means editing the server config and restarting.
 */
export default function Directory() {
  const [config, setConfig] = useState<LdapConfig | null>(null)
  const [configMissing, setConfigMissing] = useState(false)
  const [status, setStatus] = useState<LdapStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [testLogin, setTestLogin] = useState('')
  const [testPassword, setTestPassword] = useState('')
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<LdapTestResult | null>(null)
  const [testError, setTestError] = useState('')

  useEffect(() => {
    Promise.allSettled([adminApi.ldapConfig(), adminApi.ldapStatus()]).then(([cfg, st]) => {
      if (cfg.status === 'fulfilled') setConfig(cfg.value)
      else if (cfg.reason?.status === 404) setConfigMissing(true)
      else setLoadError(cfg.reason?.message || 'Could not load the LDAP configuration.')
      if (st.status === 'fulfilled') setStatus(st.value)
      setLoading(false)
    })
  }, [])

  const testConnection = async () => {
    setTesting(true); setTestResult(null); setTestError('')
    try {
      const res = await adminApi.testLdap(testLogin.trim() || undefined, testPassword || undefined)
      setTestResult(res)
      setStatus(res.status)
    } catch (err: any) {
      setTestError(err?.message || 'The test could not run.')
    } finally {
      setTesting(false)
      setTestPassword('')
    }
  }

  const rows: [string, string][] = config ? [
    ['Server URL', config.url],
    ['Base DN', config.base_dn],
    ['Bind DN', config.bind_dn],
    ['User search base', config.user_search_base],
    ['User search filter', config.user_search_filter],
    ['Email attribute', config.attr_email],
    ['Display name attribute', config.attr_display_name],
    ['Group search base', config.group_search_base],
    ['Group search filter', config.group_search_filter],
    ['Group name attribute', config.attr_group_name],
  ] : []

  return (
    <SoftPage>
      <SoftPageHeader title="LDAP / Active Directory" subtitle="Sign-in with a corporate directory. Set in the server configuration; shown here read-only." />

      <ErrorMessage error={loadError} />

      {loading ? (
        <div role="status" aria-busy="true" aria-label="Loading directory settings" className="grid gap-4 lg:grid-cols-2">
          <Skeleton className="h-96" />
          <Skeleton className="h-64" />
        </div>
      ) : configMissing ? (
        <Notice tone="info" title="LDAP is not configured on this server.">
          Add an <code className="font-mono text-label">[ldap]</code> section to the server's config.toml (or its environment) and restart it.
        </Notice>
      ) : config && (
        <>
          {status && (
            <Notice
              tone={status.connected ? 'positive' : 'warning'}
              icon={status.connected ? <CheckCircle /> : <AlertCircle />}
              title={!config.enabled ? 'Configured but turned off.'
                : status.connected ? `Connected${status.user_count != null ? ` · ${status.user_count} users` : ''}${status.group_count != null ? ` · ${status.group_count} groups` : ''}`
                : status.error || 'Not connected'}
            />
          )}

          <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
            <SoftSection
              title="Configuration"
              footnote={config.danger_accept_invalid_certs ? 'TLS certificate checks are turned off for this directory.' : undefined}
            >
              <Card>
                <dl className="m-0 flex flex-col">
                  {[['Enabled', config.enabled ? 'Yes' : 'No'], ...rows].map(([label, value], i) => (
                    <div key={label} className={`grid grid-cols-[9.5rem_minmax(0,1fr)] items-start gap-4 py-2.5 ${i > 0 ? 'border-t border-[var(--lx-border)]' : ''}`}>
                      <dt className="text-body-sm leading-5 text-[var(--lx-fg-muted)]">{label}</dt>
                      <dd className="m-0 break-all text-body-sm leading-5">{label === 'Enabled' ? <span className="font-semibold">{value}</span> : <code className="font-mono text-label">{value || '—'}</code>}</dd>
                    </div>
                  ))}
                </dl>
                {Object.keys(config.role_mappings ?? {}).length > 0 && (
                  <div className="mt-3 border-t border-[var(--lx-border)] pt-3">
                    <h3 className="m-0 mb-1 text-body font-semibold leading-5">Group to role mapping</h3>
                    <SoftRows rows={Object.entries(config.role_mappings).map(([group, role]) => ({ label: <code className="break-all font-mono text-label">{group}</code>, value: role, key: group }))} />
                  </div>
                )}
              </Card>
            </SoftSection>

            <SoftSection title="Test" footnote="Checks the connection. Give a directory login and password to also try signing that user in (the password is not stored).">
              <Card className="flex flex-col gap-4">
                <Field label="Test login (optional)">
                  <Input placeholder="Test login (optional)" value={testLogin} onChange={(e) => setTestLogin(e.target.value)} autoComplete="off" />
                </Field>
                <Field label="Test password">
                  <Input placeholder="Test password" type="password" value={testPassword} onChange={(e) => setTestPassword(e.target.value)} disabled={!testLogin.trim()} autoComplete="new-password" />
                </Field>
                <div>
                  <Button onClick={testConnection} loading={testing}>Test connection</Button>
                </div>
                <ErrorMessage error={testError} />
                {testResult && (
                  <Notice tone={testResult.success ? 'positive' : 'error'} icon={testResult.success ? <CheckCircle /> : <XCircle />} title={testResult.message}>
                    {testResult.test_user && (
                      <div className="space-y-0.5 text-label">
                        <p className="m-0">DN: <code className="break-all font-mono">{testResult.test_user.dn}</code></p>
                        <p className="m-0">Email: {testResult.test_user.email}{testResult.test_user.display_name ? ` · ${testResult.test_user.display_name}` : ''}</p>
                        <p className="m-0">Groups: {testResult.test_user.groups.join(', ') || 'none'} · role {testResult.test_user.mapped_role || 'none'}</p>
                      </div>
                    )}
                  </Notice>
                )}
              </Card>
            </SoftSection>
          </div>
        </>
      )}
    </SoftPage>
  )
}
