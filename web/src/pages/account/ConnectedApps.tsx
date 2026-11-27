import { useState, useEffect } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { appsApi, type ConnectedApp } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { AppWindow, Trash2 } from 'lucide-react'
import { fmt } from '@/lib/utils'
import { safeUrl } from '@/lib/safeUrl'
import { EmptyState, ListSkeleton, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, Tray } from '@/components/soft/soft-kit'
import { useConfirm } from '@/components/dashboard/shared'

export function ConnectedApps() {
  const [apps, setApps] = useState<ConnectedApp[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const { confirm, dialog } = useConfirm()

  useEffect(() => {
    appsApi.list()
      .then(setApps)
      .catch((err) => setError(err?.message || 'Could not load your connected apps.'))
      .finally(() => setLoading(false))
  }, [])

  const revokeApp = async (clientId: string) => {
    if (!await confirm({ title: 'Revoke access for this app?', description: 'It can no longer use your account until you allow it again.', confirmLabel: 'Revoke', destructive: true })) return
    try {
      await appsApi.revoke(clientId)
      setApps(a => a.filter(x => x.client_id !== clientId))
      setSuccess('App access revoked')
    } catch (err: any) { setError(err.message) }
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Connected apps" subtitle="Apps that have access to your account" />

      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={3} /> : apps.length > 0 ? (
        <SoftSection title="Apps" footnote="Revoking an app stops it from signing in as you. It asks again the next time you open it.">
          <Tray>
            <SoftList>
              {apps.map((app) => (
                <SoftListRow
                  key={app.client_id}
                  leading={<AppLogo src={app.logo_uri} />}
                  title={app.client_name}
                  subtitle={`Authorized ${fmt.date(app.authorized_at)} · ${app.scopes.join(', ')}`}
                  trailing={
                    <Button variant="ghost" size="icon-sm" onClick={() => revokeApp(app.client_id)} aria-label="Revoke app access" className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]">
                      <Trash2 />
                    </Button>
                  }
                />
              ))}
            </SoftList>
          </Tray>
        </SoftSection>
      ) : error ? null : (
        <EmptyState title="No apps connected to your account">Apps you sign in to with this account appear here.</EmptyState>
      )}
      {dialog}
    </SoftPage>
  )
}

/** The app's logo when its address passes `safeUrl`, else the app mark. */
function AppLogo({ src }: { src: string | undefined }) {
  const logo = safeUrl(src)
  return logo ? <img src={logo} alt="" className="size-6 rounded" /> : <AppWindow />
}
