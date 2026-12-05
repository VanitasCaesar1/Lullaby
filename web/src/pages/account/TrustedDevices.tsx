import { useState, useEffect } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { accountApi, type TrustedDevice } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Monitor, Smartphone, Trash2, ShieldOff } from 'lucide-react'
import { fmt } from '@/lib/utils'
import { EmptyState, ListSkeleton, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, Tray } from '@/components/soft/soft-kit'
import { useConfirm } from '@/components/dashboard/shared'

export function TrustedDevices() {
  const [devices, setDevices] = useState<TrustedDevice[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const { confirm, dialog } = useConfirm()

  useEffect(() => {
    accountApi.devices()
      .then(setDevices)
      .catch((err) => setError(err?.message || "Couldn't load your trusted devices."))
      .finally(() => setLoading(false))
  }, [])

  const removeDevice = async (id: string) => {
    if (!await confirm({ title: 'Remove this trusted device?', description: 'You will need to verify again the next time you sign in on it.', confirmLabel: 'Remove', destructive: true })) return
    try {
      await accountApi.removeDevice(id)
      setDevices(d => d.filter(x => x.id !== id))
      setSuccess('Device removed')
    } catch (err: any) { setError(err.message) }
  }

  const revokeAll = async () => {
    if (!await confirm({ title: 'Remove all trusted devices?', description: 'You will need to verify again on each device.', confirmLabel: 'Remove all', destructive: true })) return
    try {
      await accountApi.revokeAllDevices()
      setDevices([])
      setSuccess('All trusted devices removed')
    } catch (err: any) { setError(err.message) }
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Trusted devices" />

      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />

      {loading ? <ListSkeleton rows={3} /> : devices.length > 0 ? (
        <SoftSection title="Devices" footnote="A trusted device skips the second step when you sign in. Remove one you no longer use.">
          <Tray>
            <SoftList>
              {devices.map((device) => (
                <SoftListRow
                  key={device.id}
                  leading={device.os?.toLowerCase().includes('android') || device.os?.toLowerCase().includes('ios') ? <Smartphone /> : <Monitor />}
                  title={device.device_name || 'Unknown device'}
                  subtitle={`${device.browser ? `${device.browser} · ` : ''}${device.os ? `${device.os} · ` : ''}${device.ip_address} · Trusted ${fmt.date(device.trusted_at)} · Last used ${fmt.relative(device.last_used)}`}
                  trailing={
                    <Button variant="ghost" size="icon-sm" onClick={() => removeDevice(device.id)} aria-label="Remove device" className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]">
                      <Trash2 />
                    </Button>
                  }
                />
              ))}
            </SoftList>
          </Tray>
        </SoftSection>
      ) : error ? null : (
        <EmptyState title="No trusted devices">A device you choose to trust at sign-in appears here.</EmptyState>
      )}
      {!loading && devices.length > 0 ? (
        // The danger zone is the last section, ruled in the danger colour.
        <SoftSection title="Danger zone" className="mt-7 border-[var(--lx-danger-fg)]">
          <SoftListRow
            destructive
            title="Remove all trusted devices"
            subtitle="Each device asks for the second step again the next time you sign in on it."
            trailing={<Button variant="destructive" onClick={revokeAll}><ShieldOff /> Remove all</Button>}
          />
        </SoftSection>
      ) : null}
      {dialog}
    </SoftPage>
  )
}
