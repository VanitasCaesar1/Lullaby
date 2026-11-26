import { useState } from 'react'
import { accountApi } from '@/lib/api'
import { describeError } from '@/lib/errors'
import { Button } from '@/components/shadcn/button'
import { Download } from 'lucide-react'
import { CardHeader, SoftCard, SoftPage, SoftPageHeader, SoftSection, Tray } from '@/components/soft/soft-kit'
import { Busy, Feedback } from './_parts/Feedback'

/**
 * Export works here. Deletion does not: `DELETE /account` answers 410 and points to the Treato
 * service's own deletion workflow (scope, fresh proof, cancellation window), which this site
 * cannot call. So the page says so instead of offering a button that fails.
 */
export function DeleteAccount() {
  const [exporting, setExporting] = useState(false)
  const [error, setError] = useState('')

  const handleExport = async () => {
    setExporting(true); setError('')
    try {
      const data = await accountApi.exportData()
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `treato-id-export-${new Date().toISOString().slice(0, 10)}.json`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) { setError(describeError(err, 'Could not prepare your export.')) }
    finally { setExporting(false) }
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Delete account" subtitle="Download your data, and what to do about deletion" />

      <SoftSection title="Export" footnote="Includes your profile, login history, active sessions and connected apps.">
        <Tray>
          <SoftCard className="flex flex-col gap-4 p-5">
            <CardHeader title="Export your data" subtitle="Download a copy of your Treato ID data" />
            <div>
              <Button onClick={handleExport} disabled={exporting}>
                <Busy on={exporting} />{!exporting && <Download />} Download (JSON)
              </Button>
            </div>
          </SoftCard>
        </Tray>
      </SoftSection>

      <Feedback error={error} />

      <SoftSection title="Delete">
        <Tray>
          <SoftCard className="flex flex-col gap-3 p-5">
            <CardHeader title="Delete your account" subtitle="Not available on this page" />
            <p className="m-0 text-[14px] leading-6 text-[var(--soft-ink-2)]">
              Treato ID cannot delete an account from here. Account deletion is handled by the Treato service, which asks you to confirm and keeps a cancellation window. Download your data above first if you want a copy.
            </p>
          </SoftCard>
        </Tray>
      </SoftSection>
    </SoftPage>
  )
}
