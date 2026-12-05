/** `mfa/backup-code`: one of the backup codes. */
import { useState } from 'react'
import { KeyRound } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { BackButton, OtherWays, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { StepBody, useStepText } from './shared'

export function MfaBackupStep({ ctx, report, status, direction }: StepProps) {
  const t = useStepText(ctx)
  const methods = ctx.data.mfa?.methods ?? ['totp']
  const [code, setCode] = useState('')
  const [error, setError] = useState('')

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!code.trim()) { setError(t('ul.enter_your_backup_code', "Enter your backup code")); return }
    setError('')
    report({ type: 'submit', value: { code: code.trim() } })
  }

  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader title={t('ul.use_a_backup_code', "Use a backup code")}>{t('ul.enter_one_of_your_backup_codes', "Enter one of your backup codes")}</StepHeader>

      <form onSubmit={submit} className="flex flex-col gap-5">
        <SoftField label={t('ul.backup_code', "Backup code")} htmlFor="backup-code">
          <Input
            id="backup-code"
            name="backup-code"
            type="text"
            placeholder={t('ul.enter_backup_code', "Enter backup code")}
            value={code}
            onChange={(e) => setCode(e.target.value)}
            autoComplete="off"
            autoFocus
          />
        </SoftField>

        <ErrorMessage error={error || status.error} />

        <SubmitButton pending={status.pending} busy={t('ul.verifying', "Verifying…")}>{t('ul.verify', "Verify")}</SubmitButton>
      </form>

      <p className="m-0 mt-4 text-center text-label leading-5 text-[var(--lx-fg-muted)]">
        {t('ul.lost_your_authenticator_app_and_codes', "Lost your authenticator app and backup codes?")}{' '}
        <TextLink href="/recover" className="text-label font-medium underline underline-offset-2">{t('ul.recover_your_account', "Recover your account")}</TextLink>
      </p>

      {(methods.includes('totp') || methods.includes('passkey')) && (
        <OtherWays>
          {methods.includes('totp') && (
            <Button type="button" variant="ghost" className="w-full" onClick={() => { setCode(''); setError(''); report({ type: 'submit', value: { via: 'totp' } }) }}>
              {t('ul.use_authenticator_app', "Use authenticator app")}
            </Button>
          )}
          {methods.includes('passkey') && (
            <Button type="button" variant="ghost" className="w-full" onClick={() => report({ type: 'submit', value: { via: 'passkey' } })}>
              <KeyRound aria-hidden /> {t('ul.use_passkey_instead', "Use passkey instead")}
            </Button>
          )}
        </OtherWays>
      )}
    </StepBody>
  )
}
