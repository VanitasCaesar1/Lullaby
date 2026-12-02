/**
 * `sign-in/magic-link-sent`: a sign-in link was emailed. A waiting step: it needs no secret, so it survives a refresh.
 * "Use a code instead" goes to the code step, which sends a fresh code; the link can be asked for again from there.
 */
import { Button } from '@/components/shadcn/button'
import { Notice } from '@/components/soft/soft-kit'
import type { StepProps } from '@/flows/types'
import { StepBody, useStepText } from './shared'

export function MagicLinkSentStep({ ctx, report, direction }: StepProps) {
  const t = useStepText(ctx)
  return (
    <StepBody direction={direction}>
      <div className="flex flex-col gap-3">
        <Notice tone="positive">{t('ul.check_your_email_for_a_sign', "Check your email for a sign-in link.")}</Notice>
        {/* After a refresh the address is gone, so there is no code to fall back to. */}
        {ctx.identifier ? (
          <div className="text-center">
            <Button type="button" variant="ghost" size="sm" onClick={() => report({ type: 'submit', value: { via: 'code' } })}>
              {t('ul.use_a_code_instead', "Use a code instead")}
            </Button>
          </div>
        ) : null}
      </div>
    </StepBody>
  )
}
