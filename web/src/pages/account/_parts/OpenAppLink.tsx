import { ExternalLink } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Notice } from '@/components/soft/soft-kit'
import { openAppLink, type SsoApp } from '@/lib/ssoApp'

/**
 * "Open <app>": where a person who signed in from their organization's IdP portal goes next. Shown on the account
 * page only when the server names an app for the session's organization (`sso_app` on the profile).
 */
export function OpenAppLink({ app }: { app: SsoApp | null | undefined }) {
  const link = openAppLink(app)
  if (!link) return null
  return (
    <Notice
      tone="info"
      title="You are signed in"
      action={
        <Button nativeButton={false} render={<a href={link.href} />}>
          {link.label}
          <ExternalLink aria-hidden />
        </Button>
      }
    />
  )
}
