import { CardHeader } from '@/components/soft/soft-kit'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { useBrand, useBrandOrganization } from '@/lib/branding'
import { tr } from '@/lib/i18n'
import { getOAuthParams } from '@/lib/oauth'

/**
 * `/signed-out`: where `GET /oauth/end-session` sends a person when the app asked for no registered address to come
 * back to. The session is already over; the page only says so, in the brand the frame wears.
 */
export function SignedOut() {
  const brand = useBrand(getOAuthParams().clientId, useBrandOrganization())
  return (
    <SignInFrame>
      <div role="status">
        <CardHeader
          title={tr('signed_out.title', 'Signed out')}
          subtitle={tr('signed_out.body', "You're signed out of {product}. You can close this window.", { product: brand.name })}
          className="mb-0"
        />
      </div>
    </SignInFrame>
  )
}
