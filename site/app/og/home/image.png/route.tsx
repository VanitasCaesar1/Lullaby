import { renderOgImage } from '@/components/og/og-image'
import { siteDescription } from '@/lib/site'

export const dynamic = 'force-static'

export function GET() {
  return renderOgImage({ title: 'Self-hosted sign-in for your apps', description: siteDescription })
}
