import { renderOgImage } from '@/components/og/og-image'
import { headline, tagline } from '@/components/landing/landing-page'

export const dynamic = 'force-static'

export function GET() {
  return renderOgImage({ title: headline, highlight: 'to bed.', description: tagline })
}
