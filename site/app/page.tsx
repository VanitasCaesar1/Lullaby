import type { Metadata, Viewport } from 'next'
import { LandingPage, lede } from '@/components/landing/landing-page'
import { repositoryUrl, siteName, siteUrl, socialMetadata } from '@/lib/site'

const title = `${siteName}: self-hosted sign-in, OAuth 2.0 and OpenID Connect`

export const metadata: Metadata = {
  title: { absolute: title },
  description: lede,
  alternates: { canonical: '/' },
  ...socialMetadata({ title, description: lede, path: '/', image: '/press/lullaby-og.png' }),
}

/** The landing page is always night, so the browser's own chrome should be too. */
export const viewport: Viewport = { themeColor: '#070b24', colorScheme: 'dark' }

const structuredData = {
  '@context': 'https://schema.org',
  '@type': 'SoftwareSourceCode',
  name: siteName,
  description: lede,
  url: `${siteUrl}/`,
  codeRepository: repositoryUrl,
  programmingLanguage: 'Rust',
  license: ['https://opensource.org/license/mit', 'https://www.apache.org/licenses/LICENSE-2.0'],
}

export default function Home() {
  return (
    <>
      <script
        type="application/ld+json"
        // A constant object built in this file; `<` is escaped so the JSON can never close the tag.
        dangerouslySetInnerHTML={{ __html: JSON.stringify(structuredData).replace(/</g, '\\u003c') }}
      />
      <LandingPage />
    </>
  )
}
