import '@fontsource-variable/manrope'
import { RootProvider } from 'fumadocs-ui/provider/next'
import type { Metadata, Viewport } from 'next'
import type { ReactNode } from 'react'
import { siteDescription, siteName, siteUrl, withBase } from '@/lib/site'
import './global.css'

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: { default: `${siteName}: self-hosted sign-in for your apps`, template: `%s | ${siteName}` },
  description: siteDescription,
  applicationName: siteName,
}

export const viewport: Viewport = {
  themeColor: [
    { media: '(prefers-color-scheme: light)', color: '#fbfaf7' },
    { media: '(prefers-color-scheme: dark)', color: '#070b24' },
  ],
}

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="flex min-h-dvh flex-col">
        <RootProvider search={{ options: { type: 'static', api: withBase('/api/search') } }}>{children}</RootProvider>
      </body>
    </html>
  )
}
