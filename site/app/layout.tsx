import { RootProvider } from 'fumadocs-ui/provider/next'
import type { Metadata, Viewport } from 'next'
import localFont from 'next/font/local'
import type { ReactNode } from 'react'
import { siteDescription, siteName, siteUrl, withBase } from '@/lib/site'
import './lx-tokens.css'
import './global.css'

/*
  The three faces are self-hosted from the @fontsource-variable packages (Latin subsets), through next/font/local so that
  the headline font is preloaded and each face has a metric-matched fallback: the 150px headline does not jump when
  Fraunces arrives. Fraunces keeps all four axes (opsz, SOFT, WONK, wght); its italic is a cut of the few letters the
  landing headline uses (site/scripts/cut-web-fonts.py), not the full italic. The CSS variables here feed the
  --font-display, --font-sans and --font-mono tokens in global.css.
*/
const display = localFont({
  src: [
    {
      path: '../node_modules/@fontsource-variable/fraunces/files/fraunces-latin-full-normal.woff2',
      style: 'normal',
      weight: '100 900',
    },
    { path: '../assets/fonts/fraunces-italic-display.woff2', style: 'italic', weight: '300 500' },
  ],
  display: 'swap',
  preload: true,
  adjustFontFallback: 'Times New Roman',
  fallback: ['ui-serif', 'Georgia', 'serif'],
  variable: '--font-display-face',
})

const sans = localFont({
  src: '../node_modules/@fontsource-variable/instrument-sans/files/instrument-sans-latin-wght-normal.woff2',
  style: 'normal',
  weight: '400 700',
  display: 'swap',
  preload: true,
  adjustFontFallback: 'Arial',
  fallback: ['ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
  variable: '--font-sans-face',
})

const mono = localFont({
  src: '../node_modules/@fontsource-variable/jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2',
  style: 'normal',
  weight: '100 800',
  display: 'swap',
  preload: true,
  adjustFontFallback: false,
  fallback: ['ui-monospace', 'SF Mono', 'Menlo', 'Consolas', 'monospace'],
  variable: '--font-mono-face',
})

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: { default: `${siteName}: self-hosted sign-in for your apps`, template: `%s | ${siteName}` },
  description: siteDescription,
  applicationName: siteName,
}

export const viewport: Viewport = {
  colorScheme: 'dark light',
  themeColor: [
    { media: '(prefers-color-scheme: light)', color: '#fbfaf7' },
    { media: '(prefers-color-scheme: dark)', color: '#070b24' },
  ],
}

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={`${display.variable} ${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      <head>
        {/* The small-size drawing (app/favicon.ico) for browsers that skip the SVG. Next links app/icon.svg itself,
            but under the /lullaby base path nothing would find /favicon.ico at the domain root. */}
        <link rel="icon" href={withBase('/favicon.ico')} sizes="16x16 32x32 48x48" />
      </head>
      <body className="flex min-h-dvh flex-col">
        <RootProvider
          theme={{ defaultTheme: 'dark' }}
          search={{ options: { type: 'static', api: withBase('/api/search') } }}
        >{children}</RootProvider>
      </body>
    </html>
  )
}
