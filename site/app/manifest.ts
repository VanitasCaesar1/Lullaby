import type { MetadataRoute } from 'next'
import { siteDescription, siteName, withBase } from '@/lib/site'

export const dynamic = 'force-static'

// The icons are in public/ (scripts/make-icons.py draws them), so they take the base path by hand.
export default function manifest(): MetadataRoute.Manifest {
  return {
    name: siteName,
    short_name: siteName,
    description: siteDescription,
    start_url: withBase('/'),
    scope: withBase('/'),
    display: 'browser',
    background_color: '#070b24',
    theme_color: '#070b24',
    icons: [
      { src: withBase('/icon-192.png'), sizes: '192x192', type: 'image/png', purpose: 'any' },
      { src: withBase('/icon-512.png'), sizes: '512x512', type: 'image/png', purpose: 'any' },
      { src: withBase('/icon-maskable-512.png'), sizes: '512x512', type: 'image/png', purpose: 'maskable' },
    ],
  }
}
