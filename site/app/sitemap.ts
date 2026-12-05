import type { MetadataRoute } from 'next'
import { siteUrl } from '@/lib/site'
import { source } from '@/lib/source'

export const dynamic = 'force-static'

export default function sitemap(): MetadataRoute.Sitemap {
  return [
    { url: `${siteUrl}/`, changeFrequency: 'weekly', priority: 1 },
    ...source.getPages().map((page) => ({
      url: `${siteUrl}${page.url}/`,
      changeFrequency: 'weekly' as const,
      priority: page.slugs.length === 0 ? 0.9 : 0.7,
    })),
    { url: `${siteUrl}/docs/changelog/`, changeFrequency: 'weekly', priority: 0.6 },
  ]
}
