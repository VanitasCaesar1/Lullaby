import { source } from '@/lib/source'
import type { OgContent } from './og-image'

/** A page's image URL: its path under /og/docs, ending in image.png. */
export function docsOgImageUrl(slugs: string[]) {
  return `/og/docs/${[...slugs, 'image.png'].join('/')}`
}

/** Every page's image path segments, for building the images statically. */
export function docsOgParams() {
  return source.getPages().map((page) => ({ slug: [...page.slugs, 'image.png'] }))
}

export function docsOgContent(slug: string[]): OgContent | null {
  if (slug.at(-1) !== 'image.png') return null
  const page = source.getPage(slug.slice(0, -1))
  if (page === undefined) return null
  return { title: page.data.title, description: page.data.description }
}
