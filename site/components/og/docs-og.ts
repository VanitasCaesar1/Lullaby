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
  return { title: page.data.title, description: page.data.description, section: sectionOf(page.url) }
}

type Node = (typeof source.pageTree.children)[number]

/**
 * The sidebar group a page sits under: the last separator ("Getting started") before it in the page tree. The first
 * page, which belongs to no group, has none.
 */
function sectionOf(url: string): string | undefined {
  let group: string | undefined
  const find = (nodes: Node[]): string | undefined | null => {
    for (const node of nodes) {
      if (node.type === 'separator') group = typeof node.name === 'string' ? node.name : group
      else if (node.type === 'page' && node.url === url) return group
      else if (node.type === 'folder') {
        const inside = find(node.children)
        if (inside !== null) return inside
      }
    }
    return null
  }
  return find(source.pageTree.children) ?? undefined
}
