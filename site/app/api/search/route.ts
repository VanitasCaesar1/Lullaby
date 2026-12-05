import { createFromSource } from 'fumadocs-core/search/server'
import { source } from '@/lib/source'

// The site is a static export: the search index is built once, at build time, and searched in the browser.
export const revalidate = false
export const dynamic = 'force-static'

export const { staticGET: GET } = createFromSource(source)
