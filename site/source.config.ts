import { defineConfig, defineDocs } from 'fumadocs-mdx/config'
import { lullabyDay, lullabyNight } from './lib/shiki-themes'
// Named so that the declaration of `docs` can refer to zod's types by a portable path.
import type * as _zod from 'zod'
import type * as _zodCore from 'zod/v4/core'

export type ZodTypes = [typeof _zod, typeof _zodCore]

export const docs = defineDocs({
  dir: 'content/docs',
  docs: {
    // Each page as Markdown too, for llms.txt and llms-full.txt.
    postprocess: { includeProcessedMarkdown: { headingIds: false } },
  },
})

export default defineConfig({
  mdxOptions: {
    rehypeCodeOptions: { themes: { light: lullabyDay, dark: lullabyNight } },
  },
})
