import { createMDX } from 'fumadocs-mdx/next'
import { fileURLToPath } from 'node:url'

// The public repository's name. GitHub Pages serves the site at https://vanitascaesar1.github.io/lullaby.
const basePath = '/lullaby'
const withMDX = createMDX()

export default withMDX({
  output: 'export',
  basePath,
  trailingSlash: true,
  images: { unoptimized: true },
  env: { NEXT_PUBLIC_BASE_PATH: basePath },
  turbopack: { root: fileURLToPath(new URL('.', import.meta.url)) },
})
