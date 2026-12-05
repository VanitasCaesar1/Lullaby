import { createMDX } from 'fumadocs-mdx/next'
import { fileURLToPath } from 'node:url'

// The public repository's name, as GitHub spells it: Pages serves the site at https://vanitascaesar1.github.io/Lullaby/,
// and the path is case-sensitive, so '/lullaby' would load the page but none of its scripts or styles.
const basePath = '/Lullaby'
const withMDX = createMDX()

export default withMDX({
  output: 'export',
  basePath,
  trailingSlash: true,
  images: { unoptimized: true },
  env: { NEXT_PUBLIC_BASE_PATH: basePath },
  turbopack: { root: fileURLToPath(new URL('.', import.meta.url)) },
})
