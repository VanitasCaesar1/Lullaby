import type { Metadata } from 'next'

export const siteName = 'Lullaby'
export const siteDescription =
  'Self-hosted sign-in for your apps: an OAuth 2.0 and OpenID Connect provider with hosted sign-in pages, passkeys, single sign-on, SCIM and an admin console, in one Rust binary.'
export const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? ''

/** Where the site is served, with its base path and without a trailing slash. */
export const siteUrl = `https://vanitascaesar1.github.io${basePath}`

export const repositoryUrl = 'https://github.com/VanitasCaesar1/lullaby'

/** Prefixes a public file path with the base path, for plain <img> and <a> tags. */
export function withBase(path: string): string {
  return `${basePath}${path}`
}

/** A page's Open Graph and Twitter tags. Next replaces a parent's `openGraph` rather than merging it. */
export function socialMetadata({
  title,
  description,
  path,
  image,
  type = 'website',
}: {
  title: string
  description: string
  path: string
  image: string
  type?: 'website' | 'article'
}): Pick<Metadata, 'openGraph' | 'twitter'> {
  return {
    openGraph: {
      type,
      siteName,
      locale: 'en_US',
      url: path,
      title,
      description,
      images: { url: image, width: 1200, height: 630, alt: title },
    },
    twitter: { card: 'summary_large_image', title, description, images: image },
  }
}
