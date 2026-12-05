import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { Markdown } from 'fumadocs-core/content/md'
import { getTableOfContents } from 'fumadocs-core/content/toc'
import { remarkGfm } from 'fumadocs-core/mdx-plugins/remark-gfm'
import { remarkHeading } from 'fumadocs-core/mdx-plugins/remark-heading'
import { DocsBody, DocsPage, DocsTitle } from 'fumadocs-ui/layouts/docs/page'
import defaultMdxComponents from 'fumadocs-ui/mdx'
import type { Metadata } from 'next'
import Link from 'next/link'
import type { ComponentProps } from 'react'
import { repositoryUrl, socialMetadata } from '@/lib/site'

const title = 'Changelog'
const description = 'Every release of Lullaby, and what is waiting in the next one.'

export const metadata: Metadata = {
  title,
  description,
  alternates: { canonical: '/docs/changelog' },
  ...socialMetadata({ title, description, path: '/docs/changelog', image: '/og/home/image.png', type: 'article' }),
}

/**
 * The repository's CHANGELOG.md, read at build time, so the site and the file never disagree. Its own title is dropped
 * (the page has one).
 */
function changelog(): string {
  const raw = readFileSync(join(process.cwd(), '..', 'CHANGELOG.md'), 'utf8')
  return raw.replace(/^# [^\n]*\n+/, '')
}

const docsPrefix = 'site/content/docs/'

/**
 * The file's links are written from the repository's root, so they work on GitHub. Here a documentation page goes to
 * its page on the site, and any other file in the repository to GitHub.
 */
function ChangelogLink({ href = '', ...props }: ComponentProps<'a'>) {
  const external = /^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('#')
  if (external) return <a href={href} {...props} />
  const [path = '', hash] = href.split('#')
  if (path.startsWith(docsPrefix)) {
    const slug = path.slice(docsPrefix.length).replace(/\.mdx?$/, '').replace(/(^|\/)index$/, '')
    return <Link href={`/docs/${slug}${slug === '' ? '' : '/'}${hash ? `#${hash}` : ''}`} {...props} />
  }
  return <a href={`${repositoryUrl}/blob/main/${path}${hash ? `#${hash}` : ''}`} {...props} />
}

export default async function Page() {
  const source = changelog()
  // The releases (and Unreleased) are the table of contents; their sections repeat in every release.
  const toc = (await getTableOfContents(source, [remarkGfm])).filter((item) => item.depth === 2)
  return (
    <DocsPage toc={toc} footer={{ enabled: false }}>
      <DocsTitle>{title}</DocsTitle>
      <DocsBody>
        <Markdown remarkPlugins={[remarkGfm, remarkHeading]} components={{ ...defaultMdxComponents, a: ChangelogLink }}>
          {source}
        </Markdown>
      </DocsBody>
      <a className="lx-edit" href={`${repositoryUrl}/blob/main/CHANGELOG.md`} rel="noreferrer noopener" target="_blank">
        CHANGELOG.md on GitHub
      </a>
    </DocsPage>
  )
}
