import { DocsBody, DocsPage, DocsTitle, EditOnGitHub } from 'fumadocs-ui/layouts/docs/page'
import defaultMdxComponents, { createRelativeLink } from 'fumadocs-ui/mdx'
import type { Metadata } from 'next'
import { notFound } from 'next/navigation'
import { docsOgImageUrl } from '@/components/og/docs-og'
import { repositoryUrl, siteDescription, socialMetadata } from '@/lib/site'
import { source } from '@/lib/source'

interface Props {
  params: Promise<{ slug?: string[] }>
}

export function generateStaticParams() {
  return source.generateParams()
}

async function getPage({ params }: Props) {
  const { slug } = await params
  const page = source.getPage(slug)
  if (page === undefined) notFound()
  return page
}

export async function generateMetadata(props: Props): Promise<Metadata> {
  const page = await getPage(props)
  const description = page.data.description ?? siteDescription
  return {
    title: page.data.title,
    description,
    alternates: { canonical: page.url },
    ...socialMetadata({ title: page.data.title, description, path: page.url, image: docsOgImageUrl(page.slugs), type: 'article' }),
  }
}

export default async function Page(props: Props) {
  const page = await getPage(props)
  const { data } = page
  const Content = data.body
  return (
    <DocsPage toc={data.toc}>
      <DocsTitle>{data.title}</DocsTitle>
      {/* The description is the page's first sentence (frontmatter, for search, social cards and llms.txt), so the
          page shows it once, in its first paragraph. */}
      <DocsBody>
        {/* Links between pages are written as relative .mdx paths, so they also work on GitHub. */}
        <Content components={{ ...defaultMdxComponents, a: createRelativeLink(source, page) }} />
      </DocsBody>
      <EditOnGitHub href={`${repositoryUrl}/edit/main/site/content/docs/${page.path}`} />
      <p className="mt-16 border-t border-fd-border pt-6 text-sm text-fd-muted-foreground">
        Lullaby is open source under MIT or Apache-2.0.{' '}
        <a className="underline-offset-4 hover:underline" href={repositoryUrl}>
          Source on GitHub
        </a>
        .
      </p>
    </DocsPage>
  )
}
