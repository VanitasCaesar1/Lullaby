import { notFound } from 'next/navigation'
import { docsOgContent, docsOgParams } from '@/components/og/docs-og'
import { renderOgImage } from '@/components/og/og-image'

export const dynamic = 'force-static'
export const dynamicParams = false

export function generateStaticParams() {
  return docsOgParams()
}

export async function GET(_request: Request, { params }: { params: Promise<{ slug: string[] }> }) {
  const { slug } = await params
  const content = docsOgContent(slug)
  if (content === null) notFound()
  return renderOgImage(content)
}
