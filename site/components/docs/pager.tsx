import type { ReactNode } from 'react'
import { findNeighbour } from 'fumadocs-core/page-tree'
import Link from 'next/link'
import { source } from '@/lib/source'

function Card({ href, direction, title }: { href: string; direction: 'Previous' | 'Next'; title: ReactNode }) {
  return (
    <Link href={href} className="lx-pager-card" data-direction={direction.toLowerCase()} rel={direction === 'Previous' ? 'prev' : 'next'}>
      <span className="lx-pager-direction">{direction}</span>
      <span className="lx-pager-title">{title}</span>
    </Link>
  )
}

/** Previous and next page: a direction word and a title, no description. */
export function Pager({ url }: { url: string }) {
  const { previous, next } = findNeighbour(source.pageTree, url)
  if (!previous && !next) return null
  return (
    <nav className="lx-pager" data-single={previous && next ? undefined : ''} aria-label="Previous and next page">
      {previous ? <Card href={previous.url} direction="Previous" title={previous.name} /> : null}
      {next ? <Card href={next.url} direction="Next" title={next.name} /> : null}
    </nav>
  )
}
