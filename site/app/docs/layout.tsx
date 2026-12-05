import { DocsLayout } from 'fumadocs-ui/layouts/docs'
import type { ReactNode } from 'react'
import { Logo } from '@/components/logo'
import { repositoryUrl } from '@/lib/site'
import { source } from '@/lib/source'

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <DocsLayout tree={source.pageTree} nav={{ title: <Logo />, url: '/' }} githubUrl={repositoryUrl}>
      {children}
    </DocsLayout>
  )
}
