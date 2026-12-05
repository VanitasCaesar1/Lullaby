import { DocsLayout } from 'fumadocs-ui/layouts/docs'
import type { ReactNode } from 'react'
import { DocsSky } from '@/components/docs/docs-sky'
import { MoonGlyph } from '@/components/docs/moon-glyph'
import { Logo } from '@/components/logo'
import { repositoryUrl } from '@/lib/site'
import { source } from '@/lib/source'

/** The project's own files, at the foot of the sidebar: the docs' navigation itself never leaves the docs. */
function SidebarFoot() {
  return (
    <>
      <nav className="lx-foot-links" aria-label="Project files">
        <a href={`${repositoryUrl}/blob/main/ROADMAP.md`} rel="noreferrer noopener" target="_blank">
          Roadmap<span className="sr-only"> (opens GitHub)</span>
        </a>
        <a href={`${repositoryUrl}/blob/main/CHANGELOG.md`} rel="noreferrer noopener" target="_blank">
          Changelog<span className="sr-only"> (opens GitHub)</span>
        </a>
      </nav>
      <MoonGlyph />
    </>
  )
}

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <>
      <DocsSky />
      <DocsLayout
        tree={source.pageTree}
        nav={{ title: <Logo className="text-[19px]" />, url: '/' }}
        githubUrl={repositoryUrl}
        sidebar={{ footer: <SidebarFoot /> }}
      >
        {children}
      </DocsLayout>
    </>
  )
}
