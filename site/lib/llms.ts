import type { InferPageType } from 'fumadocs-core/source'
import { flattenTree } from 'fumadocs-core/page-tree'
import { repositoryUrl, siteDescription, siteName, siteUrl } from '@/lib/site'
import { source } from '@/lib/source'

// The docs as Markdown for coding agents: llms.txt (the index) and llms-full.txt (every page). The site is a static
// export, so there is no per-page Markdown route.

type Page = InferPageType<typeof source>

async function pageMarkdown(page: Page) {
  const content = await page.data.getText('processed')
  const parts = [`# ${page.data.title}`, `URL: ${siteUrl}${page.url}/`, page.data.description, content.trim()]
  return `${parts.filter((part) => part !== undefined).join('\n\n')}\n`
}

/** The docs pages in sidebar order. */
function pages() {
  return flattenTree(source.pageTree.children).flatMap((item) => source.getNodePage(item) ?? [])
}

const blob = `${repositoryUrl}/blob/main`

const sourceLinks = [
  ['Repository', repositoryUrl, 'The server, the hosted pages and console, the TypeScript client and this site.'],
  ['AGENTS.md', `${blob}/AGENTS.md`, 'How to work in the repository as a coding agent: commands, rules and conventions.'],
  ['CONTRIBUTING.md', `${blob}/CONTRIBUTING.md`, 'Setting up, the checks CI runs, and the contracts promise.'],
  ['SECURITY.md', `${blob}/SECURITY.md`, 'How to report a vulnerability privately.'],
  ['Contracts', `${repositoryUrl}/tree/main/contracts`, 'Every public name integrators can depend on.'],
  ['OpenAPI', `${blob}/packages/auth-client/openapi.json`, 'The public API as OpenAPI 3.1.'],
  ['Roadmap', `${blob}/ROADMAP.md`, 'What is left before 1.0.'],
]

/** The index of the docs in the llms.txt format. */
export function llmsIndex() {
  const lines = [`# ${siteName}`, '', `> ${siteDescription}`, '', `All pages in one file: ${siteUrl}/llms-full.txt`, '', '## Docs', '']
  for (const page of pages()) {
    const link = `[${page.data.title}](${siteUrl}${page.url}/)`
    lines.push(page.data.description === undefined ? `- ${link}` : `- ${link}: ${page.data.description}`)
  }
  lines.push('', '## Source', '', ...sourceLinks.map(([title, url, about]) => `- [${title}](${url}): ${about}`))
  return `${lines.join('\n')}\n`
}

/** Every page in sidebar order, as one Markdown file. */
export async function llmsFull() {
  return (await Promise.all(pages().map(pageMarkdown))).join('\n---\n\n')
}
