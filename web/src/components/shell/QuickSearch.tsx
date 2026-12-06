import { useEffect, useMemo, useState } from 'react'
import { Search } from 'lucide-react'
import { navTabs, type NavSection } from './nav'
import { cn } from '@/lib/utils'
import { Combobox, ComboboxInput, ComboboxItem, ComboboxList, ComboboxEmpty } from '@/components/shadcn/combobox'
import { InputGroupAddon } from '@/components/shadcn/input-group'
import { Dialog, DialogContent, DialogTitle } from '@/components/shadcn/dialog'

/** One page the person can open, with where it sits, for the quick search. */
export type PageEntry = { href: string; label: string; hint: string }

/** Every page in the sections given (the ones this person can open), across all tabs. Where the page sits is a
 * muted hint: the tab and the section, once when they share a name. */
export function pageEntries(sections: NavSection[]): PageEntry[] {
  return sections.flatMap((section) => {
    const tab = navTabs.find((t) => t.id === section.tab)?.label ?? ''
    const hint = section.tab === 'you' ? 'Your account' : tab === section.label ? tab : `${tab} · ${section.label}`
    return section.items.map((item) => ({ href: item.href, label: item.label, hint }))
  })
}

/** A page matches when every word typed is in its name or where it sits, in any case. */
export function matchesPage(entry: PageEntry, query: string): boolean {
  const haystack = `${entry.label} ${entry.hint}`.toLowerCase()
  return query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((word) => haystack.includes(word))
}

const isMac = () => typeof navigator !== 'undefined' && /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent)

/** The shortcut as the person's keyboard writes it. */
export function useShortcutLabel(): string {
  const [label] = useState(() => (isMac() ? '⌘K' : 'Ctrl K'))
  return label
}

/** ⌘K (Ctrl+K elsewhere) opens or closes the search. While a field or an editor has focus it is left alone, unless the
 * search is open (its own field has focus then). */
export function useQuickSearchShortcut(open: boolean, setOpen: (open: boolean) => void) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== 'k' || e.altKey || e.shiftKey) return
      if (!(isMac() ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey)) return
      const el = document.activeElement as HTMLElement | null
      const typing = !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable)
      if (typing && !open) return
      e.preventDefault()
      setOpen(!open)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open, setOpen])
}

/** The field-looking button under the tabs that opens the search. */
export function QuickSearchButton({ onClick, className }: { onClick: () => void; className?: string }) {
  const shortcut = useShortcutLabel()
  return (
    <button
      type="button"
      onClick={onClick}
      aria-haspopup="dialog"
      aria-keyshortcuts={isMac() ? 'Meta+K' : 'Control+K'}
      className={cn(
        'flex h-9 w-full items-center gap-2 rounded-control border border-[var(--lx-border-strong)] bg-[var(--lx-input-bg)] px-2.5 text-left text-body-sm text-[var(--lx-fg-subtle)] transition-colors hover:border-[var(--lx-fg-muted)] hover:text-[var(--lx-fg-muted)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--lx-ring)]',
        className,
      )}
    >
      <Search aria-hidden className="size-4 shrink-0" />
      <span className="min-w-0 flex-1 truncate">Search pages</span>
      <kbd className="shrink-0 rounded-2 border border-[var(--lx-border)] px-1.5 font-sans text-caption tabular-nums text-[var(--lx-fg-muted)]">{shortcut}</kbd>
    </button>
  )
}

/** The page jump: a dialog with a search field and the pages that match, as a combobox over a listbox. Arrow keys move,
 * Enter opens the page and closes the dialog, Escape closes it. Pages only: no people, apps or other records. */
export function QuickSearch({
  open, onOpenChange, sections, onGo,
}: { open: boolean; onOpenChange: (open: boolean) => void; sections: NavSection[]; onGo: (href: string) => void }) {
  const entries = useMemo(() => pageEntries(sections), [sections])
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent showCloseButton={false} className="top-24 translate-y-0 gap-0 overflow-hidden p-0 sm:max-w-lg">
        <DialogTitle className="sr-only">Search pages</DialogTitle>
        <SearchBody entries={entries} onPick={(href) => { onOpenChange(false); onGo(href) }} />
      </DialogContent>
    </Dialog>
  )
}

function SearchBody({ entries, onPick }: { entries: PageEntry[]; onPick: (href: string) => void }) {
  const [query, setQuery] = useState('')
  return (
    <Combobox
      inline
      open
      // 'always' highlights the first page as soon as the list is there, so Enter opens it (the vendored type says boolean).
      autoHighlight={'always' as unknown as boolean}
      items={entries}
      value={null}
      inputValue={query}
      onInputValueChange={setQuery}
      onValueChange={(entry: PageEntry | null) => entry && onPick(entry.href)}
      itemToStringLabel={(entry: PageEntry) => entry.label}
      filter={(entry: PageEntry, q: string) => matchesPage(entry, q)}
    >
      <ComboboxInput
        autoFocus
        showTrigger={false}
        placeholder="Search pages"
        aria-label="Search pages"
        className="h-12 rounded-none border-0 border-b border-[var(--lx-border)] bg-transparent"
      >
        <InputGroupAddon align="inline-start">
          <Search aria-hidden />
        </InputGroupAddon>
      </ComboboxInput>
      <ComboboxList className="max-h-72 px-1 py-1">
        {(entry: PageEntry) => (
          <ComboboxItem key={entry.href} value={entry} className="justify-between gap-3 pr-2">
            <span className="truncate">{entry.label}</span>
            <span className="shrink-0 text-body-sm text-[var(--lx-fg-muted)]">{entry.hint}</span>
          </ComboboxItem>
        )}
      </ComboboxList>
      <ComboboxEmpty className="flex px-4 py-6 empty:hidden">No page matches “{query.trim()}”.</ComboboxEmpty>
    </Combobox>
  )
}
