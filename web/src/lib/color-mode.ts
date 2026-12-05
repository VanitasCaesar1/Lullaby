import { useSyncExternalStore } from 'react'

/**
 * Light or dark. `<html data-theme>` is the single switch (src/styles/tokens.css and src/index.css key off it).
 * index.html sets it before first paint from the same storage key; this module keeps it current and lets the
 * person choose. `system` follows the OS. One shared store, so the account menu's choice and the toaster agree.
 */
export type ColorMode = 'system' | 'light' | 'dark'

const KEY = 'lullaby.theme'
const ORDER: ColorMode[] = ['system', 'light', 'dark']

export const colorModeLabel: Record<ColorMode, string> = { system: 'System', light: 'Light', dark: 'Dark' }

function read(): ColorMode {
  try {
    const saved = localStorage.getItem(KEY)
    return saved === 'light' || saved === 'dark' ? saved : 'system'
  } catch {
    return 'system'
  }
}

let current: ColorMode = read()
const listeners = new Set<() => void>()
const osQuery = window.matchMedia('(prefers-color-scheme: dark)')

function apply() {
  const dark = current === 'dark' || (current === 'system' && osQuery.matches)
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light')
}

osQuery.addEventListener('change', () => {
  if (current === 'system') apply()
})

export function setColorMode(next: ColorMode) {
  try {
    if (next === 'system') localStorage.removeItem(KEY)
    else localStorage.setItem(KEY, next)
  } catch {
    // storage can be blocked; the choice then lasts until reload
  }
  current = next
  apply()
  listeners.forEach((listener) => listener())
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

export function useColorMode() {
  const mode = useSyncExternalStore(subscribe, () => current)
  return {
    mode,
    label: colorModeLabel[mode],
    setMode: setColorMode,
    cycleMode: () => setColorMode(ORDER[(ORDER.indexOf(mode) + 1) % ORDER.length]),
  }
}
