// Class merging that knows Lullaby's own utilities (scripts/gen-tokens.mjs, which check:design compares with these
// lists): without it, tailwind-merge reads `text-caption` as a text colour and `shadow-raised` as a shadow colour,
// and drops them beside a real colour class.
import { extendTailwindMerge } from 'tailwind-merge'
import { createTV } from 'tailwind-variants'

export const TYPE_STEPS = ['caption', 'label', 'body-sm', 'body', 'input', 'title-sm', 'title', 'heading', 'display']
export const RADIUS_STEPS = ['1', '2', '3', '4', '5', '6', 'mark', 'control']
export const ELEVATIONS = ['raised', 'popover', 'dialog', 'inset', 'action']

export const twMergeConfig = {
  extend: {
    classGroups: {
      'font-size': [{ text: TYPE_STEPS }],
      rounded: [{ rounded: RADIUS_STEPS }],
      shadow: [{ shadow: ELEVATIONS }],
    },
  },
}

export const twMerge = extendTailwindMerge(twMergeConfig)

/** tailwind-variants with the same merging (the vendored PanelUI parts use it). */
export const tv = createTV({ twMergeConfig })
