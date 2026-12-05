import type { ThemeRegistration } from 'shiki'

/**
 * Code in the night's colours: the moon's gold for keywords, the sky's lavender for strings, cream for names. Used by
 * the landing page's listing (components/landing/code.tsx) and the docs' dark theme (source.config.ts).
 */
export const lullabyNight: ThemeRegistration = {
  name: 'lullaby-night',
  type: 'dark',
  colors: { 'editor.background': '#00000000', 'editor.foreground': '#dfe3f7' },
  tokenColors: [
    { settings: { foreground: '#dfe3f7' } },
    { scope: ['comment', 'punctuation.definition.comment'], settings: { foreground: '#7d87bb', fontStyle: 'italic' } },
    {
      scope: ['keyword', 'storage', 'storage.type', 'storage.modifier', 'keyword.control', 'keyword.operator.new'],
      settings: { foreground: '#efcf92' },
    },
    { scope: ['string', 'punctuation.definition.string'], settings: { foreground: '#a9bbff' } },
    { scope: ['constant.numeric', 'constant.language', 'constant.other'], settings: { foreground: '#f2b98c' } },
    {
      scope: ['entity.name.function', 'support.function', 'meta.function-call entity.name.function'],
      settings: { foreground: '#fbf3e0' },
    },
    {
      scope: ['variable.other.property', 'meta.object-literal.key', 'support.type.property-name', 'keyword.key', 'variable.other.key'],
      settings: { foreground: '#c9d2f8' },
    },
    { scope: ['entity.name.section', 'entity.name.table', 'support.type.property-name.table'], settings: { foreground: '#efcf92' } },
    { scope: ['entity.name.type', 'support.class', 'entity.name.namespace', 'variable.other.object'], settings: { foreground: '#f4dcae' } },
    { scope: ['keyword.operator', 'punctuation', 'meta.brace'], settings: { foreground: '#9aa5dc' } },
  ],
}

/**
 * The same scopes for paper: ink for names, a darkened gold for keywords, the docs' blue for strings. Every
 * foreground passes 4.5:1 on the light code ground #f6f3ea (comments 4.61, keywords 5.33, strings 6.95, numbers 5.43,
 * properties 8.78, types 7.24, punctuation 5.52, names and plain text 16.42).
 */
export const lullabyDay: ThemeRegistration = {
  name: 'lullaby-day',
  type: 'light',
  colors: { 'editor.background': '#f6f3ea', 'editor.foreground': '#0d1330' },
  tokenColors: [
    { settings: { foreground: '#0d1330' } },
    { scope: ['comment', 'punctuation.definition.comment'], settings: { foreground: '#676d86', fontStyle: 'italic' } },
    {
      scope: ['keyword', 'storage', 'storage.type', 'storage.modifier', 'keyword.control', 'keyword.operator.new'],
      settings: { foreground: '#8a5a12' },
    },
    { scope: ['string', 'punctuation.definition.string'], settings: { foreground: '#2b3fd0' } },
    { scope: ['constant.numeric', 'constant.language', 'constant.other'], settings: { foreground: '#a8431b' } },
    {
      scope: ['entity.name.function', 'support.function', 'meta.function-call entity.name.function'],
      settings: { foreground: '#0d1330' },
    },
    {
      scope: ['variable.other.property', 'meta.object-literal.key', 'support.type.property-name', 'keyword.key', 'variable.other.key'],
      settings: { foreground: '#33407a' },
    },
    { scope: ['entity.name.section', 'entity.name.table', 'support.type.property-name.table'], settings: { foreground: '#8a5a12' } },
    { scope: ['entity.name.type', 'support.class', 'entity.name.namespace', 'variable.other.object'], settings: { foreground: '#6b4a12' } },
    { scope: ['keyword.operator', 'punctuation', 'meta.brace'], settings: { foreground: '#5b6178' } },
  ],
}
