import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { ImageResponse } from 'next/og'
import { eyes, figureViewBox, sleeper } from '@/components/logo'
import { night } from '@/components/sky/art'
import { renderNightPng } from '@/components/sky/render'

// Social preview images, drawn at build time: a still of the landing page's night sky (the shader, run on the CPU by
// components/sky/render.ts) with the mark, a title in cream and a line in the sky's lavender.

export const ogSize = { width: 1200, height: 630 }

export interface OgContent {
  title: string
  description?: string
  /** A part of the title to set in the moon's gold. */
  highlight?: string
  /** A docs page's sidebar group, set after the wordmark as "Docs / Getting started". Omitted for the docs' first page. */
  section?: string
}

const scenes = new Map<string, string>()

/**
 * The background, as a data URL: a big moon and the loose clouds for the home page, a small high moon for the docs.
 * y runs up. Both keep the stars off the text block, as the page does, and the cloud sea low enough that the words
 * end clear above its first dots.
 */
function scene(kind: 'home' | 'docs') {
  let url = scenes.get(kind)
  if (url === undefined) {
    const home = kind === 'home'
    const png = renderNightPng({
      ...ogSize,
      moon: home ? [930, 400, 132] : [1000, 400, 104],
      sea: home ? homeSea : docsSea,
      floor: [0.043, 0.063, 0.208],
      time: 42,
      band: home,
      calm: home ? [60, 100, 720, 580] : [60, 120, 900, 580],
    })
    url = `data:image/png;base64,${png.toString('base64')}`
    scenes.set(kind, url)
  }
  return url
}

const homeSea = 0
const docsSea = 110

/** "a / b" with the slashes at half strength. */
function Breadcrumb({ section }: { section?: string }) {
  const slash = <div style={{ display: 'flex', margin: '0 12px', color: 'rgba(185, 195, 239, 0.5)' }}>/</div>
  return (
    <div style={{ display: 'flex', marginLeft: 28, fontSize: 24, lineHeight: 1, color: night.mist }}>
      <div style={{ display: 'flex' }}>Docs</div>
      {section && (
        <>
          {slash}
          <div style={{ display: 'flex' }}>{section}</div>
        </>
      )}
    </div>
  )
}

export async function renderOgImage(content: OgContent) {
  const fonts = await loadFonts()
  const home = content.highlight !== undefined
  const short = content.title.length < 22
  const [before = '', after = ''] = home ? content.title.split(content.highlight as string) : [content.title]
  return new ImageResponse(
    <div
      style={{
        display: 'flex',
        position: 'relative',
        width: '100%',
        height: '100%',
        color: night.cream,
        fontFamily: 'Instrument Sans',
        background: night.ink,
      }}
    >
      <img src={scene(home ? 'home' : 'docs')} width={ogSize.width} height={ogSize.height} alt="" style={{ position: 'absolute', inset: 0 }} />
      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          position: 'absolute',
          left: 72,
          top: 64,
          width: home ? 640 : 820,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'flex-end' }}>
          <img src={figure} width={29} height={44} alt="" style={{ marginBottom: figureLift }} />
          <div style={{ display: 'flex', marginLeft: 14, fontFamily: 'Fraunces', fontSize: 40, fontWeight: 500, lineHeight: 1, letterSpacing: -0.8 }}>Lullaby</div>
          {!home && <Breadcrumb section={content.section} />}
        </div>
        {home ? (
          <div style={{ display: 'flex', flexDirection: 'column', marginTop: 60, fontFamily: 'Fraunces', fontSize: 128, fontWeight: 500, lineHeight: 0.9, letterSpacing: -4.2 }}>
            <div style={{ display: 'flex' }}>{before.trim()}</div>
            <div style={{ display: 'flex', fontStyle: 'italic', color: night.moonWarm, letterSpacing: -3.2 }}>
              {content.highlight}
              {after}
            </div>
          </div>
        ) : (
          <div style={{ display: 'block', marginTop: short ? 120 : 96, fontFamily: 'Fraunces', fontSize: short ? 84 : 76, fontWeight: 500, lineHeight: 1.04, letterSpacing: short ? -2 : -1.8, lineClamp: 2 }}>
            {content.title}
          </div>
        )}
        {content.description && (
          <div style={{ display: 'block', width: home ? 580 : 760, marginTop: home ? 28 : 24, fontSize: 30, lineHeight: 1.4, color: home ? '#dfe3f7' : night.mist, lineClamp: 2 }}>
            {plain(content.description)}
          </div>
        )}
      </div>
    </div>,
    { ...ogSize, fonts },
  )
}

/** A description without its Markdown code ticks. */
const plain = (text: string) => text.replaceAll('`', '')

/** How far the sleeper's base is lifted so that it stands on the name's baseline rather than its line box. */
const figureLift = 6

/** The sleeper alone, cream on the night, as the page's wordmark draws it. */
const figure = `data:image/svg+xml;base64,${Buffer.from(
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${figureViewBox}"><defs><linearGradient id="b" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fffdf7"/><stop offset="1" stop-color="#efcf92"/></linearGradient></defs><path d="${sleeper}" transform="translate(-61 -46) scale(1.12)" fill="url(#b)"/><g stroke="#070b24" stroke-width="46" stroke-linecap="round" fill="none">${eyes.map((d) => `<path d="${d}"/>`).join('')}</g></svg>`,
).toString('base64')}`

type Font = NonNullable<NonNullable<ConstructorParameters<typeof ImageResponse>[1]>['fonts']>[number]

let fontsPromise: Promise<Font[]> | undefined

/**
 * The page's faces as static WOFF, since Satori reads neither variable fonts nor WOFF2 and the build needs no
 * network: Fraunces soft from site/assets/fonts (scripts/cut-og-fonts.py) and Instrument Sans from @fontsource.
 */
function loadFonts() {
  const file = (path: string) => readFile(join(process.cwd(), path))
  fontsPromise ??= Promise.all([
    file('assets/fonts/fraunces-soft-500.woff').then((data) => ({ name: 'Fraunces', weight: 500, style: 'normal', data }) as Font),
    file('assets/fonts/fraunces-soft-italic-420.woff').then((data) => ({ name: 'Fraunces', weight: 500, style: 'italic', data }) as Font),
    ...([400, 500] as const).map((weight) =>
      file(`node_modules/@fontsource/instrument-sans/files/instrument-sans-latin-${weight}-normal.woff`).then(
        (data) => ({ name: 'Instrument Sans', weight, style: 'normal', data }) as Font,
      ),
    ),
  ])
  return fontsPromise
}
