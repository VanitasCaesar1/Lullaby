import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { ImageResponse } from 'next/og'

// Social preview images, drawn with next/og at build time: the mark and name, then a title and its description,
// cream and pale blue on the mark's night sky.

export const ogSize = { width: 1200, height: 630 }

export interface OgContent {
  title: string
  description?: string
}

export async function renderOgImage(content: OgContent) {
  const [fonts, mark] = await Promise.all([loadFonts(), loadMark()])
  return new ImageResponse(
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        width: '100%',
        height: '100%',
        padding: '64px 72px',
        background: 'linear-gradient(180deg, #070b24 0%, #0f1647 62%, #1b2c9e 100%)',
        color: '#fbf3e0',
        fontFamily: 'Manrope',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 20 }}>
        <img src={mark} width={64} height={64} alt="" />
        <div style={{ display: 'flex', fontSize: 36, fontWeight: 600, letterSpacing: -0.5 }}>Lullaby</div>
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 20, maxWidth: 980 }}>
        <div style={{ display: 'block', fontSize: 66, fontWeight: 600, lineHeight: 1.06, letterSpacing: -1.8, lineClamp: 3 }}>
          {content.title}
        </div>
        {content.description && (
          <div style={{ display: 'block', fontSize: 28, lineHeight: 1.4, color: '#b6c4fd', lineClamp: 3 }}>
            {content.description}
          </div>
        )}
      </div>
    </div>,
    { ...ogSize, fonts },
  )
}

async function loadMark() {
  const data = await readFile(join(process.cwd(), 'app/icon.svg'))
  return `data:image/svg+xml;base64,${data.toString('base64')}`
}

type Font = NonNullable<NonNullable<ConstructorParameters<typeof ImageResponse>[1]>['fonts']>[number]

let fontsPromise: Promise<Font[]> | undefined

/** Manrope as WOFF from @fontsource/manrope: Satori reads TTF and WOFF, not WOFF2, and the build needs no network. */
function loadFonts() {
  fontsPromise ??= Promise.all(
    ([400, 600] as const).map(async (weight) => ({
      name: 'Manrope',
      weight,
      style: 'normal' as const,
      data: await readFile(join(process.cwd(), `node_modules/@fontsource/manrope/files/manrope-latin-${weight}-normal.woff`)),
    })),
  )
  return fontsPromise
}
