import { moonSvg } from '@/components/sky/art'

export const dynamic = 'force-static'

/** The landing page's moon: one cached image instead of a thousand halftone dots in the page. */
export function GET() {
  return new Response(moonSvg({ halo: false }), {
    headers: { 'Content-Type': 'image/svg+xml; charset=utf-8' },
  })
}
