import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Building2 } from 'lucide-react'
import { ensureFontFace, SignInFrame } from '@/components/auth/SignInFrame'
import { Button } from '@/components/shadcn/button'
import { InputGroup, InputGroupInput } from '@/components/shadcn/input-group'
import { SoftField } from '@/components/soft/soft-kit'
import { OtherWays, StepHeader } from '@/pages/auth/signin-parts'
import { brandText, type Brand } from '@/lib/branding'
import { cn } from '@/lib/utils'

export type PreviewWidth = 'desktop' | 'phone'

const SIZE: Record<PreviewWidth, { width: number; height: number }> = {
  desktop: { width: 1280, height: 800 },
  phone: { width: 390, height: 780 },
}

/**
 * The sign-in page as a visitor would see it with `brand`, at a real desktop or phone width scaled to fit, in light or
 * dark whatever the console's own theme is. It is the real frame (components/auth/SignInFrame.tsx) with the first step
 * of sign-in inside, so the layout, corners, buttons, font and words are exactly those of the live page. Custom CSS is
 * not applied here (it would restyle the console too); the live page shows it after publishing.
 */
export function BrandPreview({ brand, dark, width }: { brand: Brand; dark: boolean; width: PreviewWidth }) {
  const outer = useRef<HTMLDivElement>(null)
  const [scale, setScale] = useState(0.5)
  const size = SIZE[width]

  useLayoutEffect(() => {
    const el = outer.current
    if (!el) return
    const fit = () => setScale(Math.min(1, el.clientWidth / size.width))
    fit()
    const ro = new ResizeObserver(fit)
    ro.observe(el)
    return () => ro.disconnect()
  }, [size.width])

  useEffect(() => {
    if (brand.font === 'custom' && brand.customFontUrl) ensureFontFace(brand.customFontUrl)
  }, [brand.font, brand.customFontUrl])

  const t = (key: string, fallback: string) => brandText(brand, key, fallback)
  return (
    <div
      ref={outer}
      className="relative w-full overflow-hidden rounded-[20px] shadow-[var(--shadow-raised)] [corner-shape:squircle]"
      style={{ height: size.height * scale }}
      role="img"
      aria-label={`Preview of the sign-in page, ${dark ? 'dark' : 'light'}, ${width === 'phone' ? 'phone' : 'desktop'} width`}
    >
      <div
        className={cn('absolute left-0 top-0 origin-top-left', dark ? 'dark' : 'light')}
        style={{ width: size.width, height: size.height, transform: `scale(${scale})` }}
        inert
      >
        <SignInFrame brand={brand} preview>
          <StepHeader title={t('sign_in.title', 'Sign in')}>{t('sign_in.subtitle', '') || null}</StepHeader>
          <div className="flex flex-col gap-5">
            <SoftField label="Email address" htmlFor="preview-identifier">
              <InputGroup>
                <InputGroupInput id="preview-identifier" placeholder="you@example.com" readOnly tabIndex={-1} />
              </InputGroup>
            </SoftField>
            <Button type="button" className="w-full" tabIndex={-1}>{t('sign_in.submit', 'Continue')}</Button>
          </div>
          <OtherWays>
            <Button type="button" variant="outline" className="w-full" tabIndex={-1}>
              <Building2 aria-hidden /> Sign in with SSO
            </Button>
            <p className="m-0 pt-2 text-center text-[14px] text-[var(--soft-ink-2)]">
              No account yet?{' '}
              <span className="font-semibold text-[var(--primary-text)]">{t('sign_in.create_account', 'Create account')}</span>
            </p>
          </OtherWays>
        </SignInFrame>
      </div>
    </div>
  )
}
