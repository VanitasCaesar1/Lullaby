import { useEffect, useState } from 'react'
import { loadPublicSignInExperience, type PublicSignInExperience } from '@/lib/api-helpers'

/** The name the pages use until the server says otherwise (the server's own default is the same). */
export const DEFAULT_PRODUCT_NAME = 'Lullaby'

/** The product name in a public sign-in experience answer, or the default when it is missing or blank. */
export function productNameOf(exp: Pick<PublicSignInExperience, 'product_name'> | null | undefined): string {
  const name = typeof exp?.product_name === 'string' ? exp.product_name.trim() : ''
  return name || DEFAULT_PRODUCT_NAME
}

let known: string | null = null

/** The product name from GET /sign-in-experience (`[branding] product_name`), read once per page load. */
export async function loadProductName(): Promise<string> {
  if (known) return known
  const name = productNameOf(await loadPublicSignInExperience())
  known = name
  return name
}

/** What the service calls itself. The default until the server answers, then the configured name. */
export function useProductName(): string {
  const [name, setName] = useState(() => known ?? DEFAULT_PRODUCT_NAME)
  useEffect(() => {
    let live = true
    void loadProductName().then((n) => live && setName(n))
    return () => {
      live = false
    }
  }, [])
  return name
}
