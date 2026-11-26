import type { PublicSignInExperience } from '@/lib/api-helpers'
import { DEFAULT_PRODUCT_NAME, loadBrand, useDeploymentBrand } from '@/lib/branding'

export { DEFAULT_PRODUCT_NAME }

/** The product name in a public sign-in experience answer, or the default when it is missing or blank. */
export function productNameOf(exp: Pick<PublicSignInExperience, 'product_name'> | null | undefined): string {
  const name = typeof exp?.product_name === 'string' ? exp.product_name.trim() : ''
  return name || DEFAULT_PRODUCT_NAME
}

/** The deployment's product name (the console's branding, else `[branding] product_name`). */
export async function loadProductName(): Promise<string> {
  return (await loadBrand(''))?.productName ?? DEFAULT_PRODUCT_NAME
}

/** What the service calls itself: from the page the server sent, else read once; the default until then. */
export function useProductName(): string {
  return useDeploymentBrand().productName
}
