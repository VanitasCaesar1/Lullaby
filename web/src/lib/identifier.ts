/**
 * What the sign-in steps and flows both read from an identifier: whether it is an address, and where "Forgot password?"
 * goes. Here and not in `flows/` so the step components do not import the flow chunk (it imports them).
 */

/** An address (not a phone number): what the identifier's `@` says, as the sign-in page always read it. */
export const isEmailId = (id: string): boolean => id.trim().includes('@') && !id.trim().startsWith('+')

/** The identifier of a flow's context, trimmed. */
export const identifierOf = (ctx: { identifier?: string }): string => (ctx.identifier ?? '').trim()

/** Where "Forgot password?" goes for this identifier. */
export function forgotPasswordHref(identifier: string): string {
  const id = identifier.trim()
  return isEmailId(id) ? `/password/reset?email=${encodeURIComponent(id)}` : `/reset-password?phone=${encodeURIComponent(id)}`
}
