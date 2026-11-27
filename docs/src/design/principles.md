# Principles

Lullaby is a sign-in product that other companies put their name on. Its pages have to look like the operator's, read
clearly for every visitor, and stay safe whatever the brand. These principles decide the cases the other pages don't.

## Rules

- Lullaby owns structure, behaviour and safety; the operator owns the look, within the [branding
  contract](./branding.md).
- One visual language on every surface: the same tokens, type scale, corner model and components. A surface's
  differences are written down in [Surfaces](./surfaces.md), nowhere else.
- Derive, don't hand-set. An operator gives a few inputs; the server derives every colour from them and stores the
  result, so a page and an email show the same colours.
- One component per job: one error display, one confirmation, one skeleton family, one card, one segmented control.
- Every value comes from a token. A raw size, colour, radius or shadow in a component is a bug.
- A brand can't break contrast, hide security text or rearrange parts.
- The console is neutral: it wears Lullaby's own look, and shows the operator's brand only as their logo and in the
  branding preview.
- Rules are enforced: a check fails the build where a script can tell, and screenshots cover the main states.
- Accessible by default: WCAG 2.2 AA on every surface ([Accessibility](./accessibility.md)).

## Two registers

One React app serves two kinds of page, and they behave differently.

**Trust: the hosted pages** (sign-in and sign-up, codes, password, two-step, consent, device sign-in, recovery,
invitations, link and status pages). A visitor is deciding whether to hand over a credential.

- One card, one step, one primary action, full width. Never a second card.
- Plain words that say what to do next.
- The brand's look, Lullaby's structure: the [parts](./branding.md#part-names) are fixed.
- Security text (the domain, a lockout, what an app may do) is always shown.
- No mascot, no illustration, no decorative motion, no country- or industry-specific copy.

**Tool: the account center and the console.** A person is getting work done.

- Rows over cards; short-noun section titles; explanations in the section's footnote.
- Dense but calm: tables on raised cards, filters above, a pager below.
- A blocking state is an `error` notice with the way out, never a muted caption.
- Lullaby's own colours, always.

## The soft look

The soft look is Lullaby's identity, kept on purpose:

- **Canvas, trays and cards.** A flat page; recessed trays (`Tray`) hold raised cards (`Card`); cards are separated by
  tone and shadow, not borders. Dark mode has no outlines on raised cards: height is a lighter surface.
- **Pills for actions.** Buttons, segmented controls and tags are pills at the default corners.
- **Quiet colour.** The accent marks the selection, the one primary action and links. Everything else is grey.
- **Manrope** at 15px for body text, 600 for titles.
- **No gradients.** Surfaces are flat colours: the page behind the hosted card is its background colour, the split
  layout's panel without an image is the solid brand colour, and a full-bleed image sits under a flat scrim.

![A pale brand on the hosted card: the label on the button turns dark](./images/brand-pale-1280-light.png)
