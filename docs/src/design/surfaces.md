# Surfaces

Lullaby has four surfaces. They share one set of tokens and components; what differs is how much of an operator's
brand each one wears. The server decides by path (`page_kind` in `crates/api/src/brand_page.rs`): `/dashboard…` is the
console, `/account…` is the account center, every other page is hosted.

## Rules

- Only the hosted pages wear an operator's brand. The brand's variables go on the sign-in frame (`.sf`), never on
  `:root`.
- The console and the account center always wear Lullaby's own tokens. In the console, the operator's brand appears
  only as their wordmark or icon in the sidebar and in the branding preview.
- Custom CSS loads on the hosted pages only, so a broken stylesheet can't lock an administrator out.
- The operator's font applies to the hosted pages and emails, never the console or the account center.
- Hosted pages and the sign-in emails are translated (English and Hindi); the console and the account center are
  English.
- Emails use the deployment's brand through an email-safe subset ([Emails](./emails.md)).

## What each surface may change

| | Hosted pages | Account center | Console | Emails |
|---|---|---|---|---|
| Paths | everything else: sign-in, sign-up, codes, consent (`/authorize/consent`), device, recovery, invitations, `/signed-out` | `/account…` | `/dashboard…` | (sent) |
| Brand used | the page's: organization over app over deployment | the deployment's name and icon in the tab | the deployment's name, wordmark and icon | the deployment's |
| Accent and grey scales | yes | no | no | accent steps 9 and 11 only |
| Page colours | yes | no | no | no |
| Logo | yes (light and dark) | no | in the sidebar | yes |
| Font | yes | no | no | yes, with system fallbacks |
| Corners, density, elevation, motion, button style, layout | yes | no | no | corners only, capped at 12px |
| Light or dark forced by the brand | yes (`color_scheme`) | no: the person's choice | no: the person's choice | no: the reader's mail client |
| Words | yes, per language | no | no | subject, opening line, footer (English) |
| Custom CSS | yes | no | no | no |

The tab title on every surface carries the brand's display name (`Sign in · Acme`, `Admin console · Acme`); the
console and the account center use the deployment's.

## Hosted pages

Every hosted page sits in the sign-in frame (`SignInFrame.tsx`): the brand's logo (else its icon or Lullaby's mark and
the name) above one card, the brand's `login_message` between them, and the help, privacy and terms links, the
language picker and, when the operator turns it on, "Powered by Lullaby" below. The layout is `centered`, `split` (a
panel beside the card on a frame 900px wide or more) or `full_bleed` (an image behind the whole page). Consent and
device pages use the wider card (`size="wide"`, 30rem against 26.5rem).

The frame is a size container: its layout and phone spacing follow the frame's own width, so the console's preview at
390 or 1280 pixels is what a visitor sees.

No page is rendered by the server any more. The consent page and the signed-out page redirect into the React frame
(`/authorize/consent`, `/signed-out`), so they share the card, the tokens and the translations.

## Account center

The pages a signed-in person uses for their profile, security, devices and organizations. They wear Lullaby's tokens
in the person's own light or dark choice, one column 880px wide, in the same shell as the console.

## Console

The admin console wears Lullaby's tokens whatever the deployment's brand, so an operator can always tell Lullaby's
controls from a preview of their brand, and a pale or loud brand colour can't make dense tables hard to read.

- The sidebar shows the deployment's wordmark (`logo_url`, with `logo_dark_url` in dark mode) when it has one, else its
  icon (else Lullaby's mark) and the product name.
- The **Branding** page renders the real sign-in frame with the brand being edited, at phone or desktop width, light or
  dark. It is the only place the console shows the brand's colours.

![The console in Lullaby's own colours](./images/console-list-1280-light.png)
