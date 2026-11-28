# Emails

Emails use Lullaby's email layout and an email-safe part of the deployment's resolved brand: its accent, logo, font
and corners. The layout is in `crates/common/src/email.rs`; the brand's part is `EmailLook::from_scales`.

## Rules

- Solid `#rrggbb` values only, inline on every element: mail clients don't read CSS variables.
- The button is accent step 9 with its chosen label; links are accent step 11. Both come from the brand's stored
  scales, so an email and a page show the same colours.
- The brand's page colours and background image aren't used. Every email keeps Lullaby's neutral page and white card.
- Corners are radius step 3 times the brand's corner factor, at most 12px.
- One layout: a 600px column, the logo (or the product name), one card, a footer at 4.5:1.
- Button labels are verbs in sentence case.
- Every email has a plain-text part carrying the same code and links.
- Dark mode is a `prefers-color-scheme` block, repeated for the webmail clients that mark dark mode with
  `[data-ogsc]` and `[data-ogsb]` attributes.

## The layout

| Part | Light | Dark |
|---|---|---|
| Page | `#f8f6f1` | `#070b24` |
| Card: a 1px hairline, 32px padding, 16px text at 1.6 | `#ffffff`, hairline `#ebe7dd`, ink `#0c1240` | `#10163a`, `#1b2250`, `#f4eedf` |
| Button: a filled table cell and its link, 12px by 24px padding, 16px 600 | accent 9 with its label | dark accent 9 with its label |
| Links, underlined | accent 11 | dark accent 11 |
| Code: monospace 28px 700, 6px letter spacing, on the page colour with a hairline | ink | cream |
| Footer: 13px at 1.5 | `#4a5075` | `#aab0d6` |

Above the card: the brand's logo (at most 40px high and 200px wide), else the product name at 20px. Under it, the
footer: "This email was sent by {product}", or the operator's own words. Those ten neutrals and the brand's six colours
are the only colours an email carries; a test checks it.

## The brand's part

| From the brand | In the email |
|---|---|
| Accent step 9 and its label, light and dark | The button |
| Accent step 11, light and dark | Links |
| The font stack | Every text, with system fallbacks added; only names of letters, digits, spaces, `-` and `_` survive |
| `corners` | `round(12 × factor)` px, at most 12: square 4, subtle 7, rounded 12, pill 12 |
| The logo | An absolute address: an `https://` logo as it is, an uploaded one under `[email] base_url` |
| The words | `email.<kind>.subject`, `email.<kind>.intro` and `email.footer` (English emails) |

Emails use the deployment's brand, not an app's or an organization's. A colour that can't be read is replaced, not
sent: a label under 4.5:1 on its button becomes the label that reads, and a link under 4.5:1 on the card or the page
becomes the ink.

## Languages

The email code, the sign-in link and the sign-up link are sent in the language of the page that asked for them
(English or Hindi); other emails are English. A translated email's body and footer come from its catalogue
(`crates/common/src/email_i18n.rs`), and its `lang` attribute names the language.
