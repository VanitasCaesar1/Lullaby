# Languages

Every hosted page (sign-in and sign-up, codes, password, two-step, password reset, account recovery, consent,
device sign-in, the signed-in and signed-out pages, sign-in links, email verification, single sign-on, invitations,
the organization setup portal and the frame's footer) and the emails a sign-in sends (the email code, the sign-in link, the sign-up link) come in
**English and Hindi (हिन्दी)**. The account pages and the admin console are English for now.

## Which language a page uses

The first of these that names a language Lullaby has:

1. `ui_locales` (OpenID Connect): space-separated tags, best first, on `/authorize` (forwarded to the hosted page) or
   on the page's address. A tag matches by its primary language (`hi-IN` is Hindi); any other language gets English.
2. The language the person picked with the picker at the foot of the page (kept in their browser).
3. The browser's `Accept-Language`.
4. The deployment's default, `[branding] default_locale` (`DEFAULT_LOCALE`): `en` or `hi`. Default `en`. Boot
   refuses any other value.

The server works out the language before the page loads (so nothing flashes), and the page sends it as
`Accept-Language` on every request, so an email code or link asked for from a Hindi page is written in Hindi. Other
emails (security notices, invitations, account emails) are English.

## Your own words

The words you change in the console (**Branding**, then **Words**) are kept per language: pick the language at the top
of the section, then change what you want; an empty field shows Lullaby's own text in that language (shown as the
placeholder). A page uses only the words of its own language, so an English change never appears on a Hindi page.
The API stores them the same way: `PUT /admin/branding` with `"texts": {"en": {...}, "hi": {...}}`.
Email subject and opening-line overrides apply to English emails.

## For developers

The catalogues are `web/src/i18n/{en,hi}.ts`, keyed by the same keys as the console's words. Every string on a
hosted page goes through `brandText(brand, key, english)`, `tr(key, english)` or, for a sentence with markup inside,
`trNodes(key, english, nodes)` (`web/src/lib/i18n.ts`). A test (`web/src/lib/i18n.test.ts`) fails when a key used in
the code is missing from a catalogue, when the English differs from `en.ts`, when one key has two wordings, when a
catalogue holds a key no page uses, or when a translation's placeholders (`{app}`, `{name}`) differ from the English.
`npm run check:design` (rule `copy`) fails on words a hosted page shows without going through the catalogues; a line
that must keep its words can carry `design-allow: copy (why)`. To add a language, add a catalogue, list it
in `LOCALES` and in `lullaby_common::i18n::SUPPORTED`, and add its email words in `lullaby_common::email_i18n`.
