# Content and voice

Lullaby speaks plainly, in short sentences that say what happened and what to do next. Hosted pages speak the
visitor's language (English or Hindi); the console and the account center are English.

## Rules

- Sign in, sign out, sign up: never "login" or "log in".
- Errors say "Couldn't [do the thing]." and then what to do.
- Confirmations name the thing and the consequence.
- Buttons are verbs in sentence case. No "OK", no "Please".
- Headings, labels and buttons are in sentence case.
- Contractions: "Don't", "Couldn't", "can't", not "Do not".
- Ellipses are "…", never three dots.
- One wording per message, kept in the catalogues; the same message never has two wordings.
- Every word on a hosted page comes from the catalogues (`web/src/i18n/en.ts` and `hi.ts`).
- Nothing names a company, product, country or provider that a deployment doesn't choose itself.

## Glossary

| Use | Not |
|---|---|
| sign in, sign out, sign up | login, log in, log out |
| account | |
| passkey | |
| authenticator app | |
| email code | |
| organization | organisation (US spelling in the interface) |
| app | client, outside developer settings and the API |

## Message shapes

| Kind | Shape | Example |
|---|---|---|
| Error | "Couldn't …" then what to do | "Couldn't reach the server. Check your connection and try again." |
| Field validation | What to do | "Enter a valid email address" |
| A blocked state | What is wrong, then who can fix it | "No account found. Contact your administrator." |
| Confirmation title | The action and the thing | "Delete asha.v0@example.com?" |
| Confirmation body | What happens and what it costs | "This permanently deletes the account." |
| Button | A verb, sentence case | "Continue", "Delete user", "Add webhook" |
| Busy label | The verb in progress, with "…" | "Signing in…" |
| Empty state | What this place holds, and the action | "No webhooks configured" |

## Catalogues

The hosted pages draw every visible word from the catalogues, keyed by the same keys as the console's **Words**:

- `web/src/i18n/en.ts` and `web/src/i18n/hi.ts` hold the words.
- In the code, a string goes through `tr(key, english)`, `brandText(brand, key, english)` (words a brand may change)
  or `trNodes(key, english, nodes)` (a sentence with markup inside), from `web/src/lib/i18n.ts`.
- Placeholders are `{product}` (the product name), `{app}` (the app's name) and named values like `{s}`.
- `web/src/lib/i18n.test.ts` fails when a key used in the code is missing from a catalogue, when the English differs
  from `en.ts`, when one key has two wordings, when a catalogue holds a key no page uses, or when a translation's
  placeholders differ from the English.
- `npm run check:design` (rule `copy`) fails on words a hosted page shows without the catalogues. Names and protocols
  (Lullaby, SAML, OpenID Connect, SSO, sign-in provider names) and samples (an address, a domain) are allowed as they
  are. A line that must keep its words can carry `design-allow: copy (why)`.

An operator's own words are kept per language and replace the catalogue's on pages in that language only. Emails: the
email code, the sign-in link and the sign-up link are translated; other emails are English. See
[Languages](../advanced/languages.md).

## Writing for the hosted pages

- Say what to do next, in the visitor's terms, not the protocol's.
- The app's display name, never its client id.
- No mascot, no jokes, no marketing.
- No country- or industry-specific copy: examples are placeholders (`+1 415 555 0123`, `name@example.com`).
