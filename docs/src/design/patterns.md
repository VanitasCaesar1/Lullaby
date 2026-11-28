# Patterns

How the components combine for the jobs that come up on every surface. The screenshots are the visual run's
baselines ([Governance](./governance.md#screenshots)).

## Rules

- A hosted step is one card: `CardHeader`, one form, one full-width primary button, then the quieter ways out.
- Field errors sit under their field and are linked to it; an error about the whole step or action is an
  `ErrorMessage` block above the primary button.
- A region whose layout is known loads with a skeleton; an action in progress shows on its own button.
- An empty list says what it holds and offers the action that fills it, once.
- A destructive or wide action is confirmed in a `ConfirmDialog` that names the thing and the consequence, with the
  verb on the button. Actions the server guards ask for a step-up proof in the same dialog.
- Tables sit on a raised card with a pager under them; numbers in them use tabular figures.
- Every console and account page starts with `SoftPageHeader` inside `SoftPage`.

## Sign-in steps

The universal sign-in page (`web/src/pages/UniversalLogin.tsx`) shows one step at a time in the hosted card:

| Step | Asks for |
|---|---|
| `identify` | The phone number, the email address or either (the deployment decides), with passkeys offered by autofill |
| `otp` | The code sent by SMS or email |
| `password` | The password |
| `passkey` | The passkey prompt |
| `sso`, `sso-choice`, `ldap` | Single sign-on: hand-over, a choice between connections, directory credentials |
| `mfa-totp`, `mfa-backup`, `enroll_mfa` | The second step, a backup code, or setting up a second step |
| `register`, `name`, `terms`, `change-password` | A new account's details and name, accepting terms, a required new password |

Each step has the same shape:

1. `CardHeader`: the heading ("Sign in") and one line ("to continue to Notes"). A back button above it returns to the
   previous step.
2. The fields, in `SoftField`. The identifier offers a one-tap fix for a likely typo ("Did you mean …?") and changes
   nothing without it.
3. An `ErrorMessage` block, then security notices (a lockout with its countdown) in the `security` part.
4. The primary button, full width. While its request runs it shows a spinner and a busy label ("Signing in…").
5. The other ways in under a divider (`divider` and `alt-methods`), a quiet text link for the second action, and the
   app's terms and privacy line (`legal`).

The code field is one numeric input with `autocomplete="one-time-code"`: autofill and paste fill the whole code. Steps
that can start a request the server gates (`identify`, `otp`, `password`, `register`, `change-password`) carry the
captcha when the deployment has one.

![Signing in: the identifier step](./images/signin-identify-1280-light.png)

![The code step at phone width, dark](./images/signin-code-390-dark.png)

## Forms and validation

- One `SoftField` per control: the label, the control, then help or the error. The error replaces the help, marks the
  control `aria-invalid` and is linked by `aria-describedby`.
- Validation messages say what to do: "Enter a valid email address", "Use at most 100 characters".
- An error from the server about the whole form is an `ErrorMessage` block, announced (`role="alert"`) because it
  appears after an action.
- In a dialog, use `FormDialog`: title, fields, one error line, Cancel and the submit button (`loading` while it runs).
- Inputs are 16px (`text-input`), so phones don't zoom into them.

## Loading

| What is loading | Show |
|---|---|
| A list or a table | `ListSkeleton`, rows the height of the real ones |
| A card | `CardSkeleton` |
| A known shape | `Skeleton` bars at the real sizes, so nothing jumps when content arrives |
| An action someone started | `Button loading`: spinner, same label, disabled |
| A hosted step's submit | The full-width button's spinner and busy label |

![A loading list](./images/console-skeleton-1280-light.png)

## Empty states

`EmptyState`: a title, one line of what this place holds, and the action that fills it ("No webhooks configured", "Add
an endpoint to be told when users sign up, fail to sign in or are suspended.", **Add webhook**). Never repeat a control
the page already shows above it. Inside a list, a card or a field, use `compact`.

![An empty list](./images/console-empty-1280-light.png)

## Destructive actions and step-up

- **Confirm** actions that are wide or can't be undone: deleting a user, revoking keys, removing a connection. The
  title names the thing ("Delete asha.v0@example.com?"), the body says what happens and who it affects, and the confirm
  button carries the verb ("Delete user") in the danger tone. Cancel comes first.
- **Step-up**: actions the server guards (a purpose in `StepUpPurpose`) ask the person to prove it is them in the same
  dialog: authenticator code, passkey, a backup code where allowed, or a code by SMS or email; never the password,
  which a stolen session usually comes with. The proof goes with the action as `X-Lullaby-Step-Up`.

![A step-up confirmation](./images/console-dialog-1280-dark.png)

## Tables

- The shadcn `Table` inside a page with `soft-skin` (`SoftPage` carries it): a raised card with radius step 5, a quiet
  header (`text-label` 500 in `--lx-fg-muted`), 56px rows split by hairlines, and the hover tint on rows.
- Filters above it: `SearchField` (with an accessible label), `ChoiceSelect` filters, a `SegmentedControl` or toggle
  group for a few views.
- The `Pager` under it: "Showing 1–25 of 57 users", Previous and Next, and the page count in tabular figures.
- Row actions are icon buttons with an accessible name.

![A console list](./images/console-list-1280-light.png)

## Page headers

`SoftPage` is the page body: the flat canvas, 16px padding (24px from 768px wide) and 28px between sections. Its first
child is `SoftPageHeader`:

- an optional back chevron (bare, never in a disc, named "Go back");
- the title at `text-title`, truncated to one line, with an optional stamp beside it (a `TintTag`, a count);
- one quiet line under it;
- the page's controls on the right, never wrapped.

Under it, `SoftSection`s with short-noun titles; explanations go in a section's footnote, not its title. A page that
renders its own `SoftPageHeader` tells the shell, which then hides its fallback title.
