# SMS and Email Delivery

Lullaby sends two kinds of messages: SMS codes (phone sign-in, phone verification, account
recovery, account deletion) and email (codes, links, notices). Both go through a provider you
choose in configuration. Nothing is sent until you choose one, and no provider, country or sender
is built in.

Secrets (auth tokens, passwords, signing secrets) are read from the environment only. They are
never read from `config.toml` and never written out.

The server refuses to start when the chosen provider is missing something it needs, when a
provider name is unknown, or when a development `log` provider is used with
`DEPLOYMENT_NAME=production`. On any public bind (`0.0.0.0`) a `log` provider is also reported as
an insecure setting.

## Branding

Every message names the product from `[branding]`:

```toml
[branding]
product_name = "Acme ID"   # default "Lullaby"; env PRODUCT_NAME; no colon
```

The same name is the sender name of mail (unless `[email] from_name` is set), the `{product}` in
the SMS text, the issuer authenticator apps show next to a TOTP code, the passkey prompt's
relying-party name (unless `[webauthn] rp_name` is set), the title of the consent screen, and the
name the hosted pages and the console show (read from `GET /sign-in-experience`). Links
in mail point at `[email] base_url` (env `BASE_URL`), the public origin of the hosted pages.

## SMS

Phone numbers are E.164 everywhere: `+`, the country calling code, then the number
(`+14155552671`). Lullaby never assumes a country.

```toml
[sms]
enabled = true
provider = "twilio"        # "twilio" | "webhook" | "message_central" | "log"
otp_length = 6             # 4 to 10
otp_expiry_secs = 300      # also the lifetime of email codes
message = "{code} is your {product} verification code. It expires in {minutes} minutes."
```

`SMS_ENABLED` and `SMS_PROVIDER` override the file.

### Two ways codes work

- **Lullaby makes the code** (`twilio`, `webhook`, `log`). Lullaby draws a random code, stores
  only a hash of it bound to the request, and hands the text to the provider. A guess is checked
  against the hash in constant time; five wrong guesses burn the code.
- **The provider makes the code** (`message_central`). The provider's verification API makes,
  sends and checks the code; Lullaby keeps the verification id it returns and asks the provider
  to check each guess. The five-guess cap still applies. `message` is not used.

Either way a code verifies only for the purpose it was sent for, once, before it expires.

### Twilio

Twilio's Messages API over HTTPS, with the account SID and auth token as basic auth.

| Variable | Meaning |
|----------|---------|
| `TWILIO_ACCOUNT_SID` | Account SID (`AC...`). |
| `TWILIO_AUTH_TOKEN` | Auth token. |
| `TWILIO_FROM` | Sender number in E.164. |
| `TWILIO_MESSAGING_SERVICE_SID` | Messaging service (`MG...`), instead of `TWILIO_FROM`. |

Set exactly one of `TWILIO_FROM` and `TWILIO_MESSAGING_SERVICE_SID`.

### Webhook (your own gateway)

For any other SMS vendor, or one that needs pre-registered message templates, point Lullaby at a
small gateway of your own:

| Variable | Meaning |
|----------|---------|
| `SMS_WEBHOOK_URL` | `https://` URL (`http://` only to a loopback host, for local testing). |
| `SMS_WEBHOOK_SECRET` | Signing secret, 32 bytes or more (`openssl rand -hex 32`). |

Each code is one `POST` with a JSON body:

```json
{
  "type": "sms",
  "to": "+14155552671",
  "body": "482913 is your Acme ID verification code. It expires in 5 minutes.",
  "code": "482913",
  "purpose": "login",
  "expires_in_secs": 300
}
```

`purpose` is one of `login`, `register`, `verify`, `password_reset`, `recovery`. Use `body` as it
is, or build your own text from `code`.

The request is signed as [Standard Webhooks](https://www.standardwebhooks.com/) specifies, the same
scheme as Lullaby's event webhooks:

- `webhook-id`: a unique id per message (`msg_...`);
- `webhook-timestamp`: Unix seconds;
- `webhook-signature`: `v1,` and the base64 HMAC-SHA256 of `{id}.{timestamp}.{body}`, keyed with
  the secret (a `whsec_`-prefixed secret is base64-decoded first; any other is used as its bytes).

Verify the signature and reject old timestamps before sending anything. Answer `2xx` once the
message is accepted. Any other answer, or no answer within 10 seconds, fails the send: the person
is told a code was sent (so the answer never reveals whether a number has an account), but no code
is pending and a new one must be requested.

### Message Central

| Variable | Meaning |
|----------|---------|
| `MESSAGE_CENTRAL_CUSTOMER_ID` | Customer id. |
| `MESSAGE_CENTRAL_PASSWORD` | Account password. |
| `MESSAGE_CENTRAL_COUNTRY` | Your account's country calling code (`44`, `1`, ...); its token API asks for it. |

Each recipient's country code is read from their E.164 number.

### Log (development only)

`provider = "log"` writes each text, code included, to the server log at `WARN` and sends nothing.
It is refused when `DEPLOYMENT_NAME=production`.

## Email

```toml
[email]
provider = "smtp"                  # "smtp" | "resend" | "webhook" | "log"
from_email = "no-reply@example.com"
# from_name = "Acme ID"            # default: [branding] product_name
base_url = "https://auth.example.com"
```

`EMAIL_PROVIDER`, `EMAIL_FROM`, `EMAIL_FROM_NAME` and `BASE_URL` override the file. With no
provider set, setting `RESEND_API_KEY` alone selects Resend; with neither, email is off and the
routes that need it say so.

### SMTP

```toml
[email.smtp]
host = "smtp.example.com"   # SMTP_HOST
# port = 587                # SMTP_PORT; default 587 (starttls), 465 (tls), 25 (none)
security = "starttls"       # SMTP_SECURITY: "starttls" | "tls" | "none"
username = "mailer"         # SMTP_USERNAME; empty: no authentication
```

The password is `SMTP_PASSWORD`. `starttls` requires the upgrade to succeed. `none` sends in the
clear and is allowed only to a loopback host (a local mail catcher such as Mailpit). Each mail has
a plain-text and an HTML part.

### Resend

`RESEND_API_KEY` holds the API key.

### Webhook (your own mailer)

| Variable | Meaning |
|----------|---------|
| `EMAIL_WEBHOOK_URL` | `https://` URL (`http://` only to a loopback host). |
| `EMAIL_WEBHOOK_SECRET` | Signing secret, 32 bytes or more. |

Each mail is one signed `POST` (same headers as the SMS webhook) with:

```json
{
  "type": "email",
  "to": "person@example.com",
  "from_email": "no-reply@example.com",
  "from_name": "Acme ID",
  "subject": "Your Acme ID login code",
  "html": "<!DOCTYPE html>...",
  "text": "Hi,\n\n..."
}
```

### Log (development only)

`provider = "log"` writes the subject and the text part, links and codes included, to the server
log and sends nothing. It is refused when `DEPLOYMENT_NAME=production`.

## Privacy

Logs never carry a full phone number or address (they are redacted), an auth token or a code,
except the `log` providers, whose only purpose is to show a developer the code. Provider error
bodies can echo the recipient, so only their status and numeric error code are kept.
