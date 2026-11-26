# Privacy and compliance

Lullaby holds personal data, so it ships the building blocks most data-protection laws ask an identity provider for.
None of them assumes a jurisdiction: the defaults are conservative starting points, and you set periods, notices and
clocks for the law that applies to you. Nothing here is legal advice.

| Need | Feature |
|---|---|
| Tell people what you do with their data and record their agreement | consent notices and consents |
| Let people see, correct, erase or complain | data export, account deletion, rights requests |
| Keep data no longer than needed | the retention schedule and inactive-account erasure |
| Treat minors' data with care | the minor flag and a guardian's consent |
| Report breaches in time | the incident register |
| Show who did what | the audit log, with addresses and phone numbers redacted from free text |

How these map to particular laws, for example: GDPR articles 7 (consent), 15 to 17 (access, rectification, erasure),
5(1)(e) (storage limitation), 8 (children) and 33 (72-hour breach notice); India's DPDP Act and Rules (consent notices,
grievance and nomination requests, children's data, retention of logs); the CCPA's access and deletion requests.

## Consent notices and consents

Staff publish versioned notices per purpose and language (`POST /admin/consent-notices`; the baseline seeds `account`
and `marketing` in English, pointing at `/legal/<purpose>` until you publish real texts). People read them at
`GET /legal/notices`, see what they still have to accept at `GET /account/legal/pending`, grant one with
`POST /account/consents` and withdraw with `DELETE /account/consents/:purpose`. Each consent records the notice
version, the channel (`web`, `mobile`, `admin` for staff on the person's behalf, `import` for legacy records) and, for a
minor, the guardian. These are not OAuth consents (which apps a person allowed), which live on the consent screen.

## Access, deletion and rights requests

- **Export.** `GET /account/export` returns the person's data as JSON; every export is audited.
- **Deletion.** `GET /v1/security/deletion-methods`, then a code or the password, gives a single-use proof (scope
  `account`); `DELETE /account` erases the account through the erasure engine, which deletes or cleans every table
  holding the person and records a proof of what it did. Your services can erase an account with a machine client
  (`POST /internal/users/:id/erase`, see [Machine clients](machine-clients.md)).
- **Rights requests.** `POST /account/rights-requests` with `kind` one of `access`, `correction`, `erasure`,
  `grievance`, `nomination`, and optional `details`. Every request gets `due_at` 30 days after it was received (within
  what the GDPR, the CCPA and the DPDP Rules allow) and staff work the queue in the console (`/admin/rights-requests`).
  An `access` request runs the export at once; an `erasure` request points to the deletion flow, which stays the only
  way an account is erased.

## Minors

Staff flag an account as a minor's and link the guardian's account (`PUT /admin/users/:id/minor`). A minor cannot grant
a consent until a guardian is linked, and a minor's account cannot hold a console role. What counts as a minor is the
operator's decision under their law; Lullaby does not infer age.

## Retention

The schedule is data, one row per class in `retention_policies`, read by the retention worker on every run and edited
in the console (**Retention**) or with `PUT /admin/retention/:class` (`{retain_days, legal_basis?, notes?}`, audited).
`0` keeps a class forever. The baseline seeds these defaults; review them:

| Class | Default (days) | What goes |
|---|---|---|
| `login_history` | 365 | sign-in records (at least 365, or 0) |
| `audit_log` | 365 | audit events (at least 365, or 0) |
| `expired_sessions` | 30 | sessions and tokens after they expire |
| `temp_data` | 1 | ceremony state |
| `webhook_deliveries` | 30 | delivery records |
| `one_time_tokens` | 1 | magic-link tokens after expiry |
| `inactive_accounts` | **0 (off)** | accounts unused this long are erased, after a 48-hour email notice |
| `deleted_account_tombstone` | 365 | the tombstone of an erased account (holds no personal data) |
| `merge_snapshots` | 90 | the donor snapshot of an account merge |
| `invitations` | 90 | closed organization invitations |
| `recovery_attempts` | 365 | closed account-recovery attempts |
| `known_ips` | 365 | addresses an account signed in from, once stale |
| `setup_links` | 30 | the contact address of an ended setup link |
| `scim_deleted_resources` | 30 | directory users and groups the IdP deleted |
| `scim_request_errors` | 30 | the owner's list of failed directory requests |

Security logs (`login_history`, `audit_log`) cannot be set to 1 to 364 days: a year is a common security-logging
baseline and several regimes require it. The `[retention]` section of `config.toml` is only the fallback for a class
with no row.

## Erasure

Inactive-account erasure is off until you give `inactive_accounts` a period. When on, the worker schedules a job for
each account unused that long that has a verified email, sends a 48-hour notice, and erases it unless the person signs
in. `GET /admin/erasure-jobs` lists jobs with the proof of each executed one; `POST /admin/erasure-jobs/:id/cancel`
stops a pending one. Audit and sign-in logs are kept on their own schedule; consents and rights requests stay as
evidence, without the erased person's free text.

## Incident register

`/admin/incidents` records security incidents and personal-data breaches: severity, title, summary, affected count, and
the clocks `detected_at`, `contained_at`, `resolved_at`, `reported_authority_at`, `reported_regulator_at`,
`users_notified_at`. Every incident shows two deadlines counted from detection, with an `overdue` flag each:

```toml
[incidents]
authority_report_hours = 24   # e.g. an NIS2 early warning; India's CERT-In asks for 6
regulator_report_hours = 72   # e.g. GDPR article 33 and the DPDP Rules
```

Whether an incident is reportable is your incident process's call, not the register's. Titles and summaries are free
text: keep personal data out of them.

## Audit log

Every change to users, credentials, sessions, tokens, organizations, memberships, clients and consents is an audit event
with actor, action, target and request id, chained by hash so a gap or an edit shows. Free text in audit details has
email addresses and phone numbers replaced by `<email>` and `<phone>`. Reads are not audited, except exports and other
disclosures.
