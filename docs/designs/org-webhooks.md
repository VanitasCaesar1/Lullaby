# Webhooks per organization

*   **Author:** Claude Code (EGM draft), for the Treato founders
*   **Status:** revision 2 (2026-11-05). Revision 1 was reviewed in fresh context against the code the same day (verdict: not ready, 2 Blockers, 7 Majors). Every finding is resolved in "Review resolution" below, which overrides anything above it that disagrees. Built on `main` on 6 Nov 2026 (migration 108, not pushed or deployed); where the build differs from this text it is listed in the commit messages: the step-up purpose is anchored (passkey or authenticator app, anchored for the organization; the sentence above calling organization credentials anchored is not true of `org_credential_create`, which accepts a code), and `Organization.Webhook.Suspended` (the owner alert) is a seventh audit key.
*   **Parent:** `docs/PARITY_PLAN.md`, "Added to the list, 29 Oct 2026", item 3 ("an org admin can register endpoints for that org's events").
*   **Evidence level:** source read on treato-auth `main` at `bfd59f4`: `migrations/002_features.sql` and `028_hooks_v2.sql` (the `webhooks` table), `crates/storage/src/webhooks.rs` (`enqueue_event`, the dispatcher), `crates/common/src/webhook.rs` (`HookEvent`, `WebhookPayload::from_audit`, which already carries `organization_id`), `routes.rs` (`/admin/webhooks*`, `WebhookChange` step-up), `web/src/pages/account/OrgDevelopersTab.tsx`. WorkOS and Clerk offer organization-level event delivery; that comes from product knowledge, not re-checked against their docs.

## Overview

A hospital or clinic group's admin registers their own HTTPS endpoint for their organization's events: members added or removed, role changes, SSO and SCIM changes, domain changes. Today only Treato's platform admins can create webhooks, and those receive every event on the platform.

## The Problem

*   An enterprise customer that provisions staff through SCIM or manages them in our console has no way to hear about changes in its own systems, short of polling.
*   Giving them a platform webhook is impossible: it would send them every organization's events.
*   This is on the parity list.

## Goals

1.  An organization owner or admin can create, list, update, disable, delete and test webhooks for their organization, rotate the signing secret, and see and replay deliveries, from the organization settings (Developers tab) and by API: `/organizations/:org_id/webhooks…`. Every write needs a step-up, a new purpose `org_webhook_change`, as the platform routes need `WebhookChange`.
2.  An organization webhook receives only events whose audit row names that organization, or a child of it (a `company` organization sees its clinics' events). It never receives an event that names no organization.
3.  Organizations can subscribe only to the event types in a published allow-list: organization, membership, invitation, role, domain, SSO, SCIM and organization-scope security alerts. Account-scope security alerts and platform events are never offered.
4.  `include_pii` (names, e-mails, IP, user agent of the event's actors and targets) may be set only by the organization owner. Admins can create hooks without it.
5.  Platform webhooks behave exactly as today. Platform admins see every organization's webhooks in the console (with an organization column) and can disable them.
6.  Limits: at most 5 webhooks per organization. URLs must be `https://` and pass the same URL checks as platform webhooks (no private, loopback or link-local targets).

## Non-Goals

*   No per-user webhooks.
*   No new event types. Only the selection and scoping of existing ones change.
*   No delivery to clinic-only patient records (they have no Treato ID identity, so they produce no Treato ID events).

## Technical Plan

**Migration 108 (or the next free number):** `ALTER TABLE webhooks ADD COLUMN organization_id uuid NULL REFERENCES organizations(id) ON DELETE CASCADE`, an index on it, and a rollback note.
*   `NULL` means a platform webhook.
*   An archived organization keeps its rows but its hooks stop receiving: the dispatcher skips organizations whose status is not active.

**Dispatch (`WebhookStore::enqueue_event`):** select `id, events, include_pii, organization_id` from enabled webhooks.
*   **Platform hooks** (`organization_id IS NULL`): unchanged.
*   **Organization hooks:** delivered only when `audit.organization_id` is the hook's organization or has it as an ancestor (`organizations.parent_id`, at most the depth the model allows; a recursive CTE over `parent_id`, computed once per event), and the event is in `HookEvent::organization_selectable()`.

**Selection:** `HookEvent::organization_selectable()` is the allow-list. Create and update refuse other events with `400 event_not_allowed`.

**Routes** (owner or admin of `org_id`; platform admins too, as on other organization routes):
*   `GET /organizations/:org_id/webhooks` and `POST` (step-up);
*   `GET`, `PATCH` and `DELETE /organizations/:org_id/webhooks/:id` (writes need a step-up; `include_pii: true` needs the owner);
*   `POST …/:id/rotate-secret` and `POST …/:id/test` (step-up);
*   `GET …/:id/deliveries` and `POST …/:id/deliveries/:delivery_id/replay` (step-up).

The secret is shown once at create and at rotate, and sealed at rest like platform secrets (migration 031). Every route checks that the hook belongs to `org_id`; another organization's hook id answers 404.

**Audit:** `Organization.Webhook.Created`, `.Updated`, `.Deleted` and `.SecretRotated`, with the organization id and the actor, typed `configuration`. These keys fire no hook themselves.

**Web:** the organization settings Developers tab gets a Webhooks section (list, create with an event picker built from the allow-list, PII toggle for owners, secret shown once, deliveries with replay). The console Webhooks page shows an organization column and a filter.

## Alternatives Considered

*   **Let platform admins create hooks filtered by organization.** Rejected: the customer could not manage their own endpoint or secret, and every change would go through Treato support.
*   **A separate `organization_webhooks` table.** Rejected: delivery, retries, signing, replay and the worker are the same. One table with a nullable `organization_id` reuses all of it.

## Risks

*   **An event's `organization_id` is the only scope.** A key that should name an organization but does not is simply not delivered, so the failure fails closed. A key that names the wrong organization would leak, so the selectable allow-list is kept to keys whose `organization_id` is the organization the event is about. The tests pin each key.
*   **SSRF:** the URL checks are shared with platform hooks and are re-checked at delivery time (DNS can change).

## Verification Plan

*   **Router tests:**
    *   an owner and an admin can create a hook; a member and another organization's admin cannot;
    *   a write without a proof is refused;
    *   `include_pii` is owner-only;
    *   events outside the allow-list are refused;
    *   the 6th hook is refused;
    *   another organization's hook id answers 404.
*   **Dispatch tests:**
    *   an organization hook gets its own organization's event and its child's;
    *   it does not get another organization's event, an event with no organization, or an event outside the allow-list;
    *   a platform hook still gets everything it selects;
    *   an archived organization's hooks receive nothing.
*   The step-up sweep classifies every new write. The console route roles have rows.
*   Gates: fmt, clippy, the DB-backed tests for webhooks and organizations, web typecheck and tests.

## Review resolution (revision 2, 5 Nov 2026)

These decisions override the sections above.

1. **Events are allowed by audit key, not by hook event** (review B2, M7).
   - `organization_hook_keys()` is a list of audit keys, checked in `enqueue_event` against `audit.key`. It starts from the events feed's organization allow-list (`events_feed.rs`, decided 30 Oct 2026, Q4) and adds:
     - `Organization.Membership.Updated`, `Organization.Invitation.Created` and `Organization.Invitation.Accepted`;
     - `Organization.Created` (a child), `Organization.Data.Updated`, `Organization.Child.Created`, `Organization.Jit.Updated` and `Organization.MfaRequirement.Updated`;
     - the owner-audience `Security.Alert` keys raised through `raise_for_org`: the SSO link-proof, break-glass, change-approved, removed, key-changed, links-carried and SP-key events; `Domain.Approved`; `Policy.Updated`; the setup-link events; and the directory events.
   - These keys are **never** offered: `Organization.Sso.SessionWidened`, `.LinksDeleted`, `.ProofFailed`, `.AccountLinked` and `.LinkRemoved` (they are about a person, not the organization), plus every `User.*`, `Session.*`, `Application.*`, account-scope and platform `Security.*`, and `Interaction.*` key.
   - A subscription with an empty event list is refused for organization hooks.
   - `ip_country` and `extra` are stripped from organization payloads unless `include_pii` is on.
2. **The organization id is set at every emission site** (review B1), as the first step of the build. `.org(org_id)` goes on:
   - `set_member_roles` and JIT membership;
   - `Organization.Invitation.Created`, `Organization.Child.Created`, `Organization.Jit.Updated` and `Organization.MfaRequirement.Updated`.

   One test per allowed key drives the real handler and checks that the row names the right organization. The unmapped domain, SSO-configured, SCIM-user and custom-role keys stay out of scope: no new hook events. Organizations hear about those through the owner-audience alerts above.
3. **Who can manage hooks** (review M1, M9): a **direct** seat holding `org:credentials:write`, with no scope inherited from a parent. Sessions bound to the organization's identity provider are refused, the same rule as `require_credential_admin` in `organizations.rs`. A parent organization's admin cannot create hooks on a child, but a parent's hook does receive its children's events. Platform admins may list, disable and delete organization hooks, but never create, edit, rotate or read secrets.
4. **Personal data** (review M2, minor 7):
   - "Owner" means the organization's `owner_id` (the primary owner), not a co-owner seat.
   - Only that person may set `include_pii`, change `url` on a hook that has `include_pii`, or re-enable such a hook.
   - Any `url` change by anyone else turns `include_pii` off.
   - Replay rebuilds the payload from the audit row with the hook's **current** `include_pii`; it never re-sends a stored payload that has personal data in it.
5. **A platform disable is sticky** (review M3): a new column `suspended_at` (with `suspended_by`). `enqueue_event`, `claim_due` and `claim_one` skip suspended hooks, and organization routes cannot clear it. The test route also refuses a disabled or suspended hook.
6. **Platform deliveries come first** (review M5):
   - Each worker pass claims platform deliveries first and takes at most 10 organization deliveries.
   - At most one delivery in flight per organization hook.
   - After 50 failed deliveries in a row, the hook is suspended automatically (`suspended_by = system`) and the organization's owners get an alert.
   - The organization and ancestor filter runs in SQL, using `organizations.path` (review minor 1), not a scan of every hook in Rust.
7. **Organization hooks never reach private addresses** (review M6), in any environment: `https://` only, and loopback, private and link-local targets are refused at create time and at send time through a per-hook guard. The non-production loopback allowance stays for platform hooks only.
8. **Plumbing** (review M4, minor 3 to 6, nits):
   - `BoundPolicy::Refuse` rows in `route_policy.rs` for every organization webhook route.
   - The step-up purpose `org_webhook_change` (anchored, as organization credentials are) in `valid_step_up_purpose` and the web `StepUpPurpose`.
   - Every store method takes the organization id in its SQL `WHERE`.
   - A transactional 5-hook cap, and a per-organization budget for create, test and replay like `org_credentials.rs`.
   - Audit keys `Organization.Webhook.Created`, `.Updated`, `.Deleted`, `.Tested`, `.Replayed` and `Organization.Webhook.Secret.Rotated`, in `EVENT_ONLY`, `UNMAPPED_AUDIT_KEYS` and `CONFIGURATION`. Platform actions on an organization hook carry its organization id, so the organization's own audit shows them.
   - The hook response gains `organization_id`. The organization route generates the secret (it never accepts one).
   - Payload docs say that a child organization's event carries the child's id.
9. **Status checks** (review minor 2): the hook's organization must be `active` at enqueue and at claim time. Archiving or suspending an organization stops its queued deliveries; they fail with `organization_inactive`.
