# Setup links (enterprise SSO phase D)

An organization's owner invites one outside IT contact to set up the organization's single sign-on without a Lullaby
account. Design: `docs/designs/enterprise-sso-phase-d.md` (rev 2, approved for build 31 Oct 2026). This file is what
was built, how to run it, and which test covers which promise.

## What exists

| Part | Where |
|---|---|
| Owner routes: `POST`, `GET`, `DELETE /organizations/:org_id/setup-link` | `crates/api/src/handlers/setup_link.rs` |
| Portal routes `/setup/*` (class `RouteClass::Setup`) | `handlers/setup_portal.rs`, `setup_limits.rs`, `middleware.rs` (`setup_origin_layer`, `setup_middleware`) |
| Store | `crates/storage/src/setup_links.rs`; migrations 084 (tables), 085 (`domain_verifications.added_via_link`), 086 (provenance columns), 087 (retention class), 097 (`scim_tokens.via_setup_link`) |
| Actors | `Actor::SetupLink` (no user id), `MemberActor` (what `require_owner` returns) in `handlers/sso_draft.rs` |
| Web | owner card `web/src/components/dashboard/SetupLinkCard.tsx`; portal `web/src/pages/OrgSetup.tsx` at `/org-setup` and `/org-setup/test` |

The migration numbers are those at build time (084 to 087, and 097 for D8); renumber on rebase if another lane took them.

## The flow

1. An owner (or a platform admin) issues a link with an **anchored** `setup_link_manage` proof (a passkey or the
   authenticator app anchored for the organization, never an emailed code), spent on the change's own transaction.
   Issuing sets `enterprise_started_at`. The invitation is mailed after the commit; the token exists only in that mail.
2. The contact opens `https://<issuer>/org-setup#t=<token>`. The page reads the fragment, drops it from the address bar
   and asks for a code. `POST /setup/open` mails a six-digit code to the contact and answers a masked address only.
3. `POST /setup/verify` turns the right code into the `__Host-lullaby_setup` cookie (idle 30 minutes, absolute 8 hours,
   three sessions a link). Ten wrong codes lock **new** sign-ins for 1 hour, then 6 hours, then 24 hours; a lock never
   revokes the link and never ends a live session.
4. The portal lets the contact add and verify domains (a verified one still waits for an owner), save, test and submit a
   SAML or OIDC draft. Everything is a draft or a pending domain: an owner approves with an anchored proof.
   With the `scim` intent the contact also makes the organization's directory (always `observing`) and tokens for their
   identity provider, see "Directory sync step" below.
5. `POST /setup/complete` ends the link; a daily task expires old ones; 30 days after a link ends the contact's address is
   scrubbed (retention class `setup_links`), and `POST /admin/setup-links/scrub-contact` removes an address on request.

## Directory sync step (D8)

Intent `scim`, offered on the issue card only while `SCIM_ENABLED` is on (`served_intents`; with the switch off it is
`400 intent_unavailable` at issue, before the proof is spent). Routes, all through phase E's Actor-taking cores
(`handlers/scim_admin.rs`) with `Actor::SetupLink`, in `handlers/setup_scim.rs`:

| Route | Needs | Does |
|---|---|---|
| `GET /setup/scim` (and a `scim` key on `/setup/state`) | session | counts, this link's own tokens, the number of other live tokens, the last twenty request errors. No person, no group |
| `POST /setup/scim/directory` | session + **fresh code** | the directory, `observing`; `409 directory_exists` when there is one |
| `POST /setup/scim/tokens {label?}` | fresh code | one `tscim_` token, in this answer only, SHA-256 at rest; `409 token_limit` at two live tokens; **only while the directory is `observing`** (`409 directory_not_observing` otherwise, read under the directory's row lock) |
| `DELETE /setup/scim/tokens/:id` | fresh code | revokes a token **this link made**; any other is `404 token_not_found` |

- **Fresh code:** `POST /setup/fresh-code` then `/setup/fresh-code/verify`; good for five minutes. Without it a write is
  `403 fresh_code_required`.
- **With `SCIM_ENABLED` off** every route answers `409 scim_unavailable`, and `scim` on the state is
  `{"available": false}` (the wizard's Directory step then says why it cannot run). A link issued while the switch was on keeps
  working when it comes back.
- **A link makes tokens only while the directory is `observing`.** An owner who switched it to `authoritative`, or paused
  it (whatever it resumes to), gets `409 directory_not_observing` for the link's mint, and `scim` on the state is
  `{"available": false, "reason": "directory_not_observing"}` so the wizard does not offer it. A link's token only watches
  (T-D2); one that could be minted for a directory that decides seats could create accounts and deactivate members.
  Revoking a token the link made stays possible in any state.
- **What a link cannot do:** switch the directory (`observing` stays), dry-run, map groups, read users or groups, revoke a token
  it did not make. The portal has no such route, the owner routes refuse the setup cookie, and those handlers take a
  `MemberActor`, which a link cannot become.
- **Provenance:** migration `097_scim_token_link.sql` adds `scim_tokens.via_setup_link` (`created_by` stays `NULL` for a
  link). The audit rows (`Directory.Created`, `Directory.Token.Created`, `Directory.Token.Revoked`) name the link, never a
  person, and the owners are mailed as for an owner's own change.
- **A mint and Finish (or a revoke) never overlap.** The mint locks the link's row `FOR UPDATE` after the directory's and
  re-checks that the link is live and the organization's: after a revoke or Finish it is `410 setup_link_unavailable`.
  Finish takes the same row, so it waits for a mint in flight, and its summary is read after it, so it counts every token.
- **A link makes five tokens in all** (revoked ones counted), because each mails the owners: `429 setup_scim_token_limit`.
- **After Finish:** the link is revoked but its tokens stay live (the identity provider keeps using them). An owner revokes
  them in the console (`GET .../directory` lists every token with `via_setup_link`; `DELETE .../directory/tokens/:id`
  revokes any, with the `scim_manage` proof).
- **A link's token never gains authority later.** The owner's switch to `authoritative`, a resume to it and a seat-rule
  change while authoritative are refused with `409 setup_link_tokens_live` while any live token has `via_setup_link`: the
  owner revokes it, or replaces it with a token they made themselves. The dry run lists them (`setup_link_tokens`: id,
  name, `created_at`, the link; never a secret). T-D18. Progress, the `Completed` event and the owners' summary count the tokens the link made.

## Environment and flags

No new variable and no switch. It depends on: `DRAGONFLY_URL` (codes, budgets and the code-to-link binding fail closed
with `503` without a cache), `JWT_ISSUER` (the link URL, the origin check, and the `__Host-` cookie needs https), and the
mailer already used for email codes. `ENTERPRISE_SSO_ENABLED` is unchanged; test sign-ins through the portal do not need
it. `audit_stream` is always refused at issue (`400 intent_unavailable`); `scim` is refused while `SCIM_ENABLED` is off.

## Threat table to tests

| Threat (design) | Tests |
|---|---|
| T-D1 forwarded link, masked address, nothing before the code | `a_forwarded_link_shows_only_a_masked_address`, `the_org_name_appears_only_after_the_code_verifies`, `a_revoked_expired_or_unknown_token_is_410` |
| T-D2 mailbox compromise: every change is a draft, no authority | `a_link_saves_a_draft_and_the_live_connection_does_not_change`, `a_domain_verified_through_a_link_waits_for_owner_approval`, `a_link_cannot_call_approve_remove_carry_or_policy`, `a_full_setup_runs_end_to_end_in_process` |
| T-D4 code guessing | `ten_wrong_codes_lock_and_never_revoke`, `ten_wrong_codes_lock_for_an_hour_then_six_then_a_day`, `a_wrong_code_counts_and_an_expired_unknown_or_foreign_one_does_not`, `the_send_budgets_stop_a_link_at_five_codes_an_hour`, `a_guess_past_the_cap_is_refused_even_before_the_lock_lands`, `parallel_wrong_guesses_past_the_cap_leave_no_way_in`, `parallel_guesses_are_admitted_ten_at_a_time_before_they_are_checked` (a guess is counted before it is checked) |
| T-D5 a holder locks out the contact | `a_lock_does_not_end_a_live_session`, `a_locked_link_sends_no_code_and_verifies_no_code`, `the_lock_alerts_the_issuer_and_owners_exactly_once_under_simultaneous_failures` |
| T-D6 session theft | `the_setup_cookie_is_host_prefixed_secure_with_a_max_age`, `a_cross_origin_open_verify_get_and_logout_are_origin_refused`, `a_session_ends_when_idle_expired_or_its_link_is_revoked`, `a_revoked_link_stops_the_session_on_its_next_request` |
| T-D7 hostile IdP | `a_test_started_by_a_link_audits_as_setup_link`, `the_contact_sees_no_verdict_in_a_test_result` (draft only, owner approval), `a_link_that_moves_the_token_endpoint_without_a_secret_is_refused`, `a_link_that_saves_without_a_secret_is_refused_even_for_the_same_endpoints`, `an_owner_who_moves_the_token_endpoint_without_a_secret_is_refused` (a saved OIDC client secret is never reused by a link, nor for another token endpoint) |
| T-D8 hostile domain | `a_link_with_intent_domain_adds_a_domain_through_the_core_and_audits_setup_link`, `claimed_elsewhere_uses_the_neutral_answer`, `a_domain_listed_by_another_organization_gets_the_neutral_answer_for_a_link`, `adding_and_deleting_in_a_loop_stops_at_ten`, `parallel_adds_cannot_pass_ten`, `a_link_cannot_delete_a_verified_or_an_owner_added_domain` |
| T-D9 owner-only operations | `owner_only_handlers_hold_a_member_actor`, `as_member_is_none_for_a_setup_link`, `a_link_cannot_call_approve_remove_carry_or_policy`, `setup_routes_are_recorded_as_their_own_class` |
| T-D10 cookie and token in the wrong place | `a_lullaby_jwt_never_opens_a_setup_route_and_the_setup_cookie_never_opens_another`, `no_setup_path_is_in_protected_routes`, `m2m_token_refused_on_every_route` |
| T-D11 issuing abuse | `the_sixth_issue_in_a_day_is_429`, `without_a_proof_or_with_an_unanchored_factor_it_is_403`, `a_non_owner_admin_is_403_owner_required`, `setup_link_manage_is_minted_only_by_an_anchored_factor_and_then_issues` |
| T-D12 the audit story names a person | `a_setup_link_actor_audits_as_setup_link_with_no_name`, `a_link_save_and_submit_leave_the_user_columns_null_and_set_via_setup_link`, `a_link_test_stores_no_user_id_in_the_login_state_or_the_result`, `events_api_returns_actor_type_setup_link_and_filters_by_the_link_id` |
| T-D13 the contact email lingers | `the_contact_email_is_scrubbed_thirty_days_after_revoke`, `the_retention_worker_runs_the_setup_link_step`, `scrub_contact_nulls_every_row_with_that_address_and_audits_a_count_not_the_address`, `account_erasure_leaves_link_rows_to_the_retention_scrub` |
| T-D14 test sign-in as an account oracle | `the_contact_sees_no_verdict_in_a_test_result` |
| T-D15 enumeration through `/setup/open` | `a_revoked_expired_or_unknown_token_is_410` (identical answers) |
| T-D16 a link action mistaken for an owner's | `a_setup_link_actor_audits_as_setup_link_with_no_name`, `user_id_is_none_for_a_setup_link` |
| T-D2 / T-D9 for the directory: a token adds no seat, a link switches nothing | `a_link_with_scim_creates_an_observing_directory_and_one_token_after_a_fresh_code`, `without_a_fresh_code_it_is_403_fresh_code_required`, `the_token_is_shown_once_and_stored_hashed`, `a_link_cannot_switch_the_directory_to_authoritative_or_map_groups`, `a_link_sees_counts_and_twenty_errors_and_no_users`, `scim_enabled_false_answers_409_scim_unavailable`, `the_third_live_token_is_refused`, `a_link_cannot_mint_a_token_for_an_authoritative_or_paused_directory`, `a_link_revokes_only_the_tokens_it_created`, `a_link_makes_a_few_tokens_in_all` (`handlers/setup_scim_tests.rs`), `the_cores_scope_a_link_actor_to_the_tokens_it_made`, `the_switch_is_refused_while_a_link_made_token_is_live_and_allowed_once_it_is_revoked`, `the_dry_run_lists_the_tokens_a_setup_link_made`, `a_resume_and_a_seat_rule_change_are_refused_while_a_link_made_token_is_live` (`handlers/scim_authority_tests.rs`), storage `scim_link_tokens.rs` |
| T-D17 request cannon, mail bomb, shared budget | `a_link_fetches_idp_metadata_once_per_thirty_seconds_and_100_a_day`, `a_resubmit_inside_ten_minutes_mails_no_owner_again`, `a_submit_that_fails_does_not_take_the_owners_mail_slot`, `the_eleventh_test_start_of_a_link_in_an_hour_is_429`, `a_links_tests_never_consume_the_organizations_budget` |

## Where this differs from the design

- **Expiry is `Organization.SetupLink.Expired`**, not `Revoked` with a `system` actor: a `Revoked` key fires `Security.Alert`
  webhooks, and the design says expiry raises no alert. The event is still the `system` actor's, with `revoked_reason: expired`.
- **A completion** is recorded through the alert path with `email: false` and the summary mail is sent by the portal, so the
  one `Completed` event also reaches the webhook once.
- **Concurrent issues** are serialized by the organization row (issuing updates `enterprise_started_at`), so the second
  one replaces the first instead of failing; `409 setup_link_conflict` stays as the guard for the active-link index and is
  tested with a trigger.
- **D8 is built** (see above). Two additions the design did not state: a link may make five tokens in all
  (`LINK_TOKEN_CAP`), and the issue route refuses `scim` while `SCIM_ENABLED` is off, as well as the portal answering `409`.
- The Directory step is shown with an explanation when the switch is off for a link that already carries `scim` (the design's
  wording), not hidden.
- The audit-log stream step is not built (reserved intent, always refused).
- `static/` (the tracked bundle) was not rebuilt; build with `cd web && npm run build` when releasing.
