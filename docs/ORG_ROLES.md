# Custom roles per organization

Design: `docs/designs/console-team-roles-and-custom-roles.md`, Part B. Migrations `095_org_custom_roles.sql`
(three tables) and `096_invitation_custom_roles.sql` (`organization_invitations.custom_role_ids`). Nothing in this
file is deployment proof: it describes the source, and each claim names the test that pins it.

An organization's owner or admin can define roles of its own as named bundles of the scopes that already exist
(`org:members:read`, `org:billing:write`, ...), give them to members next to the template roles (`owner`, `admin`,
`member`), and see them in tokens **only as scopes**. The template and the scope vocabulary are described in
`docs/src/concepts/organizations.md`.

## What a custom role is not

| Guarantee | Test |
|---|---|
| It is never mirrored: the optional OpenFGA mirror sees a member who holds only custom roles as a plain `member` | `membership_state_of_a_custom_only_member_is_a_plain_member` (storage), `a_member_holds_their_organization_role_and_nothing_else` (`authz_sync_tests.rs`) |
| It is never a name in the `roles` claim, and the legacy role text stays `member` | `a_custom_roles_scopes_appear_in_tenants_scopes_and_the_roles_claim_is_unchanged`, `a_custom_only_member_gets_the_legacy_text_member_and_no_roles_claim` (storage and router), `active_org_permissions_include_custom_scopes` |
| It is never an owner or admin: its slug may not be a template role name or start with `custom` (wire name `custom:<slug>`); a name `custom:<slug>` is refused in `role_names` | `slug_is_unique_per_org_and_reserved_slugs_are_refused`, `role_names_with_a_custom_prefix_is_400` |
| It lives in its own tables, so no query that reads template roles can return one, and a member of org A cannot hold a role of org B (composite foreign key) | `a_holder_row_for_another_orgs_role_is_refused_by_the_composite_key`, `every_reader_of_member_roles_is_classified`, `every_reader_of_member_custom_roles_is_classified` |
| A role of another organization is `404 role_not_found`, the same as a missing one | `a_foreign_role_id_is_404`, `a_foreign_custom_role_id_is_404_when_assigned`, `a_foreign_custom_role_changes_nothing` |
| It adds no scope: the vocabulary is the scopes a template role of the organization's own template holds | `a_scope_outside_the_orgs_template_vocabulary_is_refused` |

## Where the scopes reach

Three statements turn a member's roles into scope names and all read `member_role_scopes_sql()` (template scopes
union custom scopes): `user_tenants` (token `tenants[].scopes`), `effective_scopes` (`active_org.permissions`,
`require_manage`) and `direct_scopes` (`require_credential_admin`). Tests: `user_tenants_and_effective_scopes_agree_for_template_and_custom_roles`,
`a_custom_role_on_a_parent_applies_to_its_children_like_a_template_role`, `a_suspended_member_gets_no_custom_scopes`,
`a_custom_role_of_org_a_grants_nothing_in_org_b`, `direct_scopes_includes_custom_scopes_held_directly_not_inherited`.

A custom role changes Treato ID scopes only. It fires `Organization.Membership.Updated` with `custom:<slug>` in the
text; what an app does with custom-role scopes is the app's own decision.

**Token size.** When the `treato` claims are over budget, scopes are now cleared from the newest tenant toward the
oldest and only as far as needed (it used to clear every tenant's scopes at once), then tenants are dropped from the
end; `tenants_truncated` is set when anything is trimmed. A tenant with an empty `scopes` list in a truncated token
may have had some. Pinned by `twenty_tenants_near_the_budget_with_one_wide_custom_role_keep_the_oldest_tenants_scopes`.

## Who may do what

| Action | Needs | Tests |
|---|---|---|
| Create, change, delete a role with no administrative scope | `org:settings:write` (or a platform admin); no proof | `an_admin_creates_a_role_without_administrative_scopes_with_no_proof` |
| Any of those with an administrative scope (`org:members:write`, `org:settings:write`, `org:billing:write`, `org:credentials:write`) in the role **before or after** the edit, at create, or at delete; and giving or taking away such a role | role authority (the organization's owner, an active co-owner, or a platform admin) **and** a `console_org_role_change` proof from all three | `an_administrative_scope_needs_role_authority_and_a_proof`, `role_authority_needs_a_proof_even_for_the_organizations_owner`, `a_co_owner_with_a_proof_may_edit_an_administrative_role`, `a_platform_admin_with_a_proof_may_do_all_of_it`, `assigning_an_administrative_custom_role_needs_role_authority_and_a_proof` |
| (the same, decided again under a lock) | the store locks the roles it gives or takes away `FOR SHARE` and, when the handler asked no role authority because no role in the change was administrative by its read, refuses a role that is administrative now (`403 owner_required`) | `an_assignment_decided_before_an_edit_commits_does_not_give_the_administrative_role` |
| Put or take away a scope the caller does not hold | refused (`cannot_grant_unheld_scope`), a platform admin by console power excepted | `an_admin_cannot_put_a_scope_they_lack_in_a_role`, `removing_a_privileged_custom_role_needs_the_scopes_of_the_caller`, `ensure_can_grant_covers_custom_roles` |
| Update | `If-Match: <version>`; `428` without, `412` stale. The version is compared first, before any scope or authority is asked: the authority decision reads the role at that version and the store writes only at it, so an owner's edit in between is a `412`, not a write with no authority | `a_stale_if_match_is_412_and_a_missing_one_428`, `an_update_naming_the_next_version_is_412_while_an_owner_makes_the_role_administrative` |
| Delete a held role | refused, `409 role_in_use {count}` | `delete_in_use_is_409_with_the_count`, `deleting_a_role_in_use_is_refused` |
| Delete | takes no `If-Match`; the store deletes only if the role is still at the version the handler decided on (`412 role_changed` otherwise) | `a_delete_decided_on_a_role_that_became_administrative_meanwhile_is_412` |
| More than 20 roles in one organization | refused, even under concurrent creates | `the_twenty_first_role_is_refused_under_concurrent_creates` |
| A session bound to an IdP | refused on every write, may read; may not give or touch a role with `org:members:write`, `org:settings:write` or `org:credentials:write` | `a_bound_session_is_refused_on_every_write_and_may_read`, `a_bound_session_cannot_be_granted_a_custom_role_with_privileged_scopes` |

The proof is spent by the store, in the transaction of the write and after its last check: a `409` (slug taken, 20 roles,
role in use), a `412` or a refused field leaves the owner's proof unspent (`a_refused_administrative_write_leaves_the_owners_proof_unspent`).
The handler looks at it first (`check_role_authority`), so a missing or foreign proof is still refused before the work.

Role authority (`role_authority_held`) is not `require_owner_authority`: the second lets `owner_id` through with no proof, refuses a
co-owner and asks a proof of platform admins only, because it protects an owner from being changed.
A request that is both (a platform admin changing a co-owner's administrative custom role) is covered by the one
`console_org_role_change` proof; a co-owner is still refused an owner seat before any proof is spent
(`one_proof_covers_an_administrative_role_change_on_an_owner_seat`).

**The legacy role route** (`PUT /organizations/:org_id/members/:user_id`, the role text `admin`/`member`) does not touch
custom roles. While the member holds a custom role with an administrative scope it refuses any change to something other
than `admin` with `409 admin_custom_roles_held`: a demotion there would leave the person privileged. Take the role away
in the member roles editor (`PUT .../members/:user_id/roles`), which needs role authority and a proof, then change the
text (`the_legacy_role_route_refuses_while_the_member_holds_an_administrative_custom_role`). The check is a read, not a
lock: an administrative role given at the same instant is a `409` on the next try, not prevented.

Routes: `POST /organizations/:org_id/roles`, `PUT .../roles/:role_id`, `DELETE .../roles/:role_id`;
`GET /organizations/:org_id/scopes` lists them as `custom_roles` (additive); `PUT .../members/:user_id/roles` takes
`custom_role_ids`; invitations (`POST .../invitations`, `.../bulk`) take `custom_role_ids`. At least one role of
either kind is required (`at_least_one_role_of_either_kind_is_required`, `..._over_the_route`,
`an_invitation_needs_a_role_of_either_kind`); the cap of 20 counts both (`max_roles_per_request_counts_template_and_custom`).

## Invitations, automatic paths and the directory

- An invitation may name custom roles, none with an administrative scope (`400 administrative_role_not_invitable`).
  Accepting gives only the roles that still exist in the invitation's organization and hold no administrative scope
  **now**, read under a `FOR SHARE` lock on the named roles (an edit of a role waits for the accept, and an edit in flight is waited for);
  the skipped slugs are in the accept audit event (`metadata.skipped_custom_roles`). Tests:
  `an_accept_decided_before_an_edit_commits_skips_the_role_that_became_administrative`,
  `an_invitation_with_a_custom_role_grants_it_on_accept_and_skips_a_deleted_or_foreign_one`,
  `accept_skips_a_custom_role_that_gained_an_administrative_scope_and_names_it`,
  `accept_skips_a_role_that_gained_an_administrative_scope_and_the_audit_names_it`, `invitation_rules_for_custom_roles`.
- Auto-join and directory group mappings grant template roles only: `jit_roles_refuse_a_custom_role_with_custom_role_not_allowed`.
  A mapping's `role_id` is looked up in `roles` (an unknown id is `400 invalid_role`) and the column is a foreign key to
  `roles`, so a custom role id cannot be stored: `scim_mapping_refuses_a_custom_role`. The SCIM worker writes `idp`
  rows of template roles only and never touches custom roles.
- A machine client's membership write (`PUT /internal/organizations/:id/members/:user_id`) deletes the member's custom
  roles that hold an administrative scope in its own transaction and leaves the others. It leaves the `idp` role rows the
  SCIM directory wrote and replaces only the `manual` ones. Tests:
  `a_directory_seat_write_deletes_the_members_administrative_custom_roles_and_keeps_the_rest`,
  `a_directory_seat_write_removes_the_administrative_custom_role_of_a_seat_scim_manages`.
- Erasing a person removes their holder rows and the proof counts them; archiving an organization keeps its roles:
  `erasing_a_user_removes_their_custom_role_holder_rows_and_the_proof_lists_the_table`,
  `archiving_an_org_keeps_its_custom_roles_and_restoring_needs_nothing`.

## Audit and alerts

`Organization.Role.Created`, `.Updated`, `.Deleted` carry the slug, the scope names gained and lost and the holder
count, never a person, and fire no webhook (`the_audit_metadata_holds_slugs_and_scope_names_only`,
`role_keys_are_registered_and_only_the_admin_change_fires_a_hook`). `Organization.Role.AdminChanged` is raised in
addition whenever an administrative scope is created, added, removed, assigned or deleted; it fires `Security.Alert`
and is e-mailed to the owners with fixed text, every time (`role_admin_changed_alerts_owners_with_fixed_text_every_time`).

## Rollback

Roll the code back first, then `DROP TRIGGER IF EXISTS authz_dirty_member_custom_role ON organization_member_custom_roles;
DROP TABLE organization_member_custom_roles, organization_custom_role_scopes, organization_custom_roles;`
(the shared function `authz_member_role_changed()` stays) and `ALTER TABLE organization_invitations DROP COLUMN
custom_role_ids;`, and remove 095 and 096 from `_sqlx_migrations`. Holders lose their custom scopes at once; pending
invitations lose their custom roles.
Rolling back migration 080 alone (the `org:credentials:write` scope) while 095 stays: delete the custom role scope rows for that scope
first, or 080's `DELETE FROM organization_scopes` is refused (`ON DELETE RESTRICT`); the note is in 095's header.
