# OpenFGA Mirror

Lullaby can keep a copy of its identity facts in an [OpenFGA](https://openfga.dev) store, so
your services can ask OpenFGA "may this person do that?" and get answers that follow sign-ups,
membership changes and role grants within seconds.

It is optional. Without it, Lullaby writes nothing anywhere and keeps no queue for it. It is
also one-way: Lullaby writes the relations it owns and never reads authorization decisions back.
Tokens carry organization roles and global roles whether or not the mirror runs.

## What is mirrored

Lullaby writes three kinds of tuples, and only these:

| Lullaby fact | Tuple |
|---|---|
| An active member of an active organization | `organization:<org id>#<role>@user:<user id>`, where `<role>` is the member's organization role: `owner`, `admin` or `member` |
| An active organization with a parent | `organization:<child id>#parent@organization:<parent id>` |
| An account holding a global role | `role:<role name>#assignee@user:<user id>` |

Ids are Lullaby's UUIDs; role objects are named by the role's name. Suspended or invited members,
and suspended or archived organizations, hold nothing. Custom organization roles and their
scopes are not mirrored: they travel in tokens.

**Ownership.** On the `organization` type, Lullaby owns `owner`, `admin`, `member` (for users)
and `parent` (for organizations); on the `role` type it owns `assignee`. It brings exactly those
in line with its tables, including deleting what its tables lack, and never touches any other
tuple. Put your own relations on your own types (or other relations on these types) and write
them from your services.

## The model

Your store needs a model in which those relations accept those user types directly. This one
works as is, and shows how your own types build on it:

```text
{{#include openfga-model.fga}}
```

Load it with the OpenFGA CLI (`fga model write --store-id <id> --file openfga-model.fga`) and
note the model id it prints. A relation your model lacks is skipped with a warning, not an
error: a model without `parent` simply gets no hierarchy.

### Different type names

If `user`, `organization` or `role` already mean something else in your model, rename the
types Lullaby writes. The relations stay as above.

```toml
[openfga.types]
user = "account"
organization = "tenant"
role = "global_role"
```

## Turning it on

The mirror is a cargo feature, off by default. Build with it:

```bash
cargo build --release --bin treato-api --features openfga
# or, with the Dockerfile:
docker build --build-arg CARGO_FEATURES=openfga .
```

A build without the feature refuses to start when `[openfga]` is configured, rather than
quietly mirroring nothing.

Then configure it in `config.toml`. The token is never written there: `token_env` names the
environment variable that holds it.

```toml
[openfga]
api_url = "http://openfga:8080"
store_id = "01JC..."
model_id = "01JC..."
token_env = "OPENFGA_API_TOKEN"   # optional; omit for a store without authentication
write = false                     # start read-only
reconcile_apply = false
```

Every instance must have the same `[openfga]` section: each boot sets the shared queue switch
from it.

A safe order for an existing store:

1. **Read-only first.** With `write = false`, nothing is queued or written. In the console,
   *Permissions sync* runs a report-only check: it reads the store and lists what the mirror
   would write and delete, grouped by relation.
2. **Review every delete.** A delete is a tuple under a relation Lullaby owns that its tables do
   not hold. Fix the tables or the store and check again until only the right deletes are left.
3. **Write, with apply off.** Set `write = true` and restart. The boot queues every
   organization, membership and global-role holder once, the worker fills the store, and from
   then on every change reaches it within seconds. The daily reconcile only reports.
4. **Apply last.** With `reconcile_apply = true` the reconcile also queues what it finds drifted,
   so tuples written to Lullaby's relations by anyone else are corrected.

Setting `write = false` again (or removing the section) stops the worker and empties the queue;
turning it back on queues every key again, so nothing missed while it was off stays missing.

## How it works

Database triggers queue a key (a membership, an organization or a person's global roles) in
the same transaction as every change, while the mirror is on. A worker claims queued keys every
two seconds, recomputes the tuples each key should have from the tables, reads what the store
holds for Lullaby's relations, and writes the difference in one atomic request. Recomputing from
the tables means repeated, reordered or overlapping changes all end in the current state. A
failed key is retried after 1 minute, 5 minutes, 30 minutes, 2, 6 and 24 hours, then marked
failed; an administrator can retry it from the console once the cause is fixed.

A reconcile runs a minute after boot and then daily (and from the console on demand). It compares
every key the tables or the store know and records what differs; the console shows the latest
run's counts and up to 500 keys' tuples. Run records are kept for 90 days.

## Console and API

The console's *Permissions sync* page appears only when `[openfga]` is configured. Its routes
need a console Admin; the two that act need a step-up proof:

| Route | What it does |
|---|---|
| `GET /admin/authz/outbox` | `configured`, `writer_enabled`, `reconcile_apply`, queue counts, the newest failed rows and the last reconcile |
| `POST /admin/authz/outbox/:id/retry` | Put a failed row back in the queue |
| `POST /admin/authz/reconcile` | Start a reconcile; `{"dry_run": true}` only reads (works with `write = false`) |
| `GET /admin/authz/reconcile/runs/:id` | One run's report (`latest` for the newest) |

## Tokens and `authz_version`

Every membership or global-role change bumps the person's `authz_version`, mirror or not.
Access tokens carry it, so a service can tell a token minted before a change and ask for a fresh
one (or check OpenFGA) before trusting the roles inside it.
