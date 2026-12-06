# Abuse signals count over the last hour, not the clock hour

Status: accepted, 6 Dec 2026. Reviewed by two fresh-context reviewers (design, scope); their findings are folded in.

## Why

The credential-stuffing signals (`site/content/docs/operations/protection.mdx`) count in fixed one-hour windows: a
counter's key ends in `now / 3600`, and every read looks only at the current window
(`crates/api/src/protection.rs`, `window_index()`). At the top of each clock hour (UTC, so predictable) every count
starts again from zero.

That gives an attacker a free reset. S2 goes soft at 4 distinct addresses failing against one account, and at soft it
forces the second factor (`recent_failures`) and tells the holder (`many_ips_failed`). An attacker who sends 3 failures
from 3 addresses at 10:59 and 3 more from 3 new addresses at 11:01 has failed from 6 addresses in two minutes and never
trips it. The same holds for S1 and S3 (many accounts failing from one address or device), S4 (wrong codes for one
account) and S6 (identifiers asked about from one address). Tests hit the same edge: #40 had to make one wait out the
last half minute of an hour.

## Design

Two kinds of counter, two treatments.

### The distinct signals are exact: a set of last-seen times

S1, S2, S3 and S6 count distinct things (accounts per address, addresses per account, accounts per device, identifiers
per address). Each becomes one sorted set per key, `prot:<kind>:<key>` (no window in the name), holding each member with
the time it was last seen. "Distinct in the last hour" is then exact: the members whose time is within the last 3600
seconds.

- **Write** (`CacheStore::recent_add(key, member, now, span, cap)`): one Lua script on `KEYS[1]` only, so it works on
  Dragonfly, which refuses scripts that build keys. It drops members older than `now − span`, sets the member's time to
  `now` if it is present (never moving it back) or adds it if the set holds fewer than `cap` (50) members, sets the
  key's TTL to `span`, and returns the size. One round trip, as today.
- **Read** (`CacheStore::recent_count(key, now, span)`): `ZCOUNT key (now−span +inf`.
- Memory is bounded per member exactly as today (cap 50); a key dies an hour after its last write.
- Times are the application's clock in whole seconds, passed in, so every instance agrees as far as their clocks do.

### The plain counters are a weighted estimate

`ip_fail`, `ip_ok`, `dev_fail`, `dev_ok` (the failure-to-success ratio of S1 and S3's hard level) and `otp_fail` (S4)
count events, and an exact per-event log would cost memory per event. They keep their fixed-window keys and are read
as the usual sliding-window estimate: with `e` the seconds since the current window began,
`current + ceil(previous × (3600 − e) / 3600)`, in `u128`. Both windows come back in one `MGET`. If that read fails the
signal reads 0, as today.

- **Rounding up** means the top of the hour never loses a count: 4 events split 2 and 2 across it still read 4 just
  after it. A previous-window event counts as at least 1 until the current window ends.
- **The bound.** The estimate is never below the current window and is within one previous-window count of the true
  last-hour count. It closes short bursts across the boundary (the 10:59/11:01 case), but a patient attacker who puts
  `T − 1` events at the very end of one window and `T − 2` at the very end of the next still reads `T − 1`: S4 can let
  up to about `2T − 3` wrong codes through in an hour, against `2T − 2` today. S4 only ever delays a send, and the
  per-identifier lockout of wrong codes still applies; the exact treatment is kept for the distinct signals, which
  carry the alerts and the forced second factor.
- The arithmetic is a pure function in `lullaby_common::protection`, `sliding(current, previous, elapsed_secs)`, with
  unit tests, beside the thresholds.

### Everything reads one clock

A pre-check or recorder reads `now` once and derives the window, the weight and the set cut-off from it.

## What changes for people

Thresholds, levels, decisions, audit events and key derivation do not change, and no public name does (error code,
header name, claim, metric, audit key). What does:

- **Signals last an hour after the events, not until the clock hour ends.** S2 stays soft while 4 distinct addresses
  have failed in the last 60 minutes. So `recent_failures` forces the second factor, and `signed_in_after_failures`
  tells the holder about a correct sign-in, for up to an hour after the fourth failure, where before they stopped at
  the top of the hour. The holder alert's own one-per-hour de-duplication is unchanged.
- **Retry-After on a hard-level refusal** (S1 or S3, a failing credential only) was the seconds left in the clock hour.
  The hard level now lasts until the distinct count drops, at most an hour after the latest failure, so Retry-After
  becomes 3600: an upper bound that holds unless failures continue. A correct credential is still never refused.
- **The rollout resets the distinct signals once.** The new sorted-set keys start empty; the old per-window sets expire
  within two hours. During a rolling deploy, old and new instances count S1, S2, S3 and S6 in different keys for a few
  minutes.

A pre-1.0 security fix, so no switch; the changelog's Behaviour section carries the advisory.

## Docs and comments

- `site/content/docs/operations/protection.mdx`: "counted in fixed windows" becomes "counted over the last hour"; the
  `recent_failures` row says "in the last hour".
- `crates/api/src/protection.rs`: the module doc and the `COUNTER_TTL_SECS` comment.

## Not in scope

- The platform signals: S5 (five-minute buckets against the previous hour's median) and S7 (SMS sends per clock hour
  against a ceiling, whose hourly reset is the budget's definition). They alert operators and refuse nobody except
  S7's ceiling.
- The per-route rate limits (`site/content/docs/operations/rate-limiting.mdx`): traffic limits where a burst at the
  boundary is expected; and the lockout book in Postgres.
- Redis Cluster: the counters' two-window `MGET` would cross slots. Nothing in the repo runs a cluster.

## Tests

- Unit (`lullaby_common::protection`): `sliding` gives the previous window full weight at `e = 0`, rounds up, ignores a
  zero previous window, clamps `e` to the window, and does not overflow.
- Cache (`test_support`, replacing the `distinct_add` tests): `recent_add` counts a member once, keeps the cap, drops
  members older than the span, never moves a time back, and declares only `KEYS[1]`; `recent_count` agrees with it.
- Cache-backed (`protection_tests.rs`): distinct members recorded 59 minutes ago still trip S1 and S2 (and the holder
  alert), ones recorded 61 minutes ago do not; a large `otp_fail` count in the previous window trips S4 at any time of
  the hour. The recorders and reads take an explicit `now` internally so the tests can write in the past.
- `adaptive_mfa` drops the wait added in #40: the S2 test passes whatever the time.
