/**
 * Permissions sync in the console: the optional OpenFGA mirror, operated without curl. The page
 * (`pages/dashboard/PermissionsSync.tsx`) is thin; the shapes of the server's answers, how a run
 * reads, which relations are the risk and when polling has seen the new run live here, so they are
 * tested without a DOM. Server side: `crates/api/src/handlers/authz_admin.rs`; the mapping and the
 * order to turn the mirror on are in `site/content/docs/operations/openfga.mdx`. The page shows only when the
 * server has the mirror configured (it names the `authz.*` capabilities only then).
 */
import type { TagTone } from '@/components/soft/soft-kit'
import type { StepUpPurpose } from '@/lib/api/console'

/** Both the retry and the reconcile need this step-up purpose and the console role Admin. */
export const REPAIR_PURPOSE: StepUpPurpose = 'console_authz_repair'
/** The capabilities (`GET /admin/console-roles`): the page and the buttons that change something. */
export const READ_CAPABILITY = 'authz.read'
export const REPAIR_CAPABILITY = 'authz.repair'

/** How often the page asks for the new run, and how long it waits before it says so. */
export const POLL_INTERVAL_MS = 2000
export const POLL_GIVE_UP_MS = 120_000
/** Detail rows shown at once; the server stores at most 500 keys' tuples. */
export const DETAIL_ROWS_SHOWN = 100

export type RunMode = 'dry_run' | 'report' | 'apply'

export interface ReconcileRun {
  id: number
  trigger: 'scheduled' | 'admin' | string
  mode: RunMode | string
  started_at: string
  finished_at: string
  keys_checked: number
  keys_drifted: number
  tuples_to_write: number
  tuples_to_delete: number
  error: string | null
}

export interface FailedOutboxRow {
  id: number
  /** `membership`, `organization` or `global_roles`. */
  kind: 'membership' | 'organization' | 'global_roles' | string
  organization_id: string | null
  user_id: string | null
  attempts: number
  last_error: string | null
  last_attempt_at: string | null
}

/** `GET /admin/authz/outbox`. */
export interface OutboxStatus {
  /** Whether the server has an OpenFGA mirror configured (`[openfga]`). */
  configured: boolean
  pending: number
  processing: number
  failed: number
  writer_enabled: boolean
  reconcile_apply: boolean
  reconcile: {
    last: ReconcileRun | null
    last_unclean_at: string | null
    first_run_at: string | null
  }
  /** The newest failed rows (at most 50); `failed` is the total. */
  failed_rows: FailedOutboxRow[]
}

export interface RelationGroup {
  relation: string
  would_write: number
  would_delete: number
}

export interface DriftTuple {
  key_kind: string
  organization_id: string | null
  user_id: string | null
  /** `write` or `delete`. */
  action: 'write' | 'delete' | string
  relation: string
  object: string
  user: string
}

/** `GET /admin/authz/reconcile/runs/:id` (`latest` for the newest). */
export interface ReconcileReport {
  run: ReconcileRun
  groups: RelationGroup[]
  detail: { key_cap: number; truncated: boolean; tuples: DriftTuple[] }
}

/** The server sends groups largest deletes first; sort again so the page does not depend on it. */
export function sortGroups(groups: readonly RelationGroup[]): RelationGroup[] {
  return [...groups].sort((a, b) =>
    b.would_delete - a.would_delete || b.would_write - a.would_write || a.relation.localeCompare(b.relation))
}

/** "role#assignee: would delete 37, write 0". Deletes come first: they are the risk. */
export function groupSentence(g: RelationGroup): string {
  return `would delete ${g.would_delete}, write ${g.would_write}`
}

/** What a mode means to the person reading a run. */
export function modeLabel(mode: string): { label: string; tone: TagTone; meaning: string } {
  switch (mode) {
    case 'dry_run':
      return { label: 'Report-only check', tone: 'blue', meaning: 'Read OpenFGA and changed nothing.' }
    case 'report':
      return { label: 'Report', tone: 'neutral', meaning: 'The mirror compared and queued nothing, because apply is off.' }
    case 'apply':
      return { label: 'Applied', tone: 'warning', meaning: 'The drift it found was queued for the worker to write.' }
    default:
      return { label: mode, tone: 'neutral', meaning: '' }
  }
}

export function kindLabel(kind: string): string {
  switch (kind) {
    case 'membership': return 'Membership'
    case 'organization': return 'Organization links'
    case 'global_roles': return 'Global roles'
    default: return kind
  }
}

/** The first eight characters of an id, as the other console pages show one. */
export const shortId = (id: string | null | undefined): string => (id ? id.slice(0, 8) : '-')

/** A run that is not older than the one the page already showed before the check started. */
export function isNewRun(latestId: number | null | undefined, baselineId: number | null): boolean {
  if (latestId == null) return false
  return baselineId == null || latestId > baselineId
}

/** Whether applying is safe to turn on, in words, from the latest run alone. */
export function runVerdict(run: ReconcileRun): { tone: 'positive' | 'warning' | 'error'; text: string } {
  if (run.error) return { tone: 'error', text: `The run failed: ${run.error}` }
  if (run.tuples_to_delete > 0) {
    return { tone: 'warning', text: `Applying would delete ${run.tuples_to_delete} tuples. Read the groups below first.` }
  }
  if (run.keys_drifted > 0) {
    return { tone: 'warning', text: `${run.keys_drifted} keys differ; nothing would be deleted.` }
  }
  return { tone: 'positive', text: 'OpenFGA and the tables agree.' }
}

/** The steps from `site/content/docs/operations/openfga.mdx` "Turning the mirror on", in plain words. Read-only text. */
export const WRITER_CHECKLIST: ReadonlyArray<{ title: string; detail: string }> = [
  {
    title: 'Run the report-only check with the writer still off',
    detail: 'Configure [openfga] with write = false. The check reads OpenFGA and changes nothing; its groups say what the mirror would write and delete.',
  },
  {
    title: 'Review every delete',
    detail: "A delete is a tuple under a relation the mirror owns (organization owner, admin, member, parent; role assignee) that the tables don't hold. Applying would remove it.",
  },
  {
    title: 'Fix the tables or the store',
    detail: 'Give people the memberships and global roles they should have here, or remove from OpenFGA what should not be there, until only the right deletes are left.',
  },
  {
    title: 'Check again, and repeat',
    detail: 'Run the check again after each change, until the only deletes left are tuples that should go.',
  },
  {
    title: 'Turn the writer on with apply off',
    detail: 'Set write = true and leave reconcile_apply = false, then restart. Every key is queued once and changes reach OpenFGA from then on; reconciles still only report. Watch a day of runs.',
  },
  {
    title: 'Turn apply on last',
    detail: "Set reconcile_apply = true only once a run shows nothing you don't want deleted.",
  },
]
