import { describe, expect, it } from 'vitest'
import {
  groupSentence, isNewRun, modeLabel, runVerdict, sortGroups, WRITER_CHECKLIST, type ReconcileRun,
} from './permissionsSync'

const run = (over: Partial<ReconcileRun> = {}): ReconcileRun => ({
  id: 1, trigger: 'admin', mode: 'dry_run', started_at: '2026-11-06T10:00:00Z', finished_at: '2026-11-06T10:00:05Z',
  keys_checked: 100, keys_drifted: 0, tuples_to_write: 0, tuples_to_delete: 0, error: null, ...over,
})

describe('sortGroups', () => {
  it('puts the largest deletes first, then writes, then the name', () => {
    const sorted = sortGroups([
      { relation: 'clinic#owner', would_write: 9, would_delete: 0 },
      { relation: 'platform:treato#creator', would_write: 0, would_delete: 4 },
      { relation: 'platform:treato#doctor', would_write: 0, would_delete: 37 },
      { relation: 'clinic#admin', would_write: 9, would_delete: 0 },
    ])
    expect(sorted.map((g) => g.relation)).toEqual([
      'platform:treato#doctor', 'platform:treato#creator', 'clinic#admin', 'clinic#owner',
    ])
  })

  it('does not change the list it was given', () => {
    const groups = [{ relation: 'a', would_write: 0, would_delete: 1 }, { relation: 'b', would_write: 0, would_delete: 2 }]
    sortGroups(groups)
    expect(groups[0].relation).toBe('a')
  })
})

describe('reading a run', () => {
  it('says deletes first', () => {
    expect(groupSentence({ relation: 'platform:treato#doctor', would_write: 0, would_delete: 37 })).toBe('would delete 37, write 0')
  })

  it('calls a dry run report-only and says it changed nothing', () => {
    expect(modeLabel('dry_run')).toMatchObject({ label: 'Report-only check', meaning: expect.stringContaining('changed nothing') })
  })

  it('warns on deletes, is calm on a clean run and shows a failed run\'s error', () => {
    expect(runVerdict(run({ tuples_to_delete: 37, keys_drifted: 20 })).tone).toBe('warning')
    expect(runVerdict(run({ keys_drifted: 3, tuples_to_write: 3 })).text).toMatch(/nothing would be deleted/)
    expect(runVerdict(run())).toEqual({ tone: 'positive', text: 'OpenFGA and the tables agree.' })
    expect(runVerdict(run({ error: 'openfga unreachable' }))).toEqual({ tone: 'error', text: 'The run failed: openfga unreachable' })
  })
})

describe('isNewRun', () => {
  it('is new only when it is newer than what the page showed before the check', () => {
    expect(isNewRun(5, 5)).toBe(false)
    expect(isNewRun(6, 5)).toBe(true)
    expect(isNewRun(1, null)).toBe(true)
    expect(isNewRun(undefined, null)).toBe(false)
  })
})

describe('the writer checklist', () => {
  it('follows the doc: check, review deletes, backfill, repeat, writer on with apply off, apply last', () => {
    expect(WRITER_CHECKLIST).toHaveLength(6)
    expect(WRITER_CHECKLIST[4].detail).toMatch(/AUTHZ_WRITER_ENABLED=true/)
    expect(WRITER_CHECKLIST[5].title).toMatch(/apply on last/i)
  })
})
