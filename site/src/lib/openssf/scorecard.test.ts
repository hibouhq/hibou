import { describe, expect, it } from 'vitest'

import {
  OPENSSF_CHECK_FILTER_KEY,
  OPENSSF_SCORE_FILTER_KEY,
  OPENSSF_SCORE_VALUE_PATTERN,
  OPENSSF_SORT_KEY,
  checkDocUrl,
  checkRiskTier,
  compareByPosture,
  describeOpenSSFCheckValue,
  describeOpenSSFScoreValue,
  extractDirectParents,
  isScorecardStale,
  matchesPostureFilter,
  openssfFilterCounts,
  openssfFilterDefs,
  scorecardBand,
  sortChecksByRisk,
  summarizeComponentPosture,
  unscoredStartIndex,
  weakestEvaluatedChecks,
} from './scorecard'

describe('scorecard helpers', () => {
  it('classifies bands and missing states without collapsing missing into zero', () => {
    expect(scorecardBand({ status: 'ok', score: 8.6 })).toBe('strong')
    expect(scorecardBand({ status: 'ok', score: 5.2 })).toBe('fair')
    expect(scorecardBand({ status: 'ok', score: 2.1 })).toBe('weak')
    expect(scorecardBand({ status: 'not_found' })).toBe('not_published')
    expect(scorecardBand({ status: 'pending' })).toBe('pending')
    expect(scorecardBand({ status: 'unknown_source' })).toBe('unknown_source')
    expect(scorecardBand({ status: 'unsupported_host' })).toBe('unsupported_host')
    expect(scorecardBand(undefined)).toBe('not_evaluated')
  })

  it('sorts scored rows before unscored rows in both asc and desc order', () => {
    const rows = [
      { name: 'no-source', signals: { in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '', scorecard: { status: 'unknown_source' as const } } },
      { name: 'strong', signals: { in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '', scorecard: { status: 'ok' as const, score: 8.6 } } },
      { name: 'weak', signals: { in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '', scorecard: { status: 'ok' as const, score: 2.1 } } },
      { name: 'not-pub', signals: { in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '', scorecard: { status: 'not_found' as const } } },
    ]

    const asc = [...rows].sort((a, b) => compareByPosture(a, b, 'asc')).map((r) => r.name)
    expect(asc).toEqual(['weak', 'strong', 'not-pub', 'no-source'])

    const desc = [...rows].sort((a, b) => compareByPosture(a, b, 'desc')).map((r) => r.name)
    expect(desc).toEqual(['strong', 'weak', 'not-pub', 'no-source'])
  })

  it('orders checks by OpenSSF risk tier and filters weakest evaluated checks', () => {
    const checks = [
      { name: 'License', score: 10 },
      { name: 'Fuzzing', score: -1, reason: 'not fuzzed' },
      { name: 'Dangerous-Workflow', score: 0, reason: 'untrusted trigger' },
      { name: 'Maintained', score: 2, reason: 'low activity' },
    ]

    expect(checkRiskTier('Dangerous-Workflow')).toBe('critical')
    expect(checkRiskTier('Future-Check')).toBe('other')
    expect(sortChecksByRisk(checks).map((c) => c.name)).toEqual([
      'Dangerous-Workflow',
      'Maintained',
      'Fuzzing',
      'License',
    ])
    expect(weakestEvaluatedChecks(checks, 2).map((c) => c.name)).toEqual([
      'Dangerous-Workflow',
      'Maintained',
    ])
  })

  it('detects stale scorecards, filters by posture/weak-check, and summarizes counts', () => {
    const oldDate = new Date(Date.now() - 60 * 86_400_000).toISOString()
    expect(isScorecardStale({ status: 'ok', score: 8.0, scored_at: oldDate })).toBe(true)

    const comp = {
      relationship: 'direct' as const,
      signals: {
        in_cooldown: false,
        deprecated: false,
        low_usage: false,
        unpublished: false,
        source: 'deps.dev',
        fetched_at: '',
        scorecard: {
          status: 'ok' as const,
          score: 2.4,
          scored_at: oldDate,
          checks: [{ name: 'Maintained', score: 0 }, { name: 'Code-Review', score: 7 }],
        },
      },
    }

    expect(matchesPostureFilter(comp, ['weak'], ['maintained'])).toBe(true)
    expect(matchesPostureFilter(comp, ['inactive'], [])).toBe(true)
    expect(matchesPostureFilter(comp, ['unmaintained'], [])).toBe(true)
    expect(matchesPostureFilter(comp, ['>=2.4'], [])).toBe(true)
    expect(matchesPostureFilter(comp, ['>=5.3'], [])).toBe(false)
    expect(matchesPostureFilter(comp, ['<3'], [])).toBe(true)
    expect(matchesPostureFilter(comp, ['=2.4'], [])).toBe(true)
    expect(matchesPostureFilter(comp, ['any'], [])).toBe(true)
    expect(matchesPostureFilter(comp, [], ['maintained=0'])).toBe(true)
    expect(matchesPostureFilter(comp, [], ['code-review>=7'])).toBe(true)
    expect(matchesPostureFilter(comp, [], ['code-review<5'])).toBe(false)
    expect(matchesPostureFilter({ signals: { in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '', scorecard: { status: 'not_found' } } }, ['>=0'], [])).toBe(false)
    expect(OPENSSF_SCORE_VALUE_PATTERN.test('>=5.3')).toBe(true)
    expect(OPENSSF_SCORE_VALUE_PATTERN.test('>=12')).toBe(false)
    expect(describeOpenSSFScoreValue('>=5.3')?.title).toContain('at least 5.3')
    expect(matchesPostureFilter(comp, ['dangerous-workflow'], [])).toBe(false)
    expect(matchesPostureFilter({
      signals: {
        in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '',
        scorecard: { status: 'ok', score: 3.0, checks: [{ name: 'Maintained', score: 2 }, { name: 'Dangerous-Workflow', score: 0 }] },
      },
    }, ['unmaintained'], [])).toBe(false)
    expect(matchesPostureFilter({
      signals: {
        in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '',
        scorecard: { status: 'ok', score: 3.0, checks: [{ name: 'Maintained', score: 2 }, { name: 'Dangerous-Workflow', score: 0 }] },
      },
    }, ['dangerous-workflow'], [])).toBe(true)
    expect(matchesPostureFilter(comp, ['stale'], [])).toBe(true)
    expect(matchesPostureFilter(comp, ['strong'], [])).toBe(false)

    const summary = summarizeComponentPosture([comp])
    expect(summary.weakDirect).toBe(1)
    expect(summary.maintainedZero).toBe(1)
    expect(summary.weakCheckCounts[0]).toEqual({ name: 'Maintained', slug: 'maintained', count: 1 })
  })

  it('builds OpenSSF filter definitions, counts, hover descriptions, and unscored divider index', () => {
    const summary = summarizeComponentPosture([
      {
        relationship: 'direct',
        signals: {
          in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '',
          scorecard: { status: 'ok', score: 3.1, checks: [{ name: 'Maintained', score: 0 }] },
        },
      },
      {
        relationship: 'indirect',
        signals: {
          in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '',
          scorecard: { status: 'not_found' },
        },
      },
    ])

    const defs = openssfFilterDefs(summary)
    expect(defs.map((d) => d.key)).toEqual([OPENSSF_SCORE_FILTER_KEY, OPENSSF_CHECK_FILTER_KEY])
    expect(openssfFilterCounts(summary)).toEqual({ [OPENSSF_CHECK_FILTER_KEY]: { maintained: 1 } })
    expect(describeOpenSSFScoreValue('inactive')?.title).toContain('90 days')
    expect(describeOpenSSFCheckValue('maintained=0')?.title).toBe('Maintained equal to 0 / 10')
    expect(describeOpenSSFCheckValue('code-review>=7')?.title).toBe('Code-Review at least 7 / 10')
    expect(describeOpenSSFCheckValue('maintained')?.title).toBe('Maintained < 5 / 10')

    const rows = [
      { signals: { in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '', scorecard: { status: 'ok' as const, score: 8.1 } } },
      { signals: { in_cooldown: false, deprecated: false, low_usage: false, unpublished: false, source: 'deps.dev', fetched_at: '', scorecard: { status: 'not_found' as const } } },
    ]
    expect(unscoredStartIndex(rows, OPENSSF_SORT_KEY)).toBe(1)
    expect(unscoredStartIndex(rows, 'vulns')).toBe(-1)
  })

  it('builds check documentation URLs and extracts direct parents from usage chains', () => {
    expect(checkDocUrl('Token-Permissions', 'v5.1.1')).toBe('https://github.com/ossf/scorecard/blob/v5.1.1/docs/checks.md#token-permissions')
    expect(extractDirectParents([['root', 'express', 'qs'], ['root', 'koa', 'qs']], 'qs')).toEqual(['express', 'koa'])
  })
})
