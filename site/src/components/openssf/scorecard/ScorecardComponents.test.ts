import { describe, expect, it } from 'vitest'
import { createSSRApp, h } from 'vue'
import { renderToString } from 'vue/server-renderer'

import ScorecardBadge from './ScorecardBadge.vue'
import ScorecardCheckStrip from './ScorecardCheckStrip.vue'
import ScorecardPanel from './ScorecardPanel.vue'
import ScorecardStateNote from './ScorecardStateNote.vue'
import ScorecardSummaryStrip from './ScorecardSummaryStrip.vue'
import ScorecardTrend from './ScorecardTrend.vue'

describe('Scorecard components', () => {
  it('renders ScorecardBadge without title collision and with distinct band styling', async () => {
    const weakHtml = await renderToString(createSSRApp({
      render: () => h(ScorecardBadge, {
        interactive: true,
        scorecard: { status: 'ok', score: 2.1, scored_at: '2026-12-01T00:00:00Z' },
      }),
    }))
    expect(weakHtml).toContain('2.1')
    expect(weakHtml).toContain('border-dashed')
    expect(weakHtml).not.toContain('title=')
    expect(weakHtml).toContain('OpenSSF Scorecard 2.1 of 10, weak')

    const mdHtml = await renderToString(createSSRApp({
      render: () => h(ScorecardBadge, {
        size: 'md',
        scorecard: { status: 'ok', score: 8.6, scored_at: '2026-12-01T00:00:00Z' },
      }),
    }))
    expect(mdHtml).toContain('stroke-dasharray="6.8 81.2"')

    const missingHtml = await renderToString(createSSRApp({
      render: () => h(ScorecardBadge, {
        scorecard: { status: 'not_found', project_key: 'github.com/acme/lib' },
      }),
    }))
    expect(missingHtml).toContain('OpenSSF Scorecard: Not published')
  })

  it('groups check strip by risk tier and renders accessible text summary', async () => {
    const html = await renderToString(createSSRApp({
      render: () => h(ScorecardCheckStrip, {
        checks: [
          { name: 'License', score: 10 },
          { name: 'Dangerous-Workflow', score: 0, reason: 'untrusted trigger' },
          { name: 'Fuzzing', score: -1, reason: 'not fuzzed' },
        ],
      }),
    }))
    expect(html).toContain('Dangerous-Workflow (Critical): 0 of 10')
    expect(html).toContain('Fuzzing (Medium): not applicable')
    expect(html).toContain('License (Low): 10 of 10')
  })

  it('renders ScorecardPanel with weak checks first, N/A disclosure, and attribution', async () => {
    const html = await renderToString(createSSRApp({
      render: () => h(ScorecardPanel, {
        scorecard: {
          status: 'ok',
          project_key: 'github.com/expressjs/express',
          score: 7.4,
          scored_commit: 'a1b2c3d4',
          scorecard_version: 'v5.1.1',
          scored_at: '2026-12-01T00:00:00Z',
          checks: [
            { name: 'Token-Permissions', score: 0, reason: 'top-level write' },
            { name: 'Branch-Protection', score: 3, reason: 'admin token missing' },
            { name: 'Maintained', score: 10, reason: 'active' },
            { name: 'Fuzzing', score: -1, reason: 'not fuzzed' },
          ],
        },
      }),
    }))
    expect(html).toContain('Needs attention (2)')
    expect(html).toContain('Token-Permissions')
    expect(html).toContain('often under-reports Branch-Protection')
    expect(html).toContain('Show all 3 evaluated checks')
    expect(html).toContain('Not applicable (1)')
    expect(html).toContain('OpenSSF Scorecard reports')
    expect(html).toContain('a1b2c3d')
  })

  it('renders ScorecardTrend step path and ScorecardStateNote for non-score states', async () => {
    const trendHtml = await renderToString(createSSRApp({
      render: () => h(ScorecardTrend, {
        history: [
          { scored_at: '2026-11-01T00:00:00Z', score: 7.9, check_scores: { 'Code-Review': 8 } },
          { scored_at: '2026-12-01T00:00:00Z', score: 6.4, check_scores: { 'Code-Review': 3 } },
        ],
      }),
    }))
    expect(trendHtml).toContain('Score trend (2 changes)')
    expect(trendHtml).toContain('7.9 → 6.4')

    const noteHtml = await renderToString(createSSRApp({
      render: () => h(ScorecardStateNote, {
        scorecard: { status: 'unknown_source' },
      }),
    }))
    expect(noteHtml).toContain('Unknown source repository')
  })

  it('renders ScorecardSummaryStrip with weak direct split and inactive (90d) wording', async () => {
    const html = await renderToString(createSSRApp({
      render: () => h(ScorecardSummaryStrip, {
        filters: {},
        showRelationshipSplit: true,
        summary: {
          total: 10,
          hasAnyScorecardSignal: true,
          scored: 8,
          weak: 2,
          weakDirect: 1,
          weakIndirect: 1,
          fair: 3,
          strong: 3,
          maintainedZero: 2,
          dangerousWorkflowZero: 1,
          notPublished: 2,
          pending: 0,
          unknownSource: 0,
          unsupported: 0,
          notEvaluated: 0,
          weakCheckCounts: [],
        },
      }),
    }))
    expect(html).toContain('OpenSSF Scorecard:')
    expect(html).toContain('1 weak direct')
    expect(html).toContain('1 weak indirect')
    expect(html).toContain('2 inactive (90d)')
    expect(html).toContain('1 dangerous workflow')
    expect(html).toContain('2 not published')
    expect(html).not.toContain('unmaintained')
  })
})
