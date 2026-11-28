import { describe, expect, it } from 'vitest'

import type { FeedHealth } from '@/api/client'
import { advisoryFeedTone } from './advisoryFeed'

const now = Date.parse('2026-11-28T20:00:00Z')
const health: FeedHealth = {
  at: '2026-11-28T19:59:00Z', revision: 'fixture', seen: 0, stored: 0,
  queued: 0, revised: 0, withdrawn: 0, failed: 0, queued_ids: [],
}

describe('advisory feed health', () => {
  it('does not label a failed record healthy even with an old backend lacking error text', () => {
    expect(advisoryFeedTone({ ...health, failed: 1 }, now)).toBe('failing')
  })
  it('reports fresh backlog as catching up instead of healthy', () => {
    expect(advisoryFeedTone({ ...health, pending: 20_000 }, now)).toBe('catching-up')
  })
  it('keeps a quiet, recently completed poll healthy', () => {
    expect(advisoryFeedTone(health, now)).toBe('healthy')
  })
  it('does not label a missing last sweep healthy', () => {
    expect(advisoryFeedTone({ ...health, at: '' }, now)).toBe('stale')
  })
  it('uses the configured cadence instead of assuming every feed polls every fifteen minutes', () => {
    const old = { ...health, at: '2026-11-28T18:00:00Z' }
    expect(advisoryFeedTone(old, now)).toBe('stale')
    expect(advisoryFeedTone({ ...old, interval_seconds: 3600 }, now)).toBe('healthy')
  })
})
