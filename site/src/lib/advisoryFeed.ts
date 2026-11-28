import type { FeedHealth } from '@/api/client'

export function advisoryFeedTone(health: FeedHealth, now = Date.now()): 'failing' | 'stale' | 'catching-up' | 'healthy' {
  if (health.error || health.failed > 0) return 'failing'
  const interval = (health.interval_seconds && health.interval_seconds > 0 ? health.interval_seconds : 900) * 1000
  const sweptAt = Date.parse(health.at)
  if (!Number.isFinite(sweptAt) || now - sweptAt > 4 * interval) return 'stale'
  if ((health.pending ?? 0) > 0) return 'catching-up'
  return 'healthy'
}
