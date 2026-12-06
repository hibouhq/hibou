import type { ComponentScorecard, ComponentSignals, ComponentWithVulns, ScorecardCheck } from '@/api/client'
import { safeHref } from '@/lib/safeUrl'

export type ScorecardBand =
  | 'strong'
  | 'fair'
  | 'weak'
  | 'not_published'
  | 'pending'
  | 'unknown_source'
  | 'unsupported_host'
  | 'error'
  | 'not_evaluated'

export type ScorecardRiskTier = 'critical' | 'high' | 'medium' | 'low' | 'other'

export const SCORECARD_STRONG_MIN = 7.0
export const SCORECARD_FAIR_MIN = 4.0
export const SCORECARD_DEPENDENCY_STALE_DAYS = 45

const RISK_ORDER: Record<ScorecardRiskTier, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  other: 4,
}

export const SCORECARD_CHECK_RISK: Record<string, Exclude<ScorecardRiskTier, 'other'>> = {
  'Dangerous-Workflow': 'critical',
  'Webhooks': 'critical',
  'Binary-Artifacts': 'high',
  'Branch-Protection': 'high',
  'Code-Review': 'high',
  'Dependency-Update-Tool': 'high',
  'Maintained': 'high',
  'Signed-Releases': 'high',
  'Token-Permissions': 'high',
  'Vulnerabilities': 'high',
  'Fuzzing': 'medium',
  'Packaging': 'medium',
  'Pinned-Dependencies': 'medium',
  'SAST': 'medium',
  'Security-Policy': 'medium',
  'CI-Tests': 'low',
  'CII-Best-Practices': 'low',
  'Contributors': 'low',
  'License': 'low',
}

export const RISK_TIER_LABELS: Record<ScorecardRiskTier, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  other: 'Other',
}

export function checkRiskTier(name: string): ScorecardRiskTier {
  return SCORECARD_CHECK_RISK[name] ?? 'other'
}

export function hasScore(scorecard?: ComponentScorecard | null): scorecard is ComponentScorecard & { score: number } {
  return Boolean(scorecard && typeof scorecard.score === 'number' && !Number.isNaN(scorecard.score) && (scorecard.status === 'ok' || scorecard.status === 'error'))
}

export function scorecardBand(scorecard?: ComponentScorecard | null): ScorecardBand {
  if (!scorecard) {
    return 'not_evaluated'
  }
  if (hasScore(scorecard)) {
    if (scorecard.score >= SCORECARD_STRONG_MIN) return 'strong'
    if (scorecard.score >= SCORECARD_FAIR_MIN) return 'fair'
    return 'weak'
  }
  switch (scorecard.status) {
    case 'not_found':
      return 'not_published'
    case 'pending':
      return 'pending'
    case 'unknown_source':
      return 'unknown_source'
    case 'unsupported_host':
      return 'unsupported_host'
    case 'error':
      return 'error'
    default:
      return 'not_evaluated'
  }
}

export function scorecardBandLabel(band: ScorecardBand): string {
  switch (band) {
    case 'strong': return 'Strong'
    case 'fair': return 'Fair'
    case 'weak': return 'Weak'
    case 'not_published': return 'Not published'
    case 'pending': return 'Queued'
    case 'unknown_source': return 'Unknown source'
    case 'unsupported_host': return 'Unsupported host'
    case 'error': return 'Fetch failed'
    case 'not_evaluated': return 'Not evaluated'
  }
}

export function scorecardAgeDays(scorecard?: ComponentScorecard | null, nowMs = Date.now()): number | null {
  const iso = scorecard?.scored_at
  if (!iso) return null
  const ms = new Date(iso).getTime()
  if (Number.isNaN(ms)) return null
  return Math.max(0, Math.floor((nowMs - ms) / 86_400_000))
}

export function isScorecardStale(scorecard?: ComponentScorecard | null, maxAgeDays = SCORECARD_DEPENDENCY_STALE_DAYS, nowMs = Date.now()): boolean {
  if (!hasScore(scorecard)) return false
  const days = scorecardAgeDays(scorecard, nowMs)
  return days !== null && days > maxAgeDays
}

export function sortChecksByRisk(checks: ScorecardCheck[] | undefined): ScorecardCheck[] {
  if (!checks?.length) return []
  return [...checks].sort((a, b) => {
    const rankDiff = RISK_ORDER[checkRiskTier(a.name)] - RISK_ORDER[checkRiskTier(b.name)]
    if (rankDiff !== 0) return rankDiff
    return a.name.localeCompare(b.name)
  })
}

export function weakestEvaluatedChecks(checks: ScorecardCheck[] | undefined, limit = 3): ScorecardCheck[] {
  if (!checks?.length) return []
  return [...checks]
    .filter((check) => check.score >= 0)
    .sort((a, b) => {
      if (a.score !== b.score) return a.score - b.score
      const riskDiff = RISK_ORDER[checkRiskTier(a.name)] - RISK_ORDER[checkRiskTier(b.name)]
      if (riskDiff !== 0) return riskDiff
      return a.name.localeCompare(b.name)
    })
    .slice(0, limit)
}

export function isCrawlBranchProtectionCaveat(check: ScorecardCheck): boolean {
  if (check.name !== 'Branch-Protection' || check.score < 0 || check.score > 3) return false
  const reason = (check.reason ?? '').toLowerCase()
  return reason.includes('admin') || reason.includes('token') || reason.includes('branch protection') || check.score <= 3
}

export function checkDocUrl(checkName: string, scorecardVersion?: string): string {
  const ref = scorecardVersion && /^v?\d+\.\d+\.\d+$/.test(scorecardVersion.trim())
    ? (scorecardVersion.trim().startsWith('v') ? scorecardVersion.trim() : `v${scorecardVersion.trim()}`)
    : 'main'
  const anchor = checkName.trim().toLowerCase()
  return `https://github.com/ossf/scorecard/blob/${encodeURIComponent(ref)}/docs/checks.md#${encodeURIComponent(anchor)}`
}

export function scorecardViewerUrl(projectKey?: string): string | undefined {
  if (!projectKey) return undefined
  return `https://scorecard.dev/viewer/?uri=${encodeURIComponent(projectKey)}`
}

export function projectRepoUrl(projectKey?: string): string | undefined {
  if (!projectKey) return undefined
  return safeHref(`https://${projectKey}`)
}

export function projectKeyFromSignals(signals?: ComponentSignals | null): string | undefined {
  if (signals?.scorecard?.project_key) return signals.scorecard.project_key
  const raw = signals?.source_repo?.trim()
  if (!raw) return undefined
  const withScheme = raw.includes('://') ? raw : `https://${raw}`
  try {
    const parsed = new URL(withScheme)
    if (parsed.hostname.toLowerCase() !== 'github.com') return undefined
    const segments = parsed.pathname.replace(/^\/+|\/+$/g, '').split('/')
    if (segments.length < 2 || !segments[0] || !segments[1]) return undefined
    const owner = segments[0].toLowerCase()
    const repo = segments[1].replace(/\.git$/i, '').toLowerCase()
    return `github.com/${owner}/${repo}`
  } catch {
    return undefined
  }
}

export function scorecardAriaLabel(scorecard?: ComponentScorecard | null, staleDays = SCORECARD_DEPENDENCY_STALE_DAYS): string {
  const band = scorecardBand(scorecard)
  if (!hasScore(scorecard)) {
    return `OpenSSF Scorecard: ${scorecardBandLabel(band)}`
  }
  const age = scorecardAgeDays(scorecard)
  const ageText = age === null ? '' : age === 0 ? ', scored today' : age === 1 ? ', scored yesterday' : `, scored ${age} days ago`
  const staleText = isScorecardStale(scorecard, staleDays) ? ', stale' : ''
  return `OpenSSF Scorecard ${scorecard.score.toFixed(1)} of 10, ${scorecardBandLabel(band).toLowerCase()}${staleText}${ageText}`
}

const UNSCORED_ORDER: Record<ScorecardBand, number> = {
  weak: 0,
  fair: 1,
  strong: 2,
  not_published: 3,
  pending: 4,
  error: 5,
  unsupported_host: 6,
  unknown_source: 7,
  not_evaluated: 8,
}

/**
 * Nulls-last posture comparator: scored projects ALWAYS sort before unscored
 * states regardless of asc/desc, so missing results are never mistaken for 0.
 */
export function compareByPosture<T extends { name: string; signals?: ComponentSignals }>(
  a: T,
  b: T,
  direction: 'asc' | 'desc',
): number {
  const scA = a.signals?.scorecard
  const scB = b.signals?.scorecard
  const scoredA = hasScore(scA)
  const scoredB = hasScore(scB)

  if (scoredA !== scoredB) {
    return scoredA ? -1 : 1
  }
  if (scoredA && scoredB && scA && scB) {
    const diff = (scA.score as number) - (scB.score as number)
    if (diff !== 0) {
      return direction === 'asc' ? diff : -diff
    }
    return a.name.localeCompare(b.name)
  }

  const bandA = scorecardBand(scA)
  const bandB = scorecardBand(scB)
  const orderDiff = UNSCORED_ORDER[bandA] - UNSCORED_ORDER[bandB]
  if (orderDiff !== 0) return orderDiff
  return a.name.localeCompare(b.name)
}

export const OPENSSF_SCORE_FILTER_KEY = 'openssf-score'
export const OPENSSF_CHECK_FILTER_KEY = 'openssf-check'
export const OPENSSF_SORT_KEY = 'openssf-score'
export const OPENSSF_SORT_OPTION = { key: OPENSSF_SORT_KEY, label: 'OpenSSF score' }

export const OPENSSF_SCORE_VALUE_PATTERN =
  /^(>=|<=|>|<|=)?(10(\.0)?|[0-9](\.[0-9])?)$|^(weak|fair|strong|stale|inactive|unmaintained|dangerous-workflow|not-published|pending|unknown-source|unsupported|not-evaluated|none|any)$/i

export const OPENSSF_CHECK_VALUE_PATTERN =
  /^[a-z0-9-]+((>=|<=|>|<|=)(10|[0-9]))?$/i

export const OPENSSF_SCORE_OPTIONS = [
  '>=7',
  '<4',
  'weak',
  'fair',
  'strong',
  'inactive',
  'dangerous-workflow',
  'stale',
  'not-published',
  'pending',
  'unknown-source',
  'unsupported',
  'not-evaluated',
]

const NUMERIC_COMPARISON_RE = /^(>=|<=|>|<|=)?(10(?:\.0)?|[0-9](?:\.[0-9])?)$/
const CHECK_COMPARISON_RE = /^([a-z0-9-]+)(>=|<=|>|<|=)(10|[0-9])$/i
const OPERATOR_LABELS: Record<string, string> = {
  '>=': 'at least',
  '<=': 'at most',
  '>': 'above',
  '<': 'below',
  '=': 'equal to',
}

function matchesNumericComparison(actual: number, raw: string): boolean {
  const match = NUMERIC_COMPARISON_RE.exec(raw.trim())
  if (!match) return false
  const op = match[1] ?? '>='
  const target = Number(match[2])
  switch (op) {
    case '>=': return actual >= target
    case '<=': return actual <= target
    case '>': return actual > target
    case '<': return actual < target
    case '=': return Math.abs(actual - target) < 0.05
    default: return false
  }
}

function canonicalCheckName(slug: string): string {
  const lower = slug.toLowerCase()
  return Object.keys(SCORECARD_CHECK_RISK).find((name) => name.toLowerCase() === lower) ?? slug
}

export function describeOpenSSFScoreValue(value: string): { title: string; detail?: string } | undefined {
  const trimmed = value.trim()
  if (!trimmed) return undefined
  const lower = trimmed.toLowerCase()
  const numeric = NUMERIC_COMPARISON_RE.exec(trimmed)
  if (numeric) {
    const opLabel = OPERATOR_LABELS[numeric[1] ?? '>='] ?? 'at least'
    return {
      title: `OpenSSF Scorecard ${opLabel} ${numeric[2]} / 10`,
      detail: 'Matches scored upstream GitHub projects only; unscored projects are excluded',
    }
  }
  switch (lower) {
    case 'weak': return { title: 'Weak OpenSSF Scorecard', detail: 'Overall score below 4.0 / 10' }
    case 'fair': return { title: 'Fair OpenSSF Scorecard', detail: 'Overall score between 4.0 and 6.9 / 10' }
    case 'strong': return { title: 'Strong OpenSSF Scorecard', detail: 'Overall score 7.0 / 10 or above' }
    case 'inactive':
    case 'unmaintained':
      return { title: 'Maintained = 0 / 10 (last 90 days)', detail: '0 default-branch commits and 0 maintainer issue comments in the last 90 days' }
    case 'dangerous-workflow':
      return { title: 'Dangerous-Workflow = 0 / 10', detail: 'Unsafe GitHub Actions patterns detected by OpenSSF Scorecard' }
    case 'stale': return { title: 'Stale OpenSSF Scorecard', detail: 'Scored more than 45 days ago' }
    case 'not-published': return { title: 'Not published on OpenSSF Scorecard', detail: 'Upstream project has no published Scorecard result' }
    case 'pending': return { title: 'Queued for Scorecard lookup', detail: 'Waiting for the daily lookup budget pass' }
    case 'unknown-source': return { title: 'Unknown source repository', detail: 'Registry metadata did not declare a source repository' }
    case 'unsupported': return { title: 'Unsupported source host', detail: 'Public Scorecard API only serves github.com repositories' }
    case 'not-evaluated': return { title: 'Not evaluated', detail: 'Scorecard provider disabled or lookup failed without cached score' }
    case 'any': return { title: 'Any OpenSSF Scorecard score', detail: 'Projects with a numeric Scorecard result' }
    case 'none': return { title: 'No OpenSSF Scorecard score', detail: 'Not published, queued, unknown source, or unsupported host' }
    default: return undefined
  }
}

export function describeOpenSSFCheckValue(value: string): { title: string; detail?: string } | undefined {
  const trimmed = value.trim()
  if (!trimmed) return undefined
  const cmp = CHECK_COMPARISON_RE.exec(trimmed)
  if (cmp) {
    const checkName = canonicalCheckName(cmp[1])
    const opLabel = OPERATOR_LABELS[cmp[2]] ?? cmp[2]
    return {
      title: `${checkName} ${opLabel} ${cmp[3]} / 10`,
      detail: 'Filters components whose OpenSSF Scorecard check matches this numeric threshold',
    }
  }
  const checkName = canonicalCheckName(trimmed)
  return {
    title: `${checkName} < 5 / 10`,
    detail: 'Matches components where this OpenSSF Scorecard check scored below 5 (pass a comparison such as =0 or >=7 to customize)',
  }
}

export function openssfFilterDefs(summary: PostureSummary) {
  return [
    {
      key: OPENSSF_SCORE_FILTER_KEY,
      label: 'OpenSSF score',
      options: OPENSSF_SCORE_OPTIONS,
      multi: true,
      valuePattern: OPENSSF_SCORE_VALUE_PATTERN,
      description: 'OpenSSF Scorecard overall score: openssf-score>=5.3, openssf-score<4, openssf-score:weak, openssf-score:inactive',
      describeValue: describeOpenSSFScoreValue,
    },
    ...(summary.weakCheckCounts.length > 0
      ? [{
          key: OPENSSF_CHECK_FILTER_KEY,
          label: 'OpenSSF check',
          options: summary.weakCheckCounts.map((item) => item.slug),
          multi: true,
          valuePattern: OPENSSF_CHECK_VALUE_PATTERN,
          description: 'OpenSSF Scorecard check score: openssf-check:maintained=0, openssf-check:code-review<5',
          describeValue: describeOpenSSFCheckValue,
        }]
      : []),
  ]
}

export function openssfFilterCounts(summary: PostureSummary): Record<string, Record<string, number>> {
  return {
    [OPENSSF_CHECK_FILTER_KEY]: Object.fromEntries(summary.weakCheckCounts.map((item) => [item.slug, item.count])),
  }
}

export function unscoredStartIndex(components: Array<{ signals?: ComponentSignals }>, currentSort: string): number {
  if (currentSort !== OPENSSF_SORT_KEY) return -1
  const firstUnscored = components.findIndex((c) => !hasScore(c.signals?.scorecard))
  return firstUnscored > 0 ? firstUnscored : -1
}

export function matchesPostureFilter(
  component: { signals?: ComponentSignals },
  postureValues: string[],
  weakCheckValues: string[],
  staleDays = SCORECARD_DEPENDENCY_STALE_DAYS,
): boolean {
  const sc = component.signals?.scorecard
  const band = scorecardBand(sc)

  if (postureValues.length > 0) {
    const matchesBand = postureValues.some((rawValue) => {
      const value = rawValue.trim().toLowerCase()
      if (NUMERIC_COMPARISON_RE.test(value)) {
        return hasScore(sc) && matchesNumericComparison(sc.score, value)
      }
      switch (value) {
        case 'weak':
        case 'fair':
        case 'strong':
          return band === value
        case 'stale':
          return isScorecardStale(sc, staleDays)
        case 'inactive':
        case 'unmaintained':
          return Boolean(sc?.checks?.some((c) => c.name === 'Maintained' && c.score === 0))
        case 'dangerous-workflow':
          return Boolean(sc?.checks?.some((c) => c.name === 'Dangerous-Workflow' && c.score === 0))
        case 'not-published':
          return band === 'not_published'
        case 'pending':
          return band === 'pending'
        case 'unknown-source':
          return band === 'unknown_source'
        case 'unsupported':
          return band === 'unsupported_host'
        case 'not-evaluated':
          return band === 'not_evaluated' || band === 'error'
        case 'any':
          return hasScore(sc)
        case 'none':
          return !hasScore(sc)
        default:
          return false
      }
    })
    if (!matchesBand) return false
  }

  if (weakCheckValues.length > 0) {
    const checks = sc?.checks ?? []
    const matchesCheck = weakCheckValues.some((rawTarget) => {
      const target = rawTarget.trim().toLowerCase()
      const cmp = CHECK_COMPARISON_RE.exec(target)
      if (cmp) {
        const [, checkSlug, op, threshold] = cmp
        const found = checks.find((c) => c.name.toLowerCase() === checkSlug && c.score >= 0)
        return Boolean(found && matchesNumericComparison(found.score, `${op}${threshold}`))
      }
      return checks.some((c) => c.name.toLowerCase() === target && c.score >= 0 && c.score < 5)
    })
    if (!matchesCheck) {
      return false
    }
  }

  return true
}

export interface PostureSummary {
  total: number
  hasAnyScorecardSignal: boolean
  scored: number
  weak: number
  weakDirect: number
  weakIndirect: number
  fair: number
  strong: number
  maintainedZero: number
  dangerousWorkflowZero: number
  notPublished: number
  pending: number
  unknownSource: number
  unsupported: number
  notEvaluated: number
  weakCheckCounts: Array<{ name: string; slug: string; count: number }>
}

export function summarizeComponentPosture(components: Array<Pick<ComponentWithVulns, 'relationship' | 'signals'>>): PostureSummary {
  let hasAnyScorecardSignal = false
  let scored = 0
  let weak = 0
  let weakDirect = 0
  let weakIndirect = 0
  let fair = 0
  let strong = 0
  let maintainedZero = 0
  let dangerousWorkflowZero = 0
  let notPublished = 0
  let pending = 0
  let unknownSource = 0
  let unsupported = 0
  let notEvaluated = 0

  const weakCounts = new Map<string, number>()

  for (const component of components) {
    const sc = component.signals?.scorecard
    if (sc) hasAnyScorecardSignal = true
    const band = scorecardBand(sc)
    switch (band) {
      case 'strong':
        scored++
        strong++
        break
      case 'fair':
        scored++
        fair++
        break
      case 'weak':
        scored++
        weak++
        if (component.relationship === 'direct') weakDirect++
        else if (component.relationship === 'indirect') weakIndirect++
        break
      case 'not_published':
        notPublished++
        break
      case 'pending':
        pending++
        break
      case 'unknown_source':
        unknownSource++
        break
      case 'unsupported_host':
        unsupported++
        break
      default:
        notEvaluated++
        break
    }

    if (sc?.checks?.length) {
      for (const check of sc.checks) {
        if (check.score === 0 && check.name === 'Maintained') maintainedZero++
        if (check.score === 0 && check.name === 'Dangerous-Workflow') dangerousWorkflowZero++
        if (check.score >= 0 && check.score < 5) {
          weakCounts.set(check.name, (weakCounts.get(check.name) ?? 0) + 1)
        }
      }
    }
  }

  const weakCheckCounts = Array.from(weakCounts.entries())
    .map(([name, count]) => ({ name, slug: name.toLowerCase(), count }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))

  return {
    total: components.length,
    hasAnyScorecardSignal,
    scored,
    weak,
    weakDirect,
    weakIndirect,
    fair,
    strong,
    maintainedZero,
    dangerousWorkflowZero,
    notPublished,
    pending,
    unknownSource,
    unsupported,
    notEvaluated,
    weakCheckCounts,
  }
}

export function extractDirectParents(usagePaths: string[][] | undefined, targetName?: string): string[] {
  if (!usagePaths?.length) return []
  const parents = new Set<string>()
  for (const chain of usagePaths) {
    if (chain.length < 3) continue
    // chain[0] is root/module, chain[1] is the direct dependency
    const direct = chain[1]
    if (direct && direct !== targetName) {
      parents.add(direct)
    }
  }
  return Array.from(parents)
}
