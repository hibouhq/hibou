// ADR-072 primary inbox category vocabulary, URL serialization, and chip model.

export const CATEGORY_ORDER = [
  'security',
  'reliability',
  'performance',
  'maintainability',
  'licensing',
  'other',
] as const

export type FindingCategory = (typeof CATEGORY_ORDER)[number]

export interface CategoryMeta {
  key: FindingCategory
  label: string
  /** Empty string for server-only states (`licensing`, `other`) which stay text-only. */
  icon: string
}

export const CATEGORY_META: Record<FindingCategory, CategoryMeta> = {
  security: { key: 'security', label: 'Security', icon: '🛡️' },
  reliability: { key: 'reliability', label: 'Reliability', icon: '🔧' },
  performance: { key: 'performance', label: 'Performance', icon: '⚡' },
  maintainability: { key: 'maintainability', label: 'Maintainability', icon: '🧹' },
  licensing: { key: 'licensing', label: 'License policy', icon: '' },
  other: { key: 'other', label: 'Unclassified', icon: '' },
}

const VALID_CATEGORY_SET = new Set<string>(CATEGORY_ORDER)

export function isValidCategory(value: string): value is FindingCategory {
  return VALID_CATEGORY_SET.has(value)
}

export function categoryMeta(raw: string | undefined): CategoryMeta {
  const key = (raw ?? '').trim().toLowerCase()
  return isValidCategory(key) ? CATEGORY_META[key] : CATEGORY_META.other
}

/**
 * Parses repeated `?category=security&category=reliability` or comma-separated
 * strings into deduplicated canonical ADR-072 category codes in stable order.
 * Unknown tokens are safely ignored on route read so old bookmarks never crash.
 */
export function parseCategoryQueryParam(raw: unknown): FindingCategory[] {
  const items: string[] = []
  if (typeof raw === 'string') {
    items.push(raw)
  } else if (Array.isArray(raw)) {
    for (const entry of raw) {
      if (typeof entry === 'string') items.push(entry)
    }
  }
  const seen = new Set<FindingCategory>()
  for (const item of items) {
    for (const part of item.split(',')) {
      const normalized = part.trim().toLowerCase()
      if (isValidCategory(normalized)) {
        seen.add(normalized)
      }
    }
  }
  return CATEGORY_ORDER.filter((key) => seen.has(key))
}

/**
 * Serializes selected categories as repeated `category=` URL query values,
 * or `undefined` when empty (default "All" view).
 */
export function serializeCategoryQueryParam(selected: string[]): string[] | undefined {
  const normalized = parseCategoryQueryParam(selected)
  return normalized.length > 0 ? normalized : undefined
}

export interface CategoryChip {
  key: FindingCategory
  label: string
  icon: string
  count: number
}

export interface CategoryStripModel {
  allCount: number
  chips: CategoryChip[]
}

/**
 * Computes visible category chips (ADR-072):
 * - Returns `null` when `counts === undefined` (live rollback hides the facet).
 * - Shows only populated categories (`count > 0`) plus currently selected ones.
 * - `allCount` equals the sum of all category counts (parity with "All").
 */
export function visibleCategoryChips(
  counts: Record<string, number> | undefined,
  selected: string[],
): CategoryStripModel | null {
  if (counts === undefined) return null
  const selectedSet = new Set(parseCategoryQueryParam(selected))
  let allCount = 0
  const bucketTotals = new Map<FindingCategory, number>()
  for (const [rawKey, rawCount] of Object.entries(counts)) {
    const n = Number.isFinite(rawCount) && rawCount > 0 ? rawCount : 0
    allCount += n
    const key: FindingCategory = isValidCategory(rawKey) ? rawKey : 'other'
    bucketTotals.set(key, (bucketTotals.get(key) ?? 0) + n)
  }
  const chips: CategoryChip[] = []
  for (const key of CATEGORY_ORDER) {
    const count = bucketTotals.get(key) ?? 0
    if (count > 0 || selectedSet.has(key)) {
      const meta = CATEGORY_META[key]
      chips.push({ key, label: meta.label, icon: meta.icon, count })
    }
  }
  return { allCount, chips }
}

export function sameCategorySelection(a: string[], b: string[]): boolean {
  const na = parseCategoryQueryParam(a)
  const nb = parseCategoryQueryParam(b)
  return na.length === nb.length && na.every((val, idx) => val === nb[idx])
}
