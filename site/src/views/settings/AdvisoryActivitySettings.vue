<template>
  <div class="space-y-5">
    <div>
      <h2 class="text-lg font-semibold text-white">
        Advisory activity
      </h2>
      <p class="mt-1 max-w-[66ch] text-sm leading-relaxed text-gray-400">
        What moved since you last looked. Most of what the feed carries is revision rather than
        arrival, so a quiet stream is normal — the numbers below are how you tell that apart from a
        feed that has stopped.
      </p>
    </div>

    <!-- Health strip. Without it an empty stream and a broken poller look identical. -->
    <div
      v-if="health"
      class="flex flex-wrap items-center divide-x divide-surface-border-subtle overflow-hidden rounded-md border border-surface-border bg-surface-raised"
    >
      <div class="flex items-center gap-2 px-4 py-2.5">
        <span
          class="h-1.5 w-1.5 rounded-full"
          :class="feedTone === 'failing' ? 'bg-danger' : feedTone !== 'healthy' ? 'bg-warn' : 'bg-ok'"
        />
        <span
          class="text-xs"
          :class="feedTone === 'failing' ? 'text-danger' : feedTone !== 'healthy' ? 'text-warn' : 'text-gray-300'"
        >{{ feedTone === 'failing' ? 'Feed failing' : feedTone === 'stale' ? 'Feed may be stalled' : feedTone === 'catching-up' ? 'Feed catching up' : 'Feed healthy' }}</span>
      </div>
      <div class="px-4 py-2.5 text-xs text-gray-400">
        Last swept <span class="text-gray-200">{{ relative(health.at) }}</span>
      </div>
      <div class="px-4 py-2.5 text-xs text-gray-400">
        <span class="font-mono text-gray-200">{{ health.seen }}</span> records seen
      </div>
      <div class="px-4 py-2.5 text-xs text-gray-400">
        <span
          class="font-mono"
          :class="health.queued > 0 ? 'text-sev-high' : 'text-gray-200'"
        >{{ health.queued }}</span> queued
      </div>
      <div
        v-if="health.failed > 0"
        class="px-4 py-2.5 text-xs text-warn"
      >
        {{ health.failed }} failed — retained for retry
      </div>
      <div
        v-if="health.pending"
        class="px-4 py-2.5 text-xs text-warn"
      >
        {{ health.pending }} {{ health.pending === 1 ? 'record' : 'records' }} pending
      </div>
      <!-- The initial baseline is distinct from the ongoing incremental feed. -->
      <div
        v-if="corpus"
        class="px-4 py-2.5 text-xs text-gray-400"
      >
        Initial corpus seed
        <span
          class="font-mono text-gray-200"
          :title="corpus.commit"
        >{{ corpus.commit.slice(0, 7) }}</span>
        <span
          v-if="corpus.committed_at"
          class="text-gray-400"
        >, {{ relative(corpus.committed_at) }}</span>
      </div>
    </div>

    <!-- Exploited-catalog mirrors (ADR-032), one card per source: "CISA synced
         an hour ago, EUVD failing since Tuesday" is the actual state, and a
         merged status would hide exactly the half that is broken. These are
         status, not switches — sources are configured in hibou-server.yaml. -->
    <div
      v-if="kev && kev.sources.length > 0"
      class="grid gap-3 sm:grid-cols-2"
    >
      <div
        v-for="source in kev.sources"
        :key="source.source"
        class="rounded-md border bg-surface-raised px-4 py-3"
        :class="kevSyncTone(source) === 'failing' ? 'border-danger/40' : 'border-surface-border'"
      >
        <div class="flex items-center justify-between">
          <span class="text-sm font-medium text-gray-200">{{ kevSourceLabel(source.source) }}</span>
          <span
            class="flex items-center gap-1.5 text-xs"
            :class="kevToneText(source)"
          >
            <span
              class="h-1.5 w-1.5 rounded-full"
              :class="kevToneDot(source)"
            />
            {{ kevToneLabel(source) }}
          </span>
        </div>
        <div class="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-gray-400">
          <span v-if="source.at">
            Synced <span class="text-gray-200">{{ relative(source.at) }}</span>
          </span>
          <span v-if="source.entries">
            <span class="font-mono text-gray-200">{{ source.entries.toLocaleString() }}</span> exploited entries
          </span>
          <span
            v-if="source.catalog_version"
            class="font-mono"
          >{{ source.catalog_version }}</span>
        </div>
        <div
          v-if="source.error"
          class="mt-2 border-t border-danger/20 pt-2"
        >
          <p class="text-xs text-red-200">
            Failing
            <template v-if="source.failing_since">
              since {{ relative(source.failing_since) }}
            </template>
            — the gate keeps blocking on the last good catalog.
          </p>
          <p class="mt-1 break-all font-mono text-[11px] text-red-300/80">
            {{ source.error }}
          </p>
        </div>
      </div>
    </div>

    <!-- Package signals from deps.dev (ADR-048 §6): a live provider has no
         catalog date, but it has a last pass and what it looked up, which is
         what tells "no signals" from "never synced". Absent when switched off. -->
    <div
      v-if="depsdev"
      class="rounded-md border bg-surface-raised px-4 py-3"
      :class="depsdevTone === 'failing' ? 'border-danger/40' : 'border-surface-border'"
    >
      <div class="flex items-center justify-between">
        <span class="text-sm font-medium text-gray-200">deps.dev package signals</span>
        <span
          class="flex items-center gap-1.5 text-xs"
          :class="depsdevTone === 'failing' ? 'text-danger' : depsdevTone === 'stale' ? 'text-warn' : 'text-ok'"
        >
          <span
            class="h-1.5 w-1.5 rounded-full"
            :class="depsdevTone === 'failing' ? 'bg-danger' : depsdevTone === 'stale' ? 'bg-warn' : 'bg-ok'"
          />
          {{ depsdevTone === 'failing' ? 'Failing' : depsdevTone === 'stale' ? 'Stale' : 'Up to date' }}
        </span>
      </div>
      <div class="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-gray-400">
        <span v-if="depsdev.succeeded_at">
          Last pass <span class="text-gray-200">{{ relative(depsdev.succeeded_at) }}</span>
        </span>
        <span v-if="depsdev.stored">
          <span class="font-mono text-gray-200">{{ depsdev.stored.toLocaleString() }}</span> versions known
        </span>
        <span v-if="depsdev.looked_up">
          <span class="font-mono text-gray-200">{{ depsdev.looked_up.toLocaleString() }}</span> looked up
        </span>
        <span v-if="depsdev.private">
          <span class="font-mono text-gray-200">{{ depsdev.private.toLocaleString() }}</span> private, never sent
        </span>
        <span v-if="depsdev.unsupported">
          <span class="font-mono text-gray-200">{{ depsdev.unsupported.toLocaleString() }}</span> outside its ecosystems
        </span>
        <span
          v-if="depsdev.url"
          class="font-mono"
        >{{ depsdev.url }}</span>
      </div>
      <div
        v-if="depsdev.error"
        class="mt-2 border-t border-danger/20 pt-2"
      >
        <p class="text-xs text-red-200">
          Failing
          <template v-if="depsdev.failing_since">
            since {{ relative(depsdev.failing_since) }}
          </template>
          — stored signals stay as they were; cooldowns still expire on their own.
        </p>
        <p class="mt-1 break-all font-mono text-[11px] text-red-300/80">
          {{ depsdev.error }}
        </p>
      </div>
    </div>

    <div
      v-if="scorecard"
      class="rounded-md border bg-surface-raised px-4 py-3"
      :class="scorecardTone === 'failing' ? 'border-danger/40' : 'border-surface-border'"
    >
      <div class="flex items-center justify-between">
        <span class="text-sm font-medium text-gray-200">OpenSSF Scorecard</span>
        <span
          class="flex items-center gap-1.5 text-xs"
          :class="scorecardTone === 'failing' ? 'text-danger' : scorecardTone === 'stale' ? 'text-warn' : 'text-ok'"
        >
          <span
            class="h-1.5 w-1.5 rounded-full"
            :class="scorecardTone === 'failing' ? 'bg-danger' : scorecardTone === 'stale' ? 'bg-warn' : 'bg-ok'"
          />
          {{ scorecardTone === 'failing' ? 'Failing' : scorecardTone === 'stale' ? 'Stale' : 'Up to date' }}
        </span>
      </div>
      <div class="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-gray-400">
        <span v-if="scorecard.succeeded_at">
          Last pass <span class="text-gray-200">{{ relative(scorecard.succeeded_at) }}</span>
        </span>
        <span v-if="scorecard.stored">
          <span class="font-mono text-gray-200">{{ scorecard.stored.toLocaleString() }}</span> projects cached
        </span>
        <span v-if="scorecard.looked_up">
          <span class="font-mono text-gray-200">{{ scorecard.looked_up.toLocaleString() }}</span> fetched
        </span>
        <span
          v-if="scorecard.url"
          class="font-mono"
        >{{ scorecard.url }}</span>
      </div>

      <!-- Daily budget meter & UTC reset countdown (ADR-059 §9.9) -->
      <div
        v-if="scorecard.budget"
        class="mt-3 space-y-1.5"
      >
        <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span class="text-gray-400">
            Daily lookup budget:
            <span class="font-mono text-gray-200">{{ (scorecard.budget_used ?? 0).toLocaleString() }} / {{ scorecard.budget.toLocaleString() }}</span>
            ({{ scorecardBudgetPct }}%)
          </span>
          <span class="text-[11px] text-gray-500">
            resets at 00:00 UTC ({{ utcResetLabel }})
          </span>
        </div>
        <div class="h-1.5 overflow-hidden rounded-full bg-surface-overlay">
          <div
            class="h-full rounded-full bg-posture transition-all"
            :style="{ width: `${scorecardBudgetPct}%` }"
          />
        </div>
      </div>

      <!-- Coverage stacked bar & backlog ETA -->
      <div
        v-if="scorecardCoverageTotal > 0"
        class="mt-3 space-y-1.5"
      >
        <div class="flex h-2 overflow-hidden rounded-full bg-surface-overlay">
          <div
            v-for="seg in scorecardCoverageSegments"
            :key="seg.label"
            :class="seg.barClass"
            :style="{ width: `${(seg.count / scorecardCoverageTotal) * 100}%` }"
            :title="`${seg.label}: ${seg.count.toLocaleString()}`"
          />
        </div>
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-gray-400">
          <span
            v-for="seg in scorecardCoverageSegments"
            :key="`legend-${seg.label}`"
            class="inline-flex items-center gap-1.5"
          >
            <span
              class="h-2 w-2 rounded-full"
              :class="seg.dotClass"
            />
            <span>{{ seg.label }}</span>
            <span class="font-mono text-gray-200">{{ seg.count.toLocaleString() }}</span>
          </span>
        </div>
      </div>

      <p
        v-if="scorecardBacklogEta"
        class="mt-2 text-xs text-gray-400"
      >
        {{ scorecardBacklogEta }}
      </p>
      <div
        v-if="scorecard.error"
        class="mt-2 border-t border-danger/20 pt-2"
      >
        <p class="text-xs text-red-200">
          Failing
          <template v-if="scorecard.failing_since">
            since {{ relative(scorecard.failing_since) }}
          </template>
          — last good results are retained.
        </p>
        <p class="mt-1 break-all font-mono text-[11px] text-red-300/80">
          {{ scorecard.error }}
        </p>
      </div>
    </div>

    <!-- Why it is failing. A status colour tells someone to look; only the
         reason tells them where. -->
    <div
      v-if="feedTone === 'failing'"
      class="rounded-md border border-danger/30 bg-danger/10 px-4 py-3"
    >
      <p class="text-sm text-red-200">
        The feed sweep has been failing
        <template v-if="health?.failing_since">
          since {{ relative(health.failing_since) }}
        </template>.
        Counts describe the most recently recorded pass.
      </p>
      <p class="mt-1.5 break-all font-mono text-xs text-red-300/80">
        {{ health?.error || 'Some CVE records failed; see worker logs for record IDs and errors.' }}
      </p>
      <ul
        v-if="health?.failures?.length"
        class="mt-2 space-y-1 border-t border-danger/20 pt-2 font-mono text-[11px] text-red-300/80"
      >
        <li
          v-for="failure in health.failures"
          :key="failure.cve_id"
          class="break-all"
        >
          <span class="text-red-200">{{ failure.cve_id }}</span>: {{ failure.error }}
        </li>
      </ul>
    </div>

    <div
      v-if="error"
      class="rounded-md border border-danger/30 bg-danger/10 px-4 py-3 text-sm text-red-200"
    >
      {{ error }}
    </div>

    <div
      v-if="loading"
      class="py-8 text-sm text-gray-500"
    >
      Loading activity…
    </div>

    <div
      v-else-if="events.length === 0"
      class="rounded-md border border-dashed border-surface-border px-6 py-10 text-center"
    >
      <p class="text-sm text-gray-300">
        Nothing has moved yet.
      </p>
      <p class="mx-auto mt-1.5 max-w-[52ch] text-xs leading-relaxed text-gray-500">
        Activity appears once the feed has swept and something you watch changes upstream. If the
        health strip above is missing, the feed has never completed a sweep — it runs every
        15 minutes and needs outbound access to the CVE list.
      </p>
    </div>

    <div v-else>
      <div
        v-for="(group, day) in grouped"
        :key="day"
      >
        <div class="border-b border-surface-border-subtle pb-2 pt-4 text-[11px] font-semibold uppercase tracking-[0.08em] text-gray-500">
          {{ day }}
        </div>
        <div
          v-for="(event, index) in group"
          :key="`${event.cve_id}-${event.occurred_at}-${index}`"
          class="flex gap-3 border-b border-surface-border-subtle py-3"
        >
          <span
            class="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full"
            :class="tone(event.kind).bg"
          >
            <component
              :is="tone(event.kind).icon"
              class="h-3 w-3"
              :class="tone(event.kind).fg"
            />
          </span>
          <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-baseline gap-2">
              <span class="text-[13px] text-gray-200">{{ label(event.kind) }}</span>
              <a
                :href="`https://www.cve.org/CVERecord?id=${event.cve_id}`"
                target="_blank"
                rel="noopener"
                class="font-mono text-xs"
              >{{ event.cve_id }}</a>
              <span class="text-[11px] text-gray-600">{{ time(event.occurred_at) }}</span>
              <span
                v-if="!event.external"
                class="rounded-full bg-accent-muted/40 px-1.5 text-[10px] font-medium text-accent"
              >by someone here</span>
            </div>
            <p
              v-if="detailLine(event)"
              class="mt-1 font-mono text-[11px] text-gray-500"
            >
              {{ detailLine(event) }}
            </p>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { Check, Flame, Plus, RefreshCw, TriangleAlert, X } from 'lucide-vue-next'
import { computed, onMounted, ref } from 'vue'

import { api, type AdvisoryActivityEvent, type CorpusState, type DepsDevHealth, type FeedHealth, type KEVHealth, type KEVSourceHealth, type ScorecardHealth } from '@/api/client'
import { kevSourceLabel, kevSyncTone } from '@/lib/kev'
import { advisoryFeedTone } from '@/lib/advisoryFeed'

const events = ref<AdvisoryActivityEvent[]>([])
const health = ref<FeedHealth | null>(null)
const corpus = ref<CorpusState | null>(null)
const kev = ref<KEVHealth | null>(null)
const depsdev = ref<DepsDevHealth | null>(null)
const scorecard = ref<ScorecardHealth | null>(null)

/**
 * Same verdict rule as the catalog cards: an error is actionable now, a
 * missed schedule is a question. Stale after four missed passes at the
 * configured interval (a day by default).
 */
const depsdevTone = computed<'ok' | 'stale' | 'failing'>(() => {
  const state = depsdev.value
  if (!state) return 'ok'
  if (state.error) return 'failing'
  if (!state.succeeded_at) return 'stale'
  const interval = (state.interval_seconds ?? 86_400) * 1000
  return Date.now() - new Date(state.succeeded_at).getTime() > 4 * interval ? 'stale' : 'ok'
})

const scorecardTone = computed<'ok' | 'stale' | 'failing'>(() => {
  const state = scorecard.value
  if (!state) return 'ok'
  if (state.error) return 'failing'
  if (!state.succeeded_at) return 'stale'
  const interval = (state.interval_seconds ?? 86_400) * 1000
  return Date.now() - new Date(state.succeeded_at).getTime() > 4 * interval ? 'stale' : 'ok'
})

const scorecardBudgetPct = computed(() => {
  const state = scorecard.value
  if (!state?.budget || state.budget <= 0) return 0
  return Math.min(100, Math.round(((state.budget_used ?? 0) / state.budget) * 100))
})

const utcResetLabel = computed(() => {
  const now = new Date()
  const nextMidnight = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1)
  const minsLeft = Math.max(1, Math.round((nextMidnight - now.getTime()) / 60_000))
  const hours = Math.floor(minsLeft / 60)
  const mins = minsLeft % 60
  return hours > 0 ? `in ${hours}h ${mins}m` : `in ${mins}m`
})

const scorecardCoverageSegments = computed(() => {
  const state = scorecard.value
  if (!state) return []
  const notFound = state.not_found ?? 0
  const unsupported = state.unsupported ?? 0
  const deferred = state.deferred ?? 0
  const scored = Math.max(0, (state.stored ?? 0) - notFound)
  return [
    { label: 'Scored', count: scored, barClass: 'bg-posture', dotClass: 'bg-posture' },
    { label: 'Not published', count: notFound, barClass: 'bg-gray-500', dotClass: 'bg-gray-500' },
    { label: 'Unsupported host', count: unsupported, barClass: 'bg-gray-700', dotClass: 'bg-gray-700' },
    { label: 'Deferred', count: deferred, barClass: 'bg-posture/35', dotClass: 'bg-posture/40' },
  ].filter((seg) => seg.count > 0)
})

const scorecardCoverageTotal = computed(() =>
  scorecardCoverageSegments.value.reduce((sum, seg) => sum + seg.count, 0),
)

const scorecardBacklogEta = computed(() => {
  const state = scorecard.value
  if (!state?.deferred || state.deferred <= 0 || !state.budget || state.budget <= 0) return ''
  const days = Math.max(1, Math.ceil(state.deferred / state.budget))
  return `${state.deferred.toLocaleString()} queued in backlog — first fill completes in ≈ ${days} ${days === 1 ? 'day' : 'days'} at ${state.budget.toLocaleString()}/day.`
})

function kevToneDot(source: KEVSourceHealth): string {
  const tone = kevSyncTone(source, kev.value?.interval_seconds)
  return tone === 'failing' ? 'bg-danger' : tone === 'stale' ? 'bg-warn' : 'bg-ok'
}

function kevToneText(source: KEVSourceHealth): string {
  const tone = kevSyncTone(source, kev.value?.interval_seconds)
  return tone === 'failing' ? 'text-danger' : tone === 'stale' ? 'text-warn' : 'text-ok'
}

function kevToneLabel(source: KEVSourceHealth): string {
  const tone = kevSyncTone(source, kev.value?.interval_seconds)
  return tone === 'failing' ? 'Failing' : tone === 'stale' ? 'Stale' : 'Up to date'
}

const loading = ref(true)
const error = ref('')

const feedTone = computed(() => health.value ? advisoryFeedTone(health.value) : 'stale')

const KINDS: Record<string, string> = {
  published: 'Published upstream',
  cna_revised: 'Vendor revised the record',
  enriched: 'Enriched upstream',
  withdrawn: 'Withdrawn upstream',
  kev_listed: 'Listed as actively exploited (KEV)',
  kev_delisted: 'Removed from exploited catalogs',
  coordinates_upstreamed: 'Upstream published coordinates',
  coordinates_authored: 'Packages mapped here',
  superseded: 'Our mapping superseded',
  diverged: 'Upstream disagrees with our mapping',
  mapping_revoked: 'Mapping revoked',
}

function label(kind: string): string {
  return KINDS[kind] ?? kind
}

function tone(kind: string) {
  switch (kind) {
    case 'withdrawn':
      return { icon: X, bg: 'bg-gray-500/15', fg: 'text-gray-400' }
    case 'cna_revised':
      return { icon: RefreshCw, bg: 'bg-warn/15', fg: 'text-warn' }
    case 'diverged':
      return { icon: TriangleAlert, bg: 'bg-danger/15', fg: 'text-danger' }
    case 'kev_listed':
      return { icon: Flame, bg: 'bg-danger/15', fg: 'text-danger' }
    case 'kev_delisted':
      return { icon: Flame, bg: 'bg-gray-500/15', fg: 'text-gray-400' }
    case 'coordinates_authored':
    case 'coordinates_upstreamed':
    case 'superseded':
      return { icon: Check, bg: 'bg-ok/15', fg: 'text-ok' }
    default:
      return { icon: Plus, bg: 'bg-sev-high/15', fg: 'text-sev-high' }
  }
}

/** A revision that does not say what moved is not actionable. */
function detailLine(event: AdvisoryActivityEvent): string {
  const detail = event.detail
  if (!detail) return ''
  const before = typeof detail.before === 'string' ? detail.before : ''
  const after = typeof detail.after === 'string' ? detail.after : ''
  if (before && after) return `${before}  →  ${after}`
  return ''
}

function time(value: string): string {
  return new Date(value).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
}

function relative(value: string): string {
  const minutes = Math.floor((Date.now() - new Date(value).getTime()) / 60_000)
  if (minutes < 1) return 'just now'
  if (minutes < 60) return `${minutes} min ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours}h ago`
  return `${Math.floor(hours / 24)}d ago`
}

const grouped = computed(() => {
  const groups: Record<string, AdvisoryActivityEvent[]> = {}
  for (const event of events.value) {
    const day = new Date(event.occurred_at).toLocaleDateString(undefined, {
      weekday: 'short', day: 'numeric', month: 'short',
    })
    ;(groups[day] ??= []).push(event)
  }
  return groups
})

onMounted(async () => {
  try {
    const response = await api.listAdvisoryEvents()
    events.value = response.data.events ?? []
    health.value = response.data.health
    corpus.value = response.data.corpus
    kev.value = response.data.kev ?? null
    depsdev.value = response.data.depsdev ?? null
    scorecard.value = response.data.scorecard ?? null
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Failed to load advisory activity'
  } finally {
    loading.value = false
  }
})
</script>
