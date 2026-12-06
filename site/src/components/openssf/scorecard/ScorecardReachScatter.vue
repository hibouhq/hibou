<template>
  <section class="rounded-xl border border-surface-border bg-surface-raised/40 p-4">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div>
        <h2 class="flex items-center gap-2 text-sm font-semibold text-white">
          <ShieldCheck class="h-4 w-4 text-posture" />
          OpenSSF Scorecard (dependencies)
        </h2>
        <p class="mt-0.5 text-xs text-gray-500">
          OpenSSF Scorecard scores grouped by distinct upstream source repository (fan-in reach × score).
        </p>
      </div>

      <div
        v-if="projects.length > 0"
        class="flex items-center gap-2"
      >
        <div class="inline-flex overflow-hidden rounded-lg border border-surface-border text-xs">
          <button
            type="button"
            class="px-2.5 py-1 font-medium transition"
            :class="mode === 'chart' ? 'bg-posture/15 text-posture' : 'text-gray-400 hover:text-gray-200'"
            @click="mode = 'chart'"
          >
            Chart
          </button>
          <button
            type="button"
            class="px-2.5 py-1 font-medium transition"
            :class="mode === 'table' ? 'bg-posture/15 text-posture' : 'text-gray-400 hover:text-gray-200'"
            @click="mode = 'table'"
          >
            View as table
          </button>
        </div>
      </div>
    </div>

    <div
      v-if="loading"
      class="mt-4 rounded-lg border border-surface-border-subtle bg-surface-overlay/30 px-4 py-8 text-center text-xs text-gray-500"
    >
      Loading upstream Scorecard posture…
    </div>

    <div
      v-else-if="projects.length === 0"
      class="mt-4 rounded-lg border border-dashed border-surface-border-subtle px-4 py-6 text-center text-xs text-gray-500"
    >
      No upstream dependencies have cached OpenSSF Scorecard scores yet.
    </div>

    <div
      v-else
      class="mt-4 space-y-4"
    >
      <!-- Summary metrics -->
      <div class="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-gray-400">
        <span>
          <span class="font-mono font-semibold tabular-nums text-white">{{ projects.length }}</span> upstream projects scored
        </span>
        <span v-if="medianScore !== null">
          Median score <span class="font-mono font-semibold tabular-nums text-posture">{{ medianScore.toFixed(1) }}</span>
        </span>
        <span>
          <span
            class="font-mono font-semibold tabular-nums"
            :class="weakProjects.length > 0 ? 'text-gray-100' : 'text-gray-400'"
          >{{ weakProjects.length }}</span> weak (&lt; 4.0)
        </span>
      </div>

      <div
        v-if="mode === 'chart'"
        class="grid gap-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]"
      >
        <div class="relative rounded-xl border border-surface-border-subtle bg-surface-overlay/30 p-3">
          <div class="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-gray-500">
            <span class="rounded border border-dashed border-gray-500/60 bg-white/[0.03] px-2 py-0.5 text-gray-300">
              Top-left: widely used, weak Scorecard
            </span>
            <span class="flex items-center gap-3">
              <span class="inline-flex items-center gap-1"><span class="h-2 w-2 rounded-full bg-posture" />Strong / Fair</span>
              <span class="inline-flex items-center gap-1"><span class="h-2 w-2 rounded-full border border-dashed border-gray-200 bg-surface-overlay" />Weak (&lt; 4)</span>
            </span>
          </div>
          <div class="h-64">
            <Scatter
              :data="chartData"
              :options="chartOptions"
              aria-label="Upstream dependency reach versus OpenSSF Scorecard score"
            />
          </div>
        </div>

        <div class="rounded-xl border border-surface-border-subtle bg-surface-overlay/30 p-3">
          <div class="flex items-center justify-between gap-2">
            <h3 class="text-xs font-semibold uppercase tracking-[0.14em] text-gray-400">
              Priority review
            </h3>
            <RouterLink
              v-if="weakProjects.length > 0"
              :to="{ name: 'org-dependencies', params: { provider, slug }, query: { [OPENSSF_SCORE_FILTER_KEY]: 'weak' } }"
              class="text-[11px] text-accent hover:underline"
            >
              Filter weak →
            </RouterLink>
          </div>
          <p
            v-if="weakProjects.length === 0"
            class="mt-3 text-xs text-gray-500"
          >
            No upstream dependencies currently score below 4.0.
          </p>
          <ul
            v-else
            class="mt-2.5 divide-y divide-surface-border-subtle"
          >
            <li
              v-for="item in weakProjects.slice(0, 6)"
              :key="item.projectKey"
              class="py-2 text-xs"
            >
              <div class="flex items-center justify-between gap-2">
                <a
                  v-if="viewerHref(item.projectKey)"
                  :href="viewerHref(item.projectKey)"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="inline-flex min-w-0 items-center gap-1 truncate font-mono text-accent hover:underline"
                >
                  <span class="truncate">{{ item.projectKey }}</span>
                  <ExternalLink class="h-3 w-3 shrink-0" />
                </a>
                <span class="shrink-0 rounded border border-dashed border-gray-400/70 bg-white/[0.04] px-1.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums text-gray-100">
                  {{ item.score.toFixed(1) }}
                </span>
              </div>
              <div class="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-gray-400">
                <span>{{ item.repoCount }} {{ item.repoCount === 1 ? 'repo' : 'repos' }}</span>
                <span>· {{ item.packageCount }} {{ item.packageCount === 1 ? 'pkg' : 'pkgs' }}</span>
                <span
                  v-if="item.weakestChecks.length > 0"
                  class="truncate text-gray-500"
                >· {{ item.weakestChecks.map((c) => `${c.name} ${c.score}`).join(', ') }}</span>
              </div>
            </li>
          </ul>
        </div>
      </div>

      <div
        v-else
        class="overflow-x-auto rounded-xl border border-surface-border-subtle"
      >
        <table class="min-w-full divide-y divide-surface-border-subtle text-xs">
          <thead class="bg-surface-overlay text-left text-[11px] uppercase tracking-[0.14em] text-gray-500">
            <tr>
              <th class="px-3 py-2 font-medium">
                Upstream project
              </th>
              <th class="px-3 py-2 font-medium">
                Score
              </th>
              <th class="px-3 py-2 font-medium">
                Repositories
              </th>
              <th class="px-3 py-2 font-medium">
                Packages
              </th>
              <th class="px-3 py-2 font-medium">
                Weakest checks
              </th>
            </tr>
          </thead>
          <tbody class="divide-y divide-surface-border-subtle">
            <tr
              v-for="item in sortedTableProjects"
              :key="item.projectKey"
              class="transition hover:bg-white/5"
            >
              <td class="px-3 py-2 font-mono text-gray-200">
                <a
                  v-if="viewerHref(item.projectKey)"
                  :href="viewerHref(item.projectKey)"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="inline-flex items-center gap-1 text-accent hover:underline"
                >
                  {{ item.projectKey }}
                  <ExternalLink class="h-3 w-3" />
                </a>
                <span v-else>{{ item.projectKey }}</span>
              </td>
              <td class="px-3 py-2 font-mono tabular-nums">
                <span :class="item.score < 4 ? 'font-semibold text-gray-100' : 'text-posture'">
                  {{ item.score.toFixed(1) }}
                </span>
              </td>
              <td class="px-3 py-2 tabular-nums text-gray-300">
                {{ item.repoCount }}
              </td>
              <td class="px-3 py-2 tabular-nums text-gray-400">
                {{ item.packageCount }}
              </td>
              <td class="px-3 py-2 text-gray-400">
                {{ item.weakestChecks.length ? item.weakestChecks.map((c) => `${c.name} ${c.score}`).join(' · ') : '—' }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import {
  Chart as ChartJS,
  type ChartData,
  type ChartOptions,
  Legend,
  LinearScale,
  PointElement,
  ScatterController,
  Tooltip,
} from 'chart.js'
import { ExternalLink, ShieldCheck } from 'lucide-vue-next'
import { computed, ref } from 'vue'
import { Scatter } from 'vue-chartjs'
import { RouterLink } from 'vue-router'

import type { ScorecardCheck } from '@/api/client'
import { OPENSSF_SCORE_FILTER_KEY, scorecardViewerUrl } from '@/lib/openssf/scorecard'

ChartJS.register(ScatterController, LinearScale, PointElement, Tooltip, Legend)

export interface ScorecardReachProject {
  projectKey: string
  score: number
  repoCount: number
  packageCount: number
  weakestChecks: ScorecardCheck[]
}

const props = defineProps<{
  projects: ScorecardReachProject[]
  loading?: boolean
  provider: string
  slug: string
}>()

const mode = ref<'chart' | 'table'>('chart')

const weakProjects = computed(() =>
  [...props.projects]
    .filter((p) => p.score < 4.0)
    .sort((a, b) => b.repoCount - a.repoCount || a.score - b.score || a.projectKey.localeCompare(b.projectKey)),
)

const sortedTableProjects = computed(() =>
  [...props.projects].sort((a, b) => a.score - b.score || b.repoCount - a.repoCount),
)

const medianScore = computed<number | null>(() => {
  if (props.projects.length === 0) return null
  const scores = [...props.projects].map((p) => p.score).sort((a, b) => a - b)
  const mid = Math.floor(scores.length / 2)
  return scores.length % 2 === 0 ? (scores[mid - 1] + scores[mid]) / 2 : scores[mid]
})

const prefersReducedMotion = computed(() =>
  typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches,
)

function viewerHref(key: string): string | undefined {
  return scorecardViewerUrl(key)
}

interface ScatterPoint {
  x: number
  y: number
  project: ScorecardReachProject
}

const chartData = computed<ChartData<'scatter', ScatterPoint[]>>(() => {
  const strongOrFair = props.projects.filter((p) => p.score >= 4.0)
  const weak = props.projects.filter((p) => p.score < 4.0)
  return {
    datasets: [
      {
        label: 'Strong / Fair (≥ 4.0)',
        data: strongOrFair.map((p) => ({ x: p.score, y: p.repoCount, project: p })),
        backgroundColor: '#39c5cf80',
        borderColor: '#39c5cf',
        borderWidth: 1.5,
        pointRadius: strongOrFair.map((p) => Math.min(12, 4 + Math.sqrt(p.packageCount) * 2)),
        pointHoverRadius: 9,
      },
      {
        label: 'Weak (< 4.0)',
        data: weak.map((p) => ({ x: p.score, y: p.repoCount, project: p })),
        backgroundColor: '#e6edf340',
        borderColor: '#e6edf3',
        borderWidth: 2,
        pointRadius: weak.map((p) => Math.min(13, 5 + Math.sqrt(p.packageCount) * 2)),
        pointHoverRadius: 10,
      },
    ],
  }
})

const chartOptions = computed<ChartOptions<'scatter'>>(() => ({
  responsive: true,
  maintainAspectRatio: false,
  animation: prefersReducedMotion.value ? false : undefined,
  scales: {
    x: {
      min: 0,
      max: 10,
      grid: { color: '#21262d' },
      ticks: { color: '#8b949e', stepSize: 2 },
      title: { display: true, text: 'OpenSSF Scorecard score', color: '#8b949e' },
    },
    y: {
      beginAtZero: true,
      grid: { color: '#21262d' },
      ticks: { color: '#8b949e', precision: 0 },
      title: { display: true, text: 'Repositories using project', color: '#8b949e' },
    },
  },
  plugins: {
    legend: { display: false },
    tooltip: {
      callbacks: {
        label: (ctx) => {
          const raw = ctx.raw as ScatterPoint | undefined
          if (!raw?.project) return ''
          const p = raw.project
          return `${p.projectKey}: ${p.score.toFixed(1)}/10 · ${p.repoCount} repos · ${p.packageCount} pkgs`
        },
      },
    },
  },
}))
</script>
