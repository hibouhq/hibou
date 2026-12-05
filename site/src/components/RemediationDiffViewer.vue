<template>
  <div class="overflow-hidden rounded-lg border border-surface-border bg-[#0b1017]">
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-surface-border bg-surface-overlay/70 px-3.5 py-2 text-xs text-gray-400">
      <div class="flex items-center gap-3 font-mono">
        <span>{{ fileSections.length }} {{ fileSections.length === 1 ? 'file' : 'files' }} changed</span>
        <span class="text-emerald-300">+{{ totalAdditions }}</span>
        <span class="text-rose-300">-{{ totalDeletions }}</span>
      </div>
      <div class="flex items-center gap-3">
        <button
          v-if="hasLockfiles"
          type="button"
          class="text-[11px] text-accent hover:underline"
          @click="toggleAllLockfiles"
        >
          {{ anyLockfileExpanded ? 'Collapse lockfiles' : 'Expand lockfiles' }}
        </button>
        <span class="text-[11px] text-gray-500">Unified diff</span>
      </div>
    </div>

    <div
      class="divide-y divide-surface-border"
      role="region"
      aria-label="Verified dependency patch"
    >
      <div
        v-for="section in fileSections"
        :key="section.path"
      >
        <button
          type="button"
          class="flex w-full items-center justify-between gap-3 bg-surface-overlay/35 px-3.5 py-2 text-left text-xs transition hover:bg-surface-overlay/60"
          :aria-expanded="!isCollapsed(section)"
          @click="toggleSection(section)"
        >
          <span class="flex min-w-0 items-center gap-2">
            <span class="text-[10px] text-gray-500">{{ isCollapsed(section) ? '▸' : '▾' }}</span>
            <span class="truncate font-mono font-medium text-gray-200">{{ section.path }}</span>
            <span
              v-if="section.lockfile"
              class="rounded bg-surface-overlay px-1.5 py-0.5 text-[10px] text-gray-400"
            >Lockfile</span>
          </span>
          <span class="shrink-0 font-mono text-[11px]">
            <span class="text-emerald-300">+{{ section.additions }}</span>
            <span class="ml-2 text-rose-300">-{{ section.deletions }}</span>
          </span>
        </button>

        <div
          v-if="!isCollapsed(section)"
          class="max-h-96 overflow-auto font-mono text-xs leading-5"
          tabindex="0"
        >
          <div
            v-for="line in section.lines"
            :key="line.number"
            class="flex px-3 whitespace-pre"
            :class="lineClass(line.kind)"
          >
            <span class="w-10 shrink-0 select-none pr-3 text-right text-[10px] text-gray-600">{{ line.number }}</span>
            <span class="min-w-0 flex-1">{{ line.text || ' ' }}</span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'

type DiffLineKind = 'header' | 'hunk' | 'add' | 'del' | 'context'

interface DiffLine {
  number: number
  text: string
  kind: DiffLineKind
}

interface DiffSection {
  path: string
  lockfile: boolean
  additions: number
  deletions: number
  lines: DiffLine[]
}

const LOCKFILE_RE = /(?:^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|uv\.lock|go\.sum)$/

const props = defineProps<{
  diff: string
}>()

const overrides = ref<Record<string, boolean>>({})

const fileSections = computed<DiffSection[]>(() => {
  if (!props.diff.trim()) return []
  const rawLines = props.diff.replace(/\n$/, '').split('\n')
  const sections: DiffSection[] = []
  let current: DiffSection | null = null
  let lineNum = 0

  const ensureSection = (path: string) => {
    current = {
      path,
      lockfile: LOCKFILE_RE.test(path),
      additions: 0,
      deletions: 0,
      lines: [],
    }
    sections.push(current)
  }

  for (const text of rawLines) {
    if (text.startsWith('diff --git ')) {
      const match = /^diff --git a\/(.+?) b\/(.+)$/.exec(text)
      ensureSection(match?.[2] || text.slice('diff --git '.length))
      continue
    }
    lineNum++
    if (!current) {
      ensureSection('patch')
    }
    const section = current!
    let kind: DiffLineKind = 'context'
    if (text.startsWith('index ') || text.startsWith('--- ') || text.startsWith('+++ ')) {
      kind = 'header'
    } else if (text.startsWith('@@')) {
      kind = 'hunk'
    } else if (text.startsWith('+')) {
      kind = 'add'
      section.additions++
    } else if (text.startsWith('-')) {
      kind = 'del'
      section.deletions++
    }
    section.lines.push({ number: lineNum, text, kind })
  }
  return sections
})

const totalAdditions = computed(() => fileSections.value.reduce((acc, s) => acc + s.additions, 0))
const totalDeletions = computed(() => fileSections.value.reduce((acc, s) => acc + s.deletions, 0))
const hasLockfiles = computed(() => fileSections.value.some((s) => s.lockfile))
const anyLockfileExpanded = computed(() => fileSections.value.some((s) => s.lockfile && !isCollapsed(s)))

function isCollapsed(section: DiffSection): boolean {
  if (Object.hasOwn(overrides.value, section.path)) {
    return !!overrides.value[section.path]
  }
  return section.lockfile
}

function toggleSection(section: DiffSection) {
  overrides.value = { ...overrides.value, [section.path]: !isCollapsed(section) }
}

function toggleAllLockfiles() {
  const nextCollapse = anyLockfileExpanded.value
  const next = { ...overrides.value }
  for (const section of fileSections.value) {
    if (section.lockfile) next[section.path] = nextCollapse
  }
  overrides.value = next
}

function lineClass(kind: DiffLineKind): string {
  switch (kind) {
    case 'header':
      return 'bg-surface-overlay/50 font-semibold text-gray-200'
    case 'hunk':
      return 'bg-sky-500/10 text-sky-300'
    case 'add':
      return 'bg-emerald-500/10 text-emerald-300'
    case 'del':
      return 'bg-rose-500/10 text-rose-300'
    default:
      return 'text-gray-400'
  }
}
</script>
