<template>
  <div
    v-if="model !== null"
    class="space-y-2.5"
  >
    <div class="flex flex-wrap items-center gap-2">
      <!-- Desktop/tablet accessible category chip toolbar -->
      <div
        ref="groupRef"
        role="group"
        aria-label="Filter findings by category"
        class="hidden flex-wrap items-center gap-1.5 sm:flex"
        @keydown="onGroupKeydown"
      >
        <button
          type="button"
          class="inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition focus:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          :class="selected.length === 0
            ? 'border-accent/60 bg-accent-muted text-accent'
            : 'border-surface-border bg-surface-raised text-gray-300 hover:border-surface-border-subtle hover:text-gray-100'"
          :aria-pressed="selected.length === 0"
          :aria-label="`All categories, ${model.allCount} ${model.allCount === 1 ? 'finding' : 'findings'}`"
          data-category-chip="all"
          @click="selectAll"
        >
          <span>All</span>
          <span class="tabular-nums opacity-80">{{ model.allCount }}</span>
        </button>

        <button
          v-for="chip in model.chips"
          :key="chip.key"
          type="button"
          class="inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition focus:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          :class="selected.includes(chip.key)
            ? 'border-accent/60 bg-accent-muted text-accent'
            : 'border-surface-border bg-surface-raised text-gray-300 hover:border-surface-border-subtle hover:text-gray-100'"
          :aria-pressed="selected.includes(chip.key)"
          :aria-label="`${chip.label}, ${chip.count} ${chip.count === 1 ? 'finding' : 'findings'}`"
          :data-category-chip="chip.key"
          @click="toggleCategory(chip.key)"
        >
          <span
            v-if="chip.icon"
            aria-hidden="true"
          >{{ chip.icon }}</span>
          <span>{{ chip.label }}</span>
          <span class="tabular-nums opacity-80">{{ chip.count }}</span>
        </button>
      </div>

      <!-- Narrow-screen labelled multi-select (ADR-072) -->
      <label class="flex w-full items-center gap-2 text-xs text-gray-400 sm:hidden">
        <span class="shrink-0 font-medium">Categories</span>
        <select
          multiple
          aria-label="Filter findings by category"
          class="min-w-0 flex-1 rounded-md border border-surface-border bg-surface-overlay px-2 py-1 text-xs text-gray-100 focus:border-accent/60 focus:outline-none"
          :value="selected"
          @change="onSelectChange"
        >
          <option
            v-for="chip in model.chips"
            :key="chip.key"
            :value="chip.key"
          >
            {{ chip.label }} ({{ chip.count }})
          </option>
        </select>
      </label>
    </div>

    <!-- Hidden-blocker disclosure banner (ADR-072) -->
    <div
      v-if="selected.length > 0 && hiddenBlockerCount > 0"
      role="status"
      aria-live="polite"
      class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-100"
      data-testid="hidden-blockers-banner"
    >
      <span>
        {{ hiddenBlockerCount }} {{ hiddenBlockerCount === 1 ? 'blocker' : 'blockers' }} hidden by category filter
      </span>
      <button
        type="button"
        class="rounded border border-amber-400/50 bg-amber-500/20 px-2.5 py-1 font-medium text-amber-100 transition hover:bg-amber-500/30 focus:outline-none focus-visible:ring-2 focus-visible:ring-amber-400"
        data-testid="show-blockers-button"
        @click="selectAll"
      >
        Show blockers
      </button>
    </div>

    <!-- Zero-result Clear filters helper (ADR-072) -->
    <div
      v-if="filteredTotal === 0 && hasAnyFilter"
      role="status"
      aria-live="polite"
      class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-surface-border bg-surface-raised px-3 py-2 text-xs text-gray-300"
      data-testid="zero-results-clear"
    >
      <span>No findings match the current filters.</span>
      <button
        type="button"
        class="rounded border border-surface-border px-2.5 py-1 font-medium text-gray-100 transition hover:border-accent/50 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-accent"
        data-testid="clear-filters-button"
        @click="emit('clear-filters')"
      >
        Clear filters
      </button>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import {
  parseCategoryQueryParam,
  visibleCategoryChips,
  type FindingCategory,
} from '@/lib/categoryFilters'

const props = withDefaults(defineProps<{
  modelValue: string[]
  counts: Record<string, number> | undefined
  hiddenBlockerCount?: number
  filteredTotal?: number
  hasAnyFilter?: boolean
}>(), {
  hiddenBlockerCount: 0,
  filteredTotal: undefined,
  hasAnyFilter: false,
})

const emit = defineEmits<{
  'update:modelValue': [value: FindingCategory[]]
  'clear-filters': []
}>()

const groupRef = ref<HTMLElement | null>(null)
const selected = computed(() => parseCategoryQueryParam(props.modelValue))
const model = computed(() => visibleCategoryChips(props.counts, selected.value))

function selectAll() {
  emit('update:modelValue', [])
}

function toggleCategory(key: FindingCategory) {
  const next = new Set(selected.value)
  if (next.has(key)) {
    next.delete(key)
  } else {
    next.add(key)
  }
  emit('update:modelValue', parseCategoryQueryParam(Array.from(next)))
}

function onSelectChange(event: Event) {
  const target = event.target as HTMLSelectElement
  const values = Array.from(target.selectedOptions).map((opt) => opt.value)
  emit('update:modelValue', parseCategoryQueryParam(values))
}

function onGroupKeydown(event: KeyboardEvent) {
  const group = groupRef.value
  if (!group) return
  const buttons = Array.from(group.querySelectorAll<HTMLButtonElement>('button[data-category-chip]'))
  if (buttons.length === 0) return
  const current = buttons.indexOf(document.activeElement as HTMLButtonElement)
  if (current === -1) return
  let nextIdx = -1
  switch (event.key) {
    case 'ArrowRight':
      nextIdx = (current + 1) % buttons.length
      break
    case 'ArrowLeft':
      nextIdx = (current - 1 + buttons.length) % buttons.length
      break
    case 'Home':
      nextIdx = 0
      break
    case 'End':
      nextIdx = buttons.length - 1
      break
    default:
      return
  }
  event.preventDefault()
  buttons[nextIdx]?.focus()
}
</script>
