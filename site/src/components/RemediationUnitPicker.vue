<template>
  <div class="mt-5 space-y-3">
    <article
      v-for="module in modules"
      :key="module.manifest"
      class="rounded border border-surface-border p-4"
      :class="module.unit ? 'bg-surface-overlay' : 'opacity-70'"
    >
      <div class="flex flex-wrap items-center justify-between gap-4">
        <label class="flex items-center gap-3">
          <input
            v-if="module.unit"
            :checked="!!selected[module.unit.id]"
            type="checkbox"
            class="accent-accent"
            @change="toggleSelected(module.unit.id, ($event.target as HTMLInputElement).checked)"
          >
          <span class="font-mono text-sm text-gray-200">{{ module.manifest }}</span>
        </label>
        <label
          v-if="module.unit"
          class="text-xs text-gray-400"
        >Upgrade ceiling
          <select
            :value="levels[module.unit.id] ?? 'patch'"
            class="field ml-2"
            @change="updateLevel(module.unit.id, ($event.target as HTMLSelectElement).value)"
          >
            <option value="patch">Patch</option>
            <option value="minor">Minor</option>
            <option value="major">Major</option>
          </select>
        </label>
      </div>
      <p
        v-if="module.unavailable"
        class="mt-3 text-xs leading-5 text-warn"
      >
        {{ module.unavailable }}
      </p>
      <template v-if="module.unit">
        <p
          v-if="module.unit.toolchain"
          class="mt-3 text-xs text-gray-500"
        >
          Toolchain: {{ module.unit.toolchain.id }} / Node {{ module.unit.toolchain.node_version }} / npm {{ module.unit.toolchain.npm_version }} (pinned to this draft)
        </p>
        <p class="mt-3 text-xs text-gray-500">
          {{ module.unit.vulns.join(' · ') }}
        </p>
        <div
          v-for="pkg in module.unit.direct_packages ?? []"
          :key="pkg.name"
          class="mt-3 flex flex-wrap items-center gap-3 border-t border-surface-border pt-3"
        >
          <span class="min-w-40 font-mono text-xs text-gray-400">
            {{ pkg.name }} <span class="text-gray-600">{{ pkg.version }}</span>
          </span>
          <template v-if="pkg.can_select_version !== false">
            <label
              class="sr-only"
              :for="choiceKey(module.unit.id, pkg.name)"
            >Target choice for {{ pkg.name }}</label>
            <select
              :id="choiceKey(module.unit.id, pkg.name)"
              :value="choices[choiceKey(module.unit.id, pkg.name)] ?? 'automatic'"
              class="field"
              :disabled="!selected[module.unit.id]"
              @change="updateChoice(module.unit.id, pkg.name, ($event.target as HTMLSelectElement).value)"
            >
              <option value="automatic">
                Automatic solver
              </option>
              <option value="exact">
                Exact version…
              </option>
              <option
                v-if="pkg.recommended_version"
                value="gossip"
              >
                Gossip recommendation · {{ pkg.recommended_version }}
              </option>
            </select>
            <template v-if="(choices[choiceKey(module.unit.id, pkg.name)] ?? 'automatic') === 'exact'">
              <input
                :value="versions[choiceKey(module.unit.id, pkg.name)] ?? ''"
                class="field w-36"
                type="text"
                :aria-label="`Exact version for ${pkg.name}`"
                :disabled="!selected[module.unit.id]"
                placeholder="1.2.3"
                @input="updateVersion(module.unit.id, pkg.name, ($event.target as HTMLInputElement).value)"
              >
              <label class="flex items-center gap-1.5 text-xs text-gray-400">
                <input
                  :checked="!!prereleases[choiceKey(module.unit.id, pkg.name)]"
                  type="checkbox"
                  class="accent-accent"
                  :disabled="!selected[module.unit.id]"
                  @change="updatePrerelease(module.unit.id, pkg.name, ($event.target as HTMLInputElement).checked)"
                >
                <span>Allow prerelease</span>
              </label>
            </template>
          </template>
          <span
            v-else
            class="text-xs text-gray-500"
          >Automatic solver only</span>
        </div>
      </template>
    </article>
  </div>
</template>

<script setup lang="ts">
import type { RemediationModule } from '@/api/remediation'

const props = defineProps<{
  modules: RemediationModule[]
  selected: Record<string, boolean>
  levels: Record<string, string>
  choices: Record<string, string>
  versions: Record<string, string>
  prereleases: Record<string, boolean>
}>()

const emit = defineEmits<{
  'update:selected': [value: Record<string, boolean>]
  'update:levels': [value: Record<string, string>]
  'update:choices': [value: Record<string, string>]
  'update:versions': [value: Record<string, string>]
  'update:prereleases': [value: Record<string, boolean>]
}>()

const choiceKey = (unit: string, pkg: string) => JSON.stringify([unit, pkg])

function toggleSelected(id: string, value: boolean) {
  emit('update:selected', { ...props.selected, [id]: value })
}
function updateLevel(id: string, value: string) {
  emit('update:levels', { ...props.levels, [id]: value })
}
function updateChoice(unitID: string, pkgName: string, value: string) {
  emit('update:choices', { ...props.choices, [choiceKey(unitID, pkgName)]: value })
}
function updateVersion(unitID: string, pkgName: string, value: string) {
  emit('update:versions', { ...props.versions, [choiceKey(unitID, pkgName)]: value })
}
function updatePrerelease(unitID: string, pkgName: string, value: boolean) {
  emit('update:prereleases', { ...props.prereleases, [choiceKey(unitID, pkgName)]: value })
}
</script>

<style scoped>
.field { @apply rounded border border-surface-border bg-surface-overlay px-3 py-2 text-xs text-gray-200 outline-none focus:border-accent; }
</style>
