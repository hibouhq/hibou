<template>
  <section class="space-y-3 rounded-lg border border-surface-border bg-surface-raised p-4 text-sm">
    <h3 class="font-semibold text-white">
      Public package lookups
    </h3>
    <p class="text-gray-400">
      Hibou checks package fingerprints automatically through deps.dev when enabled.
      Review unresolved npm, Cargo and Go packages here. Go approvals cover one version and checksum.
      GitHub approvals cover one pinned commit.
    </p>
    <button
      v-if="!opened"
      type="button"
      class="text-accent hover:underline"
      @click="load(false)"
    >
      Review packages
    </button>
    <template v-else>
      <form
        class="flex flex-wrap items-center gap-3"
        @submit.prevent="load(approved)"
      >
        <button
          v-for="tab in tabs"
          :key="tab.label"
          type="button"
          :aria-pressed="approved === tab.approved"
          :disabled="busy"
          :class="approved === tab.approved ? 'text-accent' : 'text-gray-400'"
          @click="load(tab.approved)"
        >
          {{ tab.label }}
        </button>
        <input
          v-model="search"
          type="search"
          aria-label="Package or repository"
          placeholder="Package or repository"
          class="min-w-0 flex-1 rounded bg-surface-overlay px-3 py-2 text-white"
        >
        <button
          type="submit"
          class="text-accent"
          :disabled="busy"
        >
          Search
        </button>
      </form>
      <p class="text-xs text-gray-400">
        {{ approved ? 'Revocation removes manual access. Automatic checksum verification runs independently.' :
          'Suggestions include open pull requests. Only select names you know are public. The displayed version and fingerprint are approved immediately.' }}
      </p>
      <p
        v-if="error"
        role="alert"
        class="text-danger"
      >
        {{ error }}
      </p>
      <p
        v-if="busy"
        role="status"
      >
        Loading…
      </p>
      <p
        v-else-if="!items.length && !error"
        class="text-gray-400"
      >
        No matching packages.
      </p>
      <div
        v-if="items.length"
        class="sticky top-0 z-10 flex flex-wrap items-center justify-between gap-2 bg-surface-raised py-2"
      >
        <label class="flex items-center gap-2 text-gray-200">
          <input
            type="checkbox"
            :checked="allSelected"
            :indeterminate="selected.length > 0 && !allSelected"
            :disabled="busy || !eligible.length"
            @change="togglePage"
          >
          {{ approved ? 'Select this page' : 'Select eligible default branch packages' }} ({{ eligible.length }})
        </label>
        <button
          type="button"
          class="rounded bg-accent px-3 py-1.5 font-medium text-white disabled:opacity-50"
          :disabled="busy || !selected.length"
          @click="save"
        >
          {{ approved ? 'Revoke' : 'Approve public lookups' }} ({{ selected.length }})
        </button>
      </div>
      <div
        v-for="item in items"
        :key="item.repo_id + item.digest"
        class="flex items-start gap-3 border-t border-surface-border py-2"
      >
        <input
          v-model="selected"
          type="checkbox"
          :value="item"
          :aria-label="item.purl + ' in ' + item.repo"
          class="mt-1"
          :disabled="busy || !canSelect(item)"
        >
        <div class="min-w-0 flex-1 break-all">
          <div class="flex flex-wrap justify-between gap-1">
            <span class="font-medium text-gray-200">{{ item.purl }} {{ item.pr_only ? '· PR only' : '' }}</span>
            <span class="text-gray-400">{{ item.repo }}</span>
          </div>
          <p class="text-xs text-gray-400">
            {{ item.binding.origin }} {{ item.binding.repository }} · {{ item.providers.join(', ') || 'No provider enabled' }}
          </p>
          <p
            v-if="item.private"
            class="text-xs text-warn"
          >
            Private namespace
          </p>
          <p
            v-else-if="!item.valid"
            class="text-xs text-warn"
          >
            Incomplete package identity or fingerprint
          </p>
          <p
            v-else-if="item.providers.length === 1 && item.providers[0] === 'deps.dev'"
            class="text-xs text-warn"
          >
            Direct registry verification is disabled.
          </p>
          <details class="mt-1 text-xs text-gray-400">
            <summary class="cursor-pointer">
              Source and fingerprint
            </summary>
            <p>{{ item.binding.path }}</p>
            <code>{{ item.binding.integrity || item.binding.commit }}</code>
          </details>
        </div>
      </div>
      <div class="flex gap-4 text-accent">
        <button
          v-if="offset"
          type="button"
          :disabled="busy"
          @click="load(approved, offset - 50)"
        >
          Previous
        </button>
        <button
          v-if="more"
          type="button"
          :disabled="busy"
          @click="load(approved, offset + 50)"
        >
          Next
        </button>
      </div>
    </template>
  </section>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { api, type LicenseLookup } from '@/api/client'
import { useToast } from '@/composables/useToast'

const props = defineProps<{ provider: string, slug: string }>()
const { pushToast } = useToast()
const tabs = [{ label: 'To review', approved: false }, { label: 'Approved here', approved: true }]
const opened = ref(false)
const approved = ref(false)
const busy = ref(false)
const search = ref('')
const error = ref('')
const offset = ref(0)
const more = ref(false)
const items = ref<LicenseLookup[]>([])
const selected = ref<LicenseLookup[]>([])
const eligible = computed(() => items.value.filter(item => canSelect(item) && (approved.value || !item.pr_only)))
const allSelected = computed(() => eligible.value.length > 0 && eligible.value.every(item => selected.value.includes(item)))

function togglePage() {
  const others = selected.value.filter(item => !eligible.value.includes(item))
  selected.value = allSelected.value ? others : [...others, ...eligible.value]
}

function canSelect(item: LicenseLookup) {
  return approved.value || (!item.private && item.valid && item.providers.length > 0)
}

async function load(showApproved: boolean, start = 0) {
  if (busy.value) return
  opened.value = true
  busy.value = true
  error.value = ''
  approved.value = showApproved
  offset.value = start
  selected.value = []
  items.value = []
  more.value = false
  try {
    const { data } = await api.licenseLookups(props.provider, props.slug, showApproved, search.value.trim(), start)
    items.value = data.items
    more.value = data.more
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Could not load packages'
  } finally {
    busy.value = false
  }
}

async function save() {
  if (busy.value || !selected.value.length) return
  const count = selected.value.length
  busy.value = true
  try {
    await api.setLicenseLookups(props.provider, props.slug, selected.value, !approved.value)
    pushToast({ title: approved.value ? `${count} revoked` : `${count} approved`, tone: 'success' })
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Could not save approval'
    return
  } finally {
    busy.value = false
  }
  await load(approved.value, items.value.length === count && !more.value ? Math.max(0, offset.value - 50) : offset.value)
}
</script>
