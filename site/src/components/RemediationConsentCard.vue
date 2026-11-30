<template>
  <div>
    <label class="flex items-start gap-2 text-xs leading-5 text-gray-400">
      <input
        v-model="agreed"
        type="checkbox"
        class="mt-1 accent-accent"
        :disabled="disabled"
      >
      <span>{{ label }}</span>
    </label>
    <button
      type="button"
      class="secondary mt-3"
      :disabled="disabled || !agreed"
      @click="submit"
    >
      {{ buttonLabel }}
    </button>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue'

defineProps<{
  label: string
  buttonLabel: string
  disabled?: boolean
}>()

const emit = defineEmits<{ submit: [] }>()
const agreed = ref(false)

function submit() {
  if (!agreed.value) return
  agreed.value = false
  emit('submit')
}
</script>

<style scoped>
.secondary { @apply rounded border border-surface-border px-3 py-2 text-xs text-gray-300 transition hover:border-accent/50 hover:text-accent disabled:cursor-not-allowed disabled:opacity-40; }
</style>
