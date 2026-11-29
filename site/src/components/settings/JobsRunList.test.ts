import { readFileSync } from 'node:fs'
import { compile } from '@vue/compiler-dom'
import { compileScript, parse } from '@vue/compiler-sfc'
import { ScriptTarget, transpileModule } from 'typescript'
import { describe, expect, it } from 'vitest'
import * as Vue from 'vue'
import { createRenderer, nextTick, ssrContextKey } from 'vue'

import type { InstanceJobRun } from '@/api/client'
import JobsRunList from './JobsRunList.vue'

interface TestNode {
  text: string
  children: TestNode[]
  parent: TestNode | null
  props: Record<string, unknown>
  value: string
  options: { selected: boolean, value: string }[]
  addEventListener: () => void
  removeEventListener: () => void
}

function node(text = ''): TestNode {
  return {
    text,
    children: [],
    parent: null,
    props: {},
    value: '',
    options: [],
    addEventListener: () => {},
    removeEventListener: () => {},
  }
}

const renderer = createRenderer<TestNode, TestNode>({
  createElement: () => node(),
  createText: text => node(text),
  createComment: () => node(),
  setText: (target, text) => { target.text = text },
  setElementText: (target, text) => { target.text = text; target.children = [] },
  parentNode: target => target.parent,
  nextSibling: target => target.parent?.children[target.parent.children.indexOf(target) + 1] ?? null,
  patchProp: (target, key, _prev, value) => { target.props[key] = value },
  insert(target, parent, anchor) {
    if (target.parent) target.parent.children.splice(target.parent.children.indexOf(target), 1)
    const index = anchor ? parent.children.indexOf(anchor) : -1
    parent.children.splice(index < 0 ? parent.children.length : index, 0, target)
    target.parent = parent
  },
  remove(target) {
    if (target.parent) target.parent.children.splice(target.parent.children.indexOf(target), 1)
    target.parent = null
  },
})

function text(target: TestNode): string {
  return target.text + target.children.map(text).join('')
}

function find(target: TestNode, predicate: (target: TestNode) => boolean): TestNode | undefined {
  if (predicate(target)) return target
  for (const child of target.children) {
    const match = find(child, predicate)
    if (match) return match
  }
}

function compileComponent() {
  const source = readFileSync(new URL('./JobsRunList.vue', import.meta.url), 'utf8')
  const { descriptor } = parse(source)
  const bindings = compileScript(descriptor, { id: 'jobs-run-list' }).bindings
  const { code } = compile(descriptor.template!.content, { mode: 'function', prefixIdentifiers: true, bindingMetadata: bindings })
  const { outputText } = transpileModule(code, { compilerOptions: { target: ScriptTarget.ES2022 } })
  return new Function('Vue', outputText)(Vue) as NonNullable<typeof JobsRunList.render>
}

const compiledRender = compileComponent()

function mount(runs: InstanceJobRun[], extraProps: Record<string, unknown> = {}) {
  const root = node()
  const app = renderer.createApp({
    ...JobsRunList,
    render: compiledRender,
  }, {
    runs,
    nowMs: Date.parse('2026-11-29T18:00:00Z'),
    ...extraProps,
  })
  app.provide(ssrContextKey, { modules: new Set() })
  app.mount(root)
  return { root, app }
}

describe('JobsRunList', () => {
  it('expands a failed advisory scan to show the full failure reason, provider breakdown, and metadata', async () => {
    const run: InstanceJobRun = {
      kind: 'advisory_scan',
      id: '11111111-2222-3333-4444-555555555555',
      label: 'hibouhq/hibou',
      detail: 'system · osv,trivy,cvelistv5',
      status: 'failed',
      queued_at: '2026-11-29T15:00:00Z',
      started_at: '2026-11-29T15:00:01Z',
      finished_at: '2026-11-29T15:00:17Z',
      worker_id: 'worker-1:42:abc',
      attempts: 0,
      error: '1 of 3 providers failed: cvelistv5: feed is catching up (50441 records pending)',
      providers: [
        { provider: 'osv', status: 'complete', advisories_found: 12, response_time_ms: 420 },
        { provider: 'trivy', status: 'complete', advisories_found: 8, response_time_ms: 1250 },
        { provider: 'cvelistv5', status: 'failed', response_time_ms: 5, error: 'cvelistv5: feed is catching up (50441 records pending)' },
      ],
    }

    const { root, app } = mount([run])
    try {
      expect(text(root)).toContain('cvelistv5: feed is catching up (50441 records pending)')
      expect(text(root)).not.toContain('Failure reason')
      expect(text(root)).not.toContain('Advisory providers')

      const toggle = find(root, target => target.props['aria-label'] === 'Show details for hibouhq/hibou')
      expect(toggle).toBeDefined()
      ;(toggle!.props.onClick as (ev?: { stopPropagation?: () => void }) => void)({ stopPropagation: () => {} })
      await nextTick()

      const expandedText = text(root)
      expect(expandedText).toContain('Failure reason')
      expect(expandedText).toContain('Advisory providers')
      expect(expandedText).toContain('420ms')
      expect(expandedText).toContain('12 advisories')
      expect(expandedText).toContain('worker-1:42:abc')
      expect(expandedText).toContain('11111111-2222-3333-4444-555555555555')
    } finally {
      app.unmount()
    }
  })

  it('auto-expands a run selected from the timeline', async () => {
    const run: InstanceJobRun = {
      kind: 'dep_extraction',
      id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
      label: 'hibouhq/hibou',
      detail: 'push · main',
      status: 'failed',
      queued_at: '2026-11-29T16:00:00Z',
      started_at: '2026-11-29T16:00:02Z',
      finished_at: '2026-11-29T16:05:02Z',
      worker_id: 'worker-2:99:xyz',
      attempts: 3,
      error: 'dependency extraction timed out after 5m0s (dep_inventory.timeout): context deadline exceeded',
    }

    const selected = Vue.ref<{ key: string, seq: number } | undefined>(undefined)
    const root = node()
    const CompiledJobsRunList = { ...JobsRunList, render: compiledRender } as Vue.Component
    const Wrapper = Vue.defineComponent({
      setup() {
        return () => Vue.h(CompiledJobsRunList, {
          runs: [run],
          nowMs: Date.parse('2026-11-29T18:00:00Z'),
          selectedRun: selected.value,
        })
      },
    })
    const app = renderer.createApp(Wrapper)
    app.provide(ssrContextKey, { modules: new Set() })
    app.mount(root)
    try {
      expect(text(root)).not.toContain('Failure reason')
      selected.value = { key: `${run.kind}-${run.id}`, seq: 1 }
      await nextTick()
      await nextTick()
      expect(text(root)).toContain('Failure reason')
      expect(text(root)).toContain('dep_inventory.timeout')
      expect(text(root)).toContain('worker-2:99:xyz')
    } finally {
      app.unmount()
    }
  })
})
