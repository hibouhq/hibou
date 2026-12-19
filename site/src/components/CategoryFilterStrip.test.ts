import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { parse, compileScript } from '@vue/compiler-sfc'
import { compile } from '@vue/compiler-dom'
import ts from 'typescript'
import { createSSRApp, h } from 'vue'
import { renderToString } from 'vue/server-renderer'
import {
  parseCategoryQueryParam,
  serializeCategoryQueryParam,
  visibleCategoryChips,
} from '@/lib/categoryFilters'

function loadComponent() {
  const source = readFileSync(resolve(__dirname, 'CategoryFilterStrip.vue'), 'utf8')
  const { descriptor } = parse(source)
  const script = compileScript(descriptor, { id: 'category-filter-strip-test' })
  const tpl = compile(descriptor.template!.content, {
    mode: 'function',
    prefixIdentifiers: true,
    bindingMetadata: script.bindings,
  }).code
  const transpiled = ts.transpileModule(script.content, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  }).outputText
  const mod = { exports: {} as Record<string, unknown> }
  const req = (id: string) => {
    if (id === 'vue') return vueRuntime
    if (id === '@/lib/categoryFilters') {
      return { parseCategoryQueryParam, visibleCategoryChips }
    }
    throw new Error(`unexpected import: ${id}`)
  }
  new Function('require', 'module', 'exports', transpiled)(req, mod, mod.exports)
  const comp = mod.exports.default as Record<string, unknown>
  comp.render = new Function('Vue', tpl)(vueRuntime)
  return comp
}

import * as vueRuntime from 'vue'
const { computed, ref } = vueRuntime

describe('categoryFilters URL & chip helpers', () => {
  it('round-trips repeated category query params and ignores unknown legacy tokens', () => {
    const parsed = parseCategoryQueryParam(['reliability', 'security', 'bogus', 'security,licensing'])
    expect(parsed).toEqual(['security', 'reliability', 'licensing'])
    expect(serializeCategoryQueryParam(parsed)).toEqual(['security', 'reliability', 'licensing'])
    expect(serializeCategoryQueryParam([])).toBeUndefined()
  })

  it('shows only populated categories plus selected ones and sums All parity', () => {
    const model = visibleCategoryChips(
      { security: 2, reliability: 2, licensing: 1, future_unknown: 1 },
      ['performance'],
    )
    expect(model).not.toBeNull()
    expect(model!.allCount).toBe(6)
    expect(model!.chips.map((c) => [c.key, c.count])).toEqual([
      ['security', 2],
      ['reliability', 2],
      ['performance', 0],
      ['licensing', 1],
      ['other', 1],
    ])
  })

  it('returns null when counts are omitted (live rollback)', () => {
    expect(visibleCategoryChips(undefined, ['security'])).toBeNull()
  })
})

describe('CategoryFilterStrip accessibility and rollback', () => {
  it('renders aria-hidden icons, text-only License policy/Unclassified, aria-pressed, and hidden-blocker banner', async () => {
    const comp = loadComponent()
    const html = await renderToString(
      createSSRApp({
        render: () =>
          h(comp, {
            modelValue: ['reliability'],
            counts: { security: 2, reliability: 1, licensing: 1, other: 1 },
            hiddenBlockerCount: 2,
            filteredTotal: 0,
            hasAnyFilter: true,
          }),
      }),
    )
    expect(html).toContain('role="group"')
    expect(html).toContain('aria-label="Filter findings by category"')
    expect(html).toContain('aria-hidden="true">🛡️</span>')
    expect(html).toContain('aria-label="Security, 2 findings"')
    expect(html).toContain('aria-label="Reliability, 1 finding"')
    expect(html).toContain('License policy')
    expect(html).toContain('Unclassified')
    expect(html).toContain('aria-pressed="true"')
    expect(html).toContain('2 blockers hidden by category filter')
    expect(html).toContain('Show blockers')
    expect(html).toContain('Clear filters')
    // Ensure narrow-screen labelled multi-select exists.
    expect(html).toContain('<select multiple')
    // Ensure keyboard navigation handler is wired in the SFC source.
    const sfc = readFileSync(resolve(__dirname, 'CategoryFilterStrip.vue'), 'utf8')
    expect(sfc).toContain('ArrowRight')
    expect(sfc).toContain('ArrowLeft')
    expect(sfc).toContain('Home')
    expect(sfc).toContain('End')
  })

  it('hides completely when server omits category facet (live rollback)', async () => {
    const comp = loadComponent()
    const html = await renderToString(
      createSSRApp({
        render: () =>
          h(comp, {
            modelValue: ['security'],
            counts: undefined,
            hiddenBlockerCount: 3,
          }),
      }),
    )
    expect(html).toBe('<!--v-if-->')
  })
})
