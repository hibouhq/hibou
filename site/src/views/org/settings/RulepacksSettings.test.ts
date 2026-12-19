import { readFileSync } from 'node:fs'
import { compile } from '@vue/compiler-dom'
import { compileScript, parse } from '@vue/compiler-sfc'
import { ScriptTarget, transpileModule } from 'typescript'
import { describe, expect, it, vi } from 'vitest'
import * as Vue from 'vue'
import { createRenderer, ssrContextKey } from 'vue'

import { api } from '@/api/client'
import RulepacksSettings from './RulepacksSettings.vue'

vi.mock('vue-router', () => ({
  useRoute: () => ({ params: { provider: 'github', slug: 'acme' } }),
}))
vi.mock('@/composables/useOrgRole', () => ({
  useOrgRole: () => ({ isOrgAdmin: { value: true } }),
}))
vi.mock('@/api/client', () => ({
  api: {
    listRulepackStacks: vi.fn(),
    listRulepackReleases: vi.fn(),
    getRulepackTrustPolicy: vi.fn(),
    rollbackRulepackStack: vi.fn(),
    runRulepackVerification: vi.fn(),
  },
}))

interface TestNode {
  tag: string
  text: string
  children: TestNode[]
  parent: TestNode | null
  props: Record<string, unknown>
}

function node(tag = '', text = ''): TestNode {
  return { tag, text, children: [], parent: null, props: {} }
}

const renderer = createRenderer<TestNode, TestNode>({
  createElement: tag => node(tag),
  createText: text => node('#text', text),
  createComment: () => node('#comment'),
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

function textOf(target: TestNode): string {
  return target.text + target.children.map(textOf).join('')
}

describe('RulepacksSettings', () => {
  it('renders active stacks, engines, releases, and trust policy with rollback', async () => {
    vi.mocked(api.listRulepackStacks).mockResolvedValue({
      data: {
        stacks: [{
          OrgID: 'org-1',
          StackID: 'default',
          Revision: 2,
          ActiveDigest: 'abcdef1234567890',
          PriorDigest: '0000111122223333',
          RuleIDs: ['acme/R1'],
          PriorRuleIDs: [],
          CanaryOnly: false,
        }],
        engines: [{ Digest: 'eng1234567890', Version: '0.3.0', Revoked: false }],
      },
    } as never)
    vi.mocked(api.listRulepackReleases).mockResolvedValue({
      data: {
        releases: [{
          Key: { OrgID: 'org-1', Namespace: 'acme', Name: 'sec', Version: '1.0.0' },
          ManifestDigest: 'man1234567890',
          Publisher: 'acme-pub',
          Origin: 'oci',
          RuntimeDigest: 'rt1',
          RuntimeSize: 100,
          TestsDigest: 'ts1',
          TestsSize: 50,
          License: 'Apache-2.0',
          MinEngine: '0.3.0',
        }],
      },
    } as never)
    vi.mocked(api.getRulepackTrustPolicy).mockResolvedValue({
      data: {
        configured: true,
        policy: {
          allowed_registries: ['ghcr.io'],
          namespace_owners: { acme: 'acme-pub' },
          trusted_keys_hex: {},
          revoked_key_ids: [],
          min_snapshot_epoch: 1,
        },
      },
    } as never)

    const root = node('root')
    const source = readFileSync(new URL('./RulepacksSettings.vue', import.meta.url), 'utf8')
    const { descriptor } = parse(source)
    const bindings = compileScript(descriptor, { id: 'rulepacks-settings' }).bindings
    const { code } = compile(descriptor.template!.content, { mode: 'function', prefixIdentifiers: true, bindingMetadata: bindings })
    const { outputText } = transpileModule(code, { compilerOptions: { target: ScriptTarget.ES2022 } })
    const render = new Function('Vue', outputText)(Vue) as NonNullable<typeof RulepacksSettings.render>
    const app = renderer.createApp({ ...RulepacksSettings, render })
    app.provide(ssrContextKey, { modules: new Set() })
    app.mount(root)
    await vi.waitFor(() => expect(textOf(root)).toContain('default'))

    const rendered = textOf(root)
    expect(rendered).toContain('Rulepacks & engine routing')
    expect(rendered).toContain('default')
    expect(rendered).toContain('0.3.0')
    expect(rendered).toContain('acme/sec')
    expect(rendered).toContain('ghcr.io')
    expect(rendered).toContain('Rollback')
    app.unmount()
  })
})
