import { describe, expect, it } from 'vitest'
import { createSSRApp, h } from 'vue'
import { renderToString } from 'vue/server-renderer'
import RemediationDiffViewer from './RemediationDiffViewer.vue'
import RemediationUnitPicker from './RemediationUnitPicker.vue'
import { choiceID } from '@/composables/useRemediationJob'

const routerLinkStub = { template: '<a><slot /></a>' }

describe('RemediationUnitPicker and RemediationDiffViewer', () => {
  it('renders per-library severity-sorted CVE refs and deferred badges without the legacy unlinked wall', async () => {
    const app = createSSRApp({
      render: () => h(RemediationUnitPicker, {
        selected: { web: true },
        levels: { web: 'minor' },
        choices: {
          [choiceID('web', 'axios')]: 'automatic',
          [choiceID('web', 'lodash')]: 'skip',
        },
        versions: {},
        prereleases: {},
        strategy: 'minimal',
        provider: 'forgejo',
        slug: 'devtools',
        repoSlug: 'remediation-demo',
        modules: [{
          manifest: 'web/package.json',
          unit: {
            id: 'web',
            manager: 'npm',
            manifest: 'web/package.json',
            lockfile: 'web/package-lock.json',
            registry_origin: 'https://artifactory.corp.internal/npm',
            vulns: ['CVE-2025-27152', 'CVE-2021-23337'],
            upgrade_level: 'minor',
            direct_packages: [
              {
                name: 'axios',
                version: '1.6.2',
                min_safe_version: '1.7.4',
                recommended_version: '1.21.1',
                can_select_version: true,
                advisories: [{ id: 'CVE-2025-27152', severity: 'CRITICAL', title: 'SSRF in axios' }],
              },
              {
                name: 'lodash',
                version: '4.17.20',
                min_safe_version: '4.17.21',
                can_select_version: true,
                advisories: [{ id: 'CVE-2021-23337', severity: 'HIGH', title: 'Command injection' }],
              },
            ],
          },
        }],
      }),
    })
    app.component('RouterLink', routerLinkStub)

    const html = await renderToString(app)
    expect(html).toContain('Minimal safe fix')
    expect(html).toContain('Fixing <strong')
    expect(html).toContain('1/2</strong> packages')
    expect(html).toContain('1 deferred')
    expect(html).toContain('CVE-2025-27152')
    expect(html).toContain('CVE-2021-23337')
    expect(html).toContain('CRIT')
    expect(html).toContain('1 advisory deferred')
    expect(html).toContain('Keep 4.17.20')
    expect(html).toContain('Registry: https://artifactory.corp.internal/npm')
  })

  it('auto-collapses lockfiles while keeping manifest diffs expanded in RemediationDiffViewer', async () => {
    const sampleDiff = [
      'diff --git a/web/package.json b/web/package.json',
      'index 1111111..2222222 100644',
      '--- a/web/package.json',
      '+++ b/web/package.json',
      '@@ -1,3 +1,3 @@',
      '-    "axios": "^1.6.2"',
      '+    "axios": "^1.21.1"',
      'diff --git a/web/package-lock.json b/web/package-lock.json',
      'index 3333333..4444444 100644',
      '--- a/web/package-lock.json',
      '+++ b/web/package-lock.json',
      '@@ -10,2 +10,2 @@',
      '-      "version": "1.6.2"',
      '+      "version": "1.21.1"',
    ].join('\n')

    const html = await renderToString(createSSRApp({
      render: () => h(RemediationDiffViewer, { diff: sampleDiff }),
    }))
    expect(html).toContain('web/package.json')
    expect(html).toContain('web/package-lock.json')
    expect(html).toContain('Expand lockfiles')
    expect(html).toContain('&quot;axios&quot;: &quot;^1.21.1&quot;')
    expect(html).not.toContain('&quot;version&quot;: &quot;1.21.1&quot;')
  })

  it('recalculates remaining advisories and highlights remaining CVEs first when a partial pin is selected', async () => {
    const app = createSSRApp({
      render: () => h(RemediationUnitPicker, {
        selected: { 'api/pom.xml': true },
        levels: { 'api/pom.xml': 'minor' },
        choices: {
          [choiceID('api/pom.xml', 'com.fasterxml.jackson.core:jackson-databind')]: 'exact',
        },
        versions: {
          [choiceID('api/pom.xml', 'com.fasterxml.jackson.core:jackson-databind')]: '2.22.1',
        },
        prereleases: {},
        versionImpacts: {
          [choiceID('api/pom.xml', 'com.fasterxml.jackson.core:jackson-databind')]: {
            remainingIDs: ['CVE-2026-91777'],
            introducedIDs: [],
          },
        },
        modules: [{
          manifest: 'api/pom.xml',
          unit: {
            id: 'api/pom.xml',
            manager: 'maven',
            manifest: 'api/pom.xml',
            lockfile: '',
            vulns: ['CVE-2026-59889', 'CVE-2026-91777'],
            upgrade_level: 'minor',
            direct_packages: [
              {
                name: 'com.fasterxml.jackson.core:jackson-databind',
                version: '2.15.2',
                min_safe_version: '2.22.3',
                recommended_version: '2.23.0',
                can_select_version: true,
                advisories: [
                  { id: 'CVE-2026-59889', severity: 'MEDIUM' },
                  { id: 'CVE-2026-91777', severity: 'HIGH' },
                ],
              },
            ],
          },
        }],
      }),
    })
    app.component('RouterLink', routerLinkStub)

    const html = await renderToString(app)
    expect(html).toContain('1/2</strong> advisories')
    expect(html).toContain('1 remaining')
    expect(html).toContain('Fixes 1/2 · 1 remain')
    expect(html).toContain('Use safe 2.22.3')
    expect(html).toContain('Remaining (1)')
    expect(html).toContain('Fixed (1)')
    expect(html).toContain('Remains')
    // Remaining CVE-2026-91777 is sorted before fixed CVE-2026-59889
    expect(html.indexOf('CVE-2026-91777')).toBeLessThan(html.indexOf('CVE-2026-59889'))
  })

  it('does not flag root unit "." on unrelated error sentences and auto-collapses npm-shrinkwrap.json', async () => {
    const app = createSSRApp({
      render: () => h(RemediationUnitPicker, {
        selected: { '.': true },
        levels: { '.': 'minor' },
        choices: { [choiceID('.', 'axios')]: 'automatic' },
        versions: {},
        prereleases: {},
        failedError: 'generate unit api/pom.xml: version 1.0.0 failed.',
        modules: [{
          manifest: 'package.json',
          unit: {
            id: '.',
            manager: 'npm',
            manifest: 'package.json',
            lockfile: 'package-lock.json',
            vulns: ['CVE-1'],
            upgrade_level: 'minor',
            direct_packages: [{ name: 'axios', version: '1.6.2', can_select_version: true, advisories: [{ id: 'CVE-1', severity: 'HIGH' }] }],
          },
        }],
      }),
    })
    app.component('RouterLink', routerLinkStub)
    const unitHtml = await renderToString(app)
    expect(unitHtml).not.toContain('Failed verification')

    const shrinkDiff = [
      'diff --git a/npm-shrinkwrap.json b/npm-shrinkwrap.json',
      '--- a/npm-shrinkwrap.json',
      '+++ b/npm-shrinkwrap.json',
      '@@ -1,2 +1,2 @@',
      '-  "version": "1.6.2"',
      '+  "version": "1.7.4"',
    ].join('\n')
    const diffHtml = await renderToString(createSSRApp({
      render: () => h(RemediationDiffViewer, { diff: shrinkDiff }),
    }))
    expect(diffHtml).toContain('npm-shrinkwrap.json')
    expect(diffHtml).toContain('Expand lockfiles')
    expect(diffHtml).not.toContain('&quot;1.7.4&quot;')
  })
})
