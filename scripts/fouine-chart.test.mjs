import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

const enabled = ['--set', 'hibou.fouineScan.enabled=true']
const version = value => ['--set-string', 'hibou.fouine.version=' + value]

function render(...args) {
    return spawnSync('helm', ['template', 'test', 'chart/hibou',
        '--show-only', 'templates/hibou-deployment.yaml',
        '--show-only', 'templates/hibou-worker-deployment.yaml',
        '--set', 'hibou.worker.enabled=true,hibou.worker.scratch.enabled=false',
        ...args], { encoding: 'utf8' })
}

function checkDownloader(deployment, pin = '', claim = '') {
    assert.match(deployment, /runAsNonRoot: true/)
    assert.match(deployment, /readOnlyRootFilesystem: true/)
    assert.doesNotMatch(deployment, /initContainers:|fouine-installer|\/usr\/local\/bin\/fouine/)
    assert.ok(deployment.includes('name: HIBOU_FOUINE_SCAN_VERSION\n              value: "' + pin + '"'))
    assert.ok(deployment.includes('name: HIBOU_FOUINE_SCAN_OFFLINE\n              value: "' + Boolean(claim) + '"'))
    assert.match(deployment, /name: HIBOU_FOUINE_SCAN_CACHE_DIR\s+value: \/var\/cache\/hibou\/fouine/)
    assert.match(deployment, /name: fouine-cache\s+mountPath: \/var\/cache\/hibou\/fouine/)
    assert.match(deployment, /startupProbe:\s+httpGet:\s+path: "\/api\/v1\/health"\s+port: http\s+periodSeconds: 5\s+failureThreshold: 61/)
    if (claim) {
        assert.match(deployment, /name: fouine-cache\s+persistentVolumeClaim:\s+claimName: "fouine-cache-pvc"/)
    } else {
        assert.match(deployment, /name: fouine-cache\s+emptyDir:\s+sizeLimit: 1Gi/)
    }
}

function checkDeployments(result, pin, claim) {
    assert.equal(result.status, 0, result.stderr)
    const deployments = result.stdout.split('kind: Deployment').slice(1)
    assert.equal(deployments.length, 2)
    for (const deployment of deployments) {
        checkDownloader(deployment, pin, claim)
    }
}

test('disabled scanning and blank pin leave out the downloader', () => {
    const off = render()
    assert.equal(off.status, 0, off.stderr)
    assert.doesNotMatch(off.stdout, /fouine-cache|startupProbe|fouine-installer|HIBOU_FOUINE_SCAN_VERSION/)
})

test('enabled scanning uses the server release by default and supports pinning and rollback', () => {
    checkDeployments(render(...enabled))
    checkDeployments(render(...enabled, ...version('0.5.1')), '0.5.1')
    checkDeployments(render(...enabled, ...version('0.5.0')), '0.5.0')
    checkDeployments(render(...enabled, ...version('0.5.1'), ...version('')))
    // An explicit version can support IDE and CI downloads without scan jobs.
    checkDeployments(render(...version('0.5.1')), '0.5.1')
})

test('offline mode mounts a dedicated persistent claim even without worker scratch', () => {
    checkDeployments(render(...version('0.5.0'),
        '--set', 'hibou.fouine.offline=true,hibou.fouine.existingClaim=fouine-cache-pvc'),
    '0.5.0', 'fouine-cache-pvc')
})

test('packaged chart activates the downloader with existing dogfood values', t => {
    const output = mkdtempSync(join(tmpdir(), 'hibou-packaged-'))
    t.after(() => rmSync(output, { recursive: true, force: true }))
    const pkg = spawnSync('helm', ['package', 'chart/hibou', '--version', '0.0.1', '-d', output], { encoding: 'utf8' })
    assert.equal(pkg.status, 0, pkg.stderr)
    const dogfood = spawnSync('helm', ['template', 'hibou', join(output, 'hibou-0.0.1.tgz'),
        '-n', 'hibou', '-f', 'infra/dogfood/values-dogfood.yaml',
        '--show-only', 'templates/hibou-deployment.yaml'], { encoding: 'utf8' })
    assert.equal(dogfood.status, 0, dogfood.stderr)
    checkDownloader(dogfood.stdout)
    const policy = dogfood.stdout.match(/name: HIBOU_FOUINE_SCAN_REPOSITORY_EXCLUSIONS\s+value: (.+)/)
    assert.ok(policy)
    const exclusions = JSON.parse(JSON.parse(policy[1]))
    const id = 'acfdf63e-97bd-418c-a8fe-6f19592ffd1d'
    assert.deepEqual(Object.keys(exclusions), [id])
    assert.equal(exclusions[id].excludeRustTests, true)
    assert.ok(exclusions[id].paths.includes('crates/*/tests/**'))
    assert.ok(!exclusions[id].paths.includes('rules/**'))
    assert.doesNotMatch(render(...enabled).stdout, /HIBOU_FOUINE_SCAN_REPOSITORY_EXCLUSIONS/)
})

test('rejects invalid versions and obsolete installer image configuration', () => {
    for (const args of [version('latest'), version('v0.5.0'), version('0.05.0'), version('../0.5.0'),
        ['--skip-schema-validation', ...version('0.5.0-rc.1')],
        ['--set-string', 'hibou.fouine.image=ghcr.io/hibouhq/fouine-installer:latest']]) {
        const result = render(...args)
        assert.notEqual(result.status, 0)
        assert.match(result.stderr, /fouine/i)
    }
})
