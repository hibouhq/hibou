import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

function deploy(t, overrides = {}) {
    const root = mkdtempSync(join(tmpdir(), 'hibou-dogfood-deploy-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const bin = join(root, 'bin')
    mkdirSync(bin)
    for (const name of ['gh', 'helm']) {
        const path = join(bin, name)
        writeFileSync(path, `#!${process.execPath}\nprocess.exit(0)\n`)
        chmodSync(path, 0o755)
    }
    const kubectl = join(bin, 'kubectl')
    writeFileSync(kubectl, `#!${process.execPath}
if (process.argv[2] === 'version') process.exit(0)
if (process.argv[2] === 'get' && process.argv[3] === 'configmap') {
    if (process.env.TEST_KUBECTL_FAILURE === 'true') process.exit(1)
    process.stdout.write(process.env.TEST_MANAGED_ENABLED || '')
    process.exit(0)
}
process.exit(1)
`)
    chmodSync(kubectl, 0o755)
    const env = {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        TEST_MANAGED_ENABLED: 'false',
        TEST_KUBECTL_FAILURE: '',
    }
    delete env.HIBOU_DOGFOOD_REMEDIATION_VALUES
    Object.assign(env, overrides)
    return {
        root,
        run: (extra = {}) => spawnSync('bash', ['infra/dogfood/deploy.sh', '--no-wait', '--dry-run', '0.1.0'], {
            env: { ...env, ...extra }, encoding: 'utf8',
        }),
    }
}

test('passes the supplied remediation overlay after the base values', t => {
    const setup = deploy(t, { TEST_MANAGED_ENABLED: 'true' })
    const overlay = join(setup.root, 'remediation values.yaml')
    writeFileSync(overlay, 'managedRemediation:\n  enabled: true\n')
    const result = setup.run({ HIBOU_DOGFOOD_REMEDIATION_VALUES: overlay })
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, /--values \S*values-dogfood\.yaml --values \S*remediation\\ values\.yaml/)
})

test('refuses to drop an enabled remediation overlay', t => {
    const result = deploy(t, { TEST_MANAGED_ENABLED: 'true' }).run()
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /would disable managed remediation/)
})

test('allows existing deployments without managed remediation', t => {
    const result = deploy(t).run()
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, /--values \S*values-dogfood\.yaml/)
})

test('fails explicitly when the overlay or current setting cannot be read', t => {
    const missing = deploy(t, { HIBOU_DOGFOOD_REMEDIATION_VALUES: '/not-a-remediation-values-file' }).run()
    assert.notEqual(missing.status, 0)
    assert.match(missing.stderr, /remediation values file not found/)
    const unreadable = deploy(t, { TEST_KUBECTL_FAILURE: 'true' }).run()
    assert.notEqual(unreadable.status, 0)
    assert.match(unreadable.stderr, /could not read the current managed remediation setting/)
})
