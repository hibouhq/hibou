import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

const workflow = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8')
const digest = `ghcr.io/hibouhq/hibou-cache@sha256:${'a'.repeat(64)}`

function step(name) {
    const match = workflow.match(new RegExp(`^( {6}| {10})- name: ${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\n`, 'm'))
    assert.ok(match, `missing workflow step: ${name}`)
    const indent = match[1]
    const start = match.index + match[0].length
    return workflow.slice(start).split(new RegExp(`^${indent}- |^      - `, 'm'))[0]
}

function publish(t, overrides = {}, baseImage = digest, workloadBaseImage = digest) {
    const root = mkdtempSync(join(tmpdir(), 'hibou-ci-image-test-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const bin = join(root, 'bin')
    mkdirSync(bin)
    const scripts = join(root, '.github', 'scripts')
    mkdirSync(scripts, { recursive: true })
    for (const name of ['check-workload-image.sh', 'check-workload-npm.cjs']) {
        copyFileSync(new URL(`../.github/scripts/${name}`, import.meta.url), join(scripts, name))
    }
    writeFileSync(join(root, 'apko-base-image.txt'), `${baseImage}\n`)
    writeFileSync(join(root, 'apko-workload-node22-base-image.txt'), `${workloadBaseImage}\n`)
    for (const command of ['docker', 'git']) {
        const path = join(bin, command)
        writeFileSync(path, `#!${process.execPath}
const { appendFileSync, readFileSync } = require('node:fs')
const args = process.argv.slice(2)
if (${JSON.stringify(command)} === 'git') {
    if (args[0] !== 'tag') process.exit(1)
    process.stdout.write(process.env.TEST_TAGS)
} else {
    const names = ['BASE_IMAGE', 'TOOLCHAIN_IMAGE', 'REPO', 'WORKLOAD_REPO', 'CACHE_REPO', 'GIT_BRANCH',
        'GIT_TARGET_BRANCH', 'GIT_DEFAULT_BRANCH', 'RELEASE_VERSION',
        'STABLE_RELEASE', 'LATEST', 'SHA_TAG', 'CACHE_PUSH', 'PUSH',
        'INCLUDE_EXTRA_CLI_BINARIES', 'SOURCE_DATE_EPOCH', 'GITHUB_SHA']
    appendFileSync(process.env.TEST_CALLS, JSON.stringify({
        args, env: Object.fromEntries(names.map(name => [name, process.env[name]])),
        input: args[0] === 'run' && args.includes('--workdir') ? readFileSync(0, 'utf8') : undefined
    }) + '\\n')
    if (args[0] === 'run' && args.includes('/usr/bin/npm') && process.env.TEST_FAIL_NPM === 'true') process.exit(1)
    if (args[0] === 'run' && args.includes('--workdir') && process.env.TEST_FAIL_INSTALL === 'true') process.exit(1)
}
`)
        chmodSync(path, 0o755)
    }
    const script = step('Build and push image').split('        run: |\n')[1]
    assert.ok(script, 'image publishing must run directly on the host')
    const env = {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        TEST_CALLS: join(root, 'calls.jsonl'),
        TEST_TAGS: 'v1.2.0\nv1.1.0\n',
        TEST_FAIL_NPM: '',
        TEST_FAIL_INSTALL: '',
        REPO: 'HibouHQ/Hibou',
        GITHUB_SHA: '1234567890abcdef',
        GITHUB_EVENT_NAME: 'release',
        GITHUB_REF: 'refs/tags/v1.2.0-alpha.1',
        GIT_BRANCH: 'v1.2.0-alpha.1',
        GIT_TARGET_BRANCH: '',
        GIT_DEFAULT_BRANCH: 'main',
        SOURCE_DATE_EPOCH: '1234567890',
        IS_RELEASE: 'true',
        REF_NAME: 'v1.2.0-alpha.1',
    }
    for (const name of ['BASE_IMAGE', 'CACHE_REPO', 'RELEASE_VERSION', 'STABLE_RELEASE',
        'LATEST', 'SHA_TAG', 'CACHE_PUSH', 'PUSH', 'INCLUDE_EXTRA_CLI_BINARIES']) {
        delete env[name]
    }
    Object.assign(env, overrides)
    const result = spawnSync('bash', ['-c', script.replace(/^ {10}/gm, '')], {
        cwd: root, env, encoding: 'utf8',
    })
    return {
        result,
        calls() {
            return readFileSync(env.TEST_CALLS, 'utf8').trim().split('\n').map(line => JSON.parse(line))
        },
    }
}

function bake(run) {
    assert.equal(run.result.status, 0, run.result.stderr)
    const call = run.calls().find(call => call.args[0] === 'buildx' && call.args[1] === 'bake')
    assert.ok(call, 'must build the image')
    assert.deepEqual(call.args, ['buildx', 'bake', '-f', 'docker-bake.hcl', 'default', 'workload-node22', '--metadata-file', 'bake-metadata.json'])
    assert.equal(call.env.BASE_IMAGE, digest)
    assert.equal(call.env.TOOLCHAIN_IMAGE, digest)
    assert.equal(call.env.REPO, 'ghcr.io/hibouhq/hibou')
    assert.equal(call.env.WORKLOAD_REPO, 'ghcr.io/hibouhq/hibou-workload-node22')
    assert.equal(call.env.CACHE_REPO, 'ghcr.io/hibouhq/hibou-cache')
    assert.equal(call.env.PUSH, 'true')
    assert.equal(call.env.SOURCE_DATE_EPOCH, '1234567890')
    assert.equal(call.env.GITHUB_SHA, '1234567890abcdef')
    return call.env
}

test('base image stays in the devcontainer; runtime publishing uses host Docker without DinD', () => {
    const publishArtifactsCond = /if: github\.event_name != 'pull_request' \|\| \(github\.event\.pull_request\.head\.repo\.full_name == github\.repository && contains\(github\.event\.pull_request\.labels\.\*\.name, 'publish-artifacts'\)\)/
    const base = step('Publish base image')
    assert.match(base, /uses: \.\/\.github\/actions\/devcontainer-ci/)
    assert.match(base, publishArtifactsCond)
    assert.match(base, /apko publish --lockfile apko\.lock\.json/)
    assert.match(base, /printf '%s\\n' "\$\{BASE_IMAGE\}" > apko-base-image\.txt/)
    const image = step('Build and push image')
    assert.match(image, publishArtifactsCond)
    assert.doesNotMatch(image, /uses:|docker-init|sudo|apko publish|GITHUB_TOKEN/)
    const chart = step('Publish Helm chart')
    assert.match(chart, publishArtifactsCond)
    const signImage = step('Sign image')
    assert.match(signImage, /if: github\.event_name != 'pull_request'/)
    const signChart = step('Sign Helm chart')
    assert.match(signChart, /if: github\.event_name != 'pull_request'/)
    assert.match(workflow, /node --test scripts\/ci-image\.test\.mjs/)
    assert.ok(workflow.indexOf('- name: Log in to GHCR') < workflow.indexOf('- name: Build and push image'))
    assert.ok(workflow.indexOf('- name: Publish base image') < workflow.indexOf('- name: Build and push image'))
})

test('same-repo PR with publish-artifacts label publishes floating pr-<num> tag without cache writes', t => {
    const env = bake(publish(t, {
        GITHUB_EVENT_NAME: 'pull_request',
        GITHUB_REF: 'refs/pull/42/merge',
        GIT_BRANCH: 'feat/demo',
        GIT_TARGET_BRANCH: 'main',
        IS_RELEASE: 'false',
        REF_NAME: '42/merge',
        PR_NUMBER: '42',
    }))
    assert.equal(env.SHA_TAG, 'pr-42')
    assert.equal(env.CACHE_PUSH, 'false')
    assert.equal(env.RELEASE_VERSION, undefined)
    assert.equal(env.INCLUDE_EXTRA_CLI_BINARIES, 'false')
})

test('prereleases publish version tags without stable tags or cache writes', t => {
    const env = bake(publish(t))
    assert.equal(env.RELEASE_VERSION, '1.2.0-alpha.1')
    assert.equal(env.STABLE_RELEASE, undefined)
    assert.equal(env.LATEST, undefined)
    assert.equal(env.SHA_TAG, '')
    assert.equal(env.CACHE_PUSH, 'false')
    assert.equal(env.INCLUDE_EXTRA_CLI_BINARIES, 'true')
})

test('newest stable release retains latest and stable tagging', t => {
    const env = bake(publish(t, { REF_NAME: 'v1.2.0' }))
    assert.equal(env.RELEASE_VERSION, '1.2.0')
    assert.equal(env.STABLE_RELEASE, 'true')
    assert.equal(env.LATEST, 'true')
    assert.equal(env.CACHE_PUSH, 'false')
})

test('older stable release does not overwrite latest', t => {
    const env = bake(publish(t, { REF_NAME: 'v1.1.0' }))
    assert.equal(env.STABLE_RELEASE, 'true')
    assert.equal(env.LATEST, undefined)
})

test('exact main push retains SHA tags, cache writes, and Linux-only CLI binaries', t => {
    const env = bake(publish(t, {
        GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main',
        GIT_BRANCH: 'main', IS_RELEASE: 'false', REF_NAME: 'main',
    }))
    assert.equal(env.SHA_TAG, 'sha-1234567')
    assert.equal(env.CACHE_PUSH, 'true')
    assert.equal(env.RELEASE_VERSION, undefined)
    assert.equal(env.INCLUDE_EXTRA_CLI_BINARIES, 'false')
})

test('a similarly named branch never writes main tags or cache', t => {
    const env = bake(publish(t, {
        GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main/other',
        GIT_BRANCH: 'main/other', IS_RELEASE: 'false',
    }))
    assert.equal(env.CACHE_PUSH, 'false')
    assert.equal(env.SHA_TAG, '')
    assert.equal(env.GIT_BRANCH, 'main-other')
})

test('unapproved or mutable base image references fail before invoking Docker', t => {
    for (const ref of ['ghcr.io/hibouhq/hibou-cache:apko-base',
        `ghcr.io/other/image@sha256:${'a'.repeat(64)}`, `${digest}\nextra`]) {
        const run = publish(t, {}, ref)
        assert.notEqual(run.result.status, 0)
        assert.match(run.result.stdout + run.result.stderr, /digest reference/)
        assert.throws(run.calls, /ENOENT/)
    }
})

test('workload image builds in parallel from locked apko base and signs in parallel', t => {
    const base = step('Publish base image')
    assert.match(base, /apko publish --lockfile apko\.workload-node22\.lock\.json apko\.workload-node22\.yaml/)
    assert.match(base, /wait "\$\{pid_base\}"/)
    assert.match(base, /wait "\$\{pid_workload\}"/)
    const signWorkload = step('Sign workload image')
    assert.match(signWorkload, /if: github\.event_name != 'pull_request'/)
    const run = publish(t, {}, digest, 'ghcr.io/hibouhq/hibou-cache:apko-workload-node22-base')
    assert.notEqual(run.result.status, 0)
    assert.match(run.result.stdout + run.result.stderr, /workload base image digest reference/)
    assert.throws(run.calls, /ENOENT/)
})

test('workload tools run on both architectures before the image is published', t => {
    const run = publish(t)
    bake(run)
    const calls = run.calls()
    const toolChecks = calls.filter(call => call.args[0] === 'run' && call.args.includes('--version'))
    assert.deepEqual(toolChecks.map(({ args }) => [
        args[args.indexOf('--platform') + 1],
        args[args.indexOf('--entrypoint') + 1],
    ]), [
        ['linux/amd64', '/usr/bin/node'],
        ['linux/amd64', '/usr/bin/npm'],
        ['linux/arm64', '/usr/bin/node'],
        ['linux/arm64', '/usr/bin/npm'],
    ])
    const installChecks = calls.filter(call => call.args[0] === 'run' && call.args.includes('--workdir'))
    assert.deepEqual(installChecks.map(({ args }) => args[args.indexOf('--platform') + 1]), ['linux/amd64', 'linux/arm64'])
    for (const check of installChecks) {
        assert.ok(check.args.includes('-i'))
        assert.equal(check.args.at(-1), '-')
        assert.equal(check.input, readFileSync(new URL('../.github/scripts/check-workload-npm.cjs', import.meta.url), 'utf8'))
    }
    assert.ok(calls.indexOf(installChecks.at(-1)) < calls.findIndex(call => call.args[0] === 'buildx' && call.args[1] === 'bake'))
})

test('unusable npm prevents image publishing', t => {
    const run = publish(t, { TEST_FAIL_NPM: 'true' })
    assert.notEqual(run.result.status, 0)
    const calls = run.calls()
    assert.ok(calls.some(call => call.args[0] === 'run' && call.args.includes('/usr/bin/npm')))
    assert.ok(!calls.some(call => call.args[0] === 'buildx' && call.args[1] === 'bake'))
})

test('a failed npm install prevents image publishing', t => {
    const run = publish(t, { TEST_FAIL_INSTALL: 'true' })
    assert.notEqual(run.result.status, 0)
    const calls = run.calls()
    assert.ok(calls.some(call => call.args[0] === 'run' && call.args.includes('--workdir')))
    assert.ok(!calls.some(call => call.args[0] === 'buildx' && call.args[1] === 'bake'))
})
