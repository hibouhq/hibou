import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

const script = new URL('../.github/scripts/check-image-notices.sh', import.meta.url).pathname
const runtime = `example.test/runtime@sha256:${'a'.repeat(64)}`
const workload = `example.test/workload@sha256:${'b'.repeat(64)}`

function run(t, mode = '', images = [runtime, workload]) {
    const root = mkdtempSync(join(tmpdir(), 'hibou-notices-test-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const docker = join(root, 'docker')
    const calls = join(root, 'calls')
    writeFileSync(docker, `#!/bin/bash
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$1" in
  pull) : ;;
  create) printf 'container-id\n' ;;
  cp)
    if [[ "$2" == */hibou/LICENSE && "$TEST_MODE" == missing ]]; then exit 1; fi
    if [[ "$2" == */hibou/LICENSE && "$TEST_MODE" == linked ]]; then ln -s "$TEST_CALLS" "$3"; exit; fi
    if [[ "$2" == */hibou/LICENSE && "$TEST_MODE" == empty ]]; then : > "$3"; else printf notice > "$3"; fi ;;
  rm) : ;;
  *) exit 1 ;;
esac
`)
    chmodSync(docker, 0o755)
    const result = spawnSync('bash', [script, ...images], {
        env: { ...process.env, PATH: `${root}:${process.env.PATH}`, TEST_CALLS: calls, TEST_MODE: mode },
        encoding: 'utf8',
    })
    let log = ''
    try { log = readFileSync(calls, 'utf8') } catch (error) { if (error.code !== 'ENOENT') throw error }
    return { result, log }
}

test('checks both image platforms and the applicable notices', (t) => {
    const { result, log } = run(t)
    assert.equal(result.status, 0, result.stderr)
    assert.equal((log.match(/^create /gm) || []).length, 4)
    assert.equal((log.match(/^pull /gm) || []).length, 4)
    assert.equal((log.match(/^cp .*\/hibou\/LICENSE /gm) || []).length, 4)
    assert.equal((log.match(/^cp .*\/hibou\/THIRD_PARTY_NOTICES\.md /gm) || []).length, 4)
    assert.equal((log.match(/^cp /gm) || []).length, 8)
    assert.match(log, /linux\/amd64/)
    assert.match(log, /linux\/arm64/)
})

for (const mode of ['missing', 'empty', 'linked']) {
    test(`rejects ${mode} notices and removes the container`, (t) => {
        const { result, log } = run(t, mode)
        assert.notEqual(result.status, 0)
        assert.match(log, /^rm -f container-id$/m)
    })
}

test('rejects mutable image references before invoking docker', (t) => {
    const { result, log } = run(t, '', ['example.test/runtime:latest', workload])
    assert.notEqual(result.status, 0)
    assert.equal(log, '')
})
