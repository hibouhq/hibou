const fs = require('node:fs')
const { spawnSync } = require('node:child_process')

for (const shell of ['/bin/sh', '/bin/bash', '/usr/bin/dash', '/usr/bin/busybox']) {
    if (fs.existsSync(shell)) throw new Error(`unexpected shell: ${shell}`)
}

const pkg = { name: 'hibou-smoke', version: '1.0.0' }
fs.writeFileSync('package.json', JSON.stringify(pkg))
fs.writeFileSync('package-lock.json', JSON.stringify({ ...pkg, lockfileVersion: 3, packages: { '': pkg } }))

const result = spawnSync('/usr/bin/npm', ['ci', '--ignore-scripts', '--no-audit', '--no-fund', '--offline'], { stdio: 'inherit' })
if (result.error) throw result.error
if (result.status !== 0) process.exit(1)
