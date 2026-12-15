// Convert Vite's production license inventory to the standard Hibou SBOM input.
import { readFileSync, renameSync, writeFileSync } from 'node:fs'
import { build } from 'vite'

const read = file => JSON.parse(readFileSync(file, 'utf8'))
const fileName = 'vite-licenses.json'
await build({ logLevel: 'error', build: { license: { fileName } } })
// Keep the build report out of the embedded UI.
renameSync(`../internal/ui/dist/${fileName}`, `../tmp/notices/${fileName}`)
const inventory = read(`../tmp/notices/${fileName}`)
if (!inventory.some(pkg => pkg.name === '@vue/runtime-core')) {
  throw new Error('Production UI inventory is missing the Vue runtime')
}

// Vite lists JS packages. These also supply generated CSS and the Vue
// export helper. Vite and Rollup helper notices live in NOTICES.manual.md.
for (const name of ['tailwindcss', '@vitejs/plugin-vue']) {
  inventory.push(read(`node_modules/${name}/package.json`))
}

// Check the two manual helper notices when Vite changes.
const manual = readFileSync('../NOTICES.manual.md', 'utf8')
const vite = readFileSync('node_modules/vite/LICENSE.md', 'utf8')
const core = vite.split('# Licenses of bundled dependencies')[0].split('released under the MIT license:')[1]?.trim()
const rollup = vite.split('## ').find(section => section.split('\n')[0].includes('@rollup/plugin-commonjs'))
  ?.match(/^>.*$/gm)?.map(line => line.slice(2)).join('\n').trim()
if (!core || !rollup ||
    !manual.includes(core) || !manual.includes(rollup)) {
  throw new Error('Review generated UI runtime helpers in NOTICES.manual.md against vite/LICENSE.md')
}

const { packages } = read('package-lock.json')
const locked = new Set(Object.entries(packages).map(([path, pkg]) =>
  `${pkg.name ?? path.split('node_modules/').at(-1)}@${pkg.version}`))
const components = new Map()
for (const { name, version } of inventory) {
  if (!name || !version || !locked.has(`${name}@${version}`)) {
    throw new Error(`Unexpected UI package ${name}@${version}. Run npm ci.`)
  }
  const purl = `pkg:npm/${name.split('/').map(encodeURIComponent).join('/')}@${encodeURIComponent(version)}`
  components.set(purl, { type: 'library', name, version, purl })
}

writeFileSync('../tmp/notices/site.cdx.json', JSON.stringify({
  bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, components: [...components.values()],
}, null, 2))
