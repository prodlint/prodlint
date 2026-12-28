import { mkdirSync, writeFileSync } from 'node:fs'
import { defineConfig, type Options } from 'tsup'

// Everything is bundled, so an install is this package alone. Its dependencies used to be fetched
// at whatever version their ranges allowed that day, 118 packages of them, even for someone who
// had pinned prodlint. `scripts/notices.cjs` writes their licences to THIRD-PARTY-NOTICES.md.
const shared = (name: string): Options => ({
  format: ['esm'],
  target: 'node18',
  sourcemap: true,
  noExternal: [/.*/],
  metafile: true,
  // tsup gives all three the same file name, so the last would replace the others. The script
  // needs the inputs of each
  esbuildPlugins: [{
    name: 'inputs',
    setup(build) {
      build.onEnd(({ metafile }) => {
        mkdirSync('dist', { recursive: true })
        if (metafile) writeFileSync(`dist/${name}.inputs.json`, JSON.stringify(Object.keys(metafile.inputs)))
      })
    },
  }],
})

// The CommonJS packages in the bundle ask for Node's own modules with require(), which an ES
// module doesn't have
const REQUIRE = "import { createRequire as __createRequire } from 'node:module';\nconst require = __createRequire(import.meta.url);"

export default defineConfig([
  {
    ...shared('cli'),
    entry: { cli: 'src/cli.ts' },
    clean: true,
    banner: { js: `#!/usr/bin/env node\n${REQUIRE}` },
  },
  {
    ...shared('mcp'),
    entry: { mcp: 'src/mcp.ts' },
    banner: { js: `#!/usr/bin/env node\n${REQUIRE}` },
  },
  {
    ...shared('index'),
    entry: { index: 'src/index.ts' },
    dts: { resolve: [/^@babel\//] },
    banner: { js: REQUIRE },
  },
])
