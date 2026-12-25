import type { Node } from '@babel/types'
import { walkAST, unwrapExpression } from './ast.js'
import { parseJsonc } from './tsconfig.js'
import type { FileContext } from '../types.js'

// The configs an import alias can be in besides tsconfig.json: Vite's and webpack's resolve.alias
// (in their own config, or in a framework's), Babel's module-resolver
const CONFIG_FILE = /(?:^|\/)(?:(?:vite|vitest|webpack|rspack|rsbuild|rollup|next|astro|svelte|nuxt|vue|babel|metro|craco|quasar|electron\.vite|farm)\.config|\.?babelrc)(?:\.\w+)?\.[cm]?[jt]s$/

// Deno's import map, which Supabase's Edge Functions use too: "imports": { "std/": "https://…" }
const IMPORT_MAP = /(?:^|\/)(?:deno|import_map)\.json$/

/**
 * The prefixes that the bundler configs of the scanned files name a folder by: `@app` for
 * `alias: { '@app': './src/app' }`, `[{ find: '@app', … }]` and `'@app/*'`. An alias from a
 * config anywhere in the tree counts for every file
 */
export function readBundlerAliases(files: FileContext[]): Set<string> {
  const aliases = new Set<string>()
  const add = (name: string) => {
    const prefix = name.replace(/\$$|\/?\*?$/, '')
    if (prefix) aliases.add(prefix)
  }
  const text = (node: Node | null | undefined): string | null =>
    node?.type === 'StringLiteral' ? node.value : node?.type === 'Identifier' ? node.name : null

  for (const file of files) {
    if (IMPORT_MAP.test(file.relativePath)) {
      try {
        const { imports } = parseJsonc(file.content) as { imports?: Record<string, unknown> }
        for (const name of Object.keys(imports ?? {})) add(name)
      } catch {
        // Not JSON
      }
      continue
    }
    if (!file.ast || !CONFIG_FILE.test(file.relativePath) || !file.content.includes('alias')) continue
    try {
      walkAST(file.ast.program, (node) => {
        if (node.type !== 'ObjectProperty' || node.computed || !/^(?:alias|aliases|resolveAlias)$/.test(text(node.key) ?? '')) return
        const value = unwrapExpression(node.value)
        if (value.type === 'ObjectExpression') {
          for (const p of value.properties) {
            const name = p.type === 'ObjectProperty' && !p.computed ? text(p.key) : null
            if (name) add(name)
          }
        } else if (value.type === 'ArrayExpression') {
          for (const element of value.elements) {
            if (element?.type !== 'ObjectExpression') continue
            for (const p of element.properties) {
              if (p.type === 'ObjectProperty' && text(p.key) === 'find' && p.value.type === 'StringLiteral') add(p.value.value)
            }
          }
        }
      })
    } catch {
      // Nested too deep to walk
    }
  }
  return aliases
}
