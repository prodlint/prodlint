import { describe, it, expect } from 'vitest'
import { existsSync, readFileSync } from 'node:fs'
import { builtinModules } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

// An install used to bring 118 more packages, at whatever versions their ranges allowed that day.
// One of them dropped Node 18 and 20 in a minor release, and `yarn add prodlint` stopped working
// there without a release of prodlint's. Everything is in the bundle now.

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))

describe('the published package', () => {
  it('has no dependencies', () => {
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) expect(pkg[field], field).toBeUndefined()
  })

  it.each(['cli', 'mcp', 'index'])('dist/%s.js loads nothing but Node', (name) => {
    const code = readFileSync(join(ROOT, 'dist', `${name}.js`), 'utf8')
    const loaded = [...code.matchAll(/^import\s[^'"\n]*?from\s*["']([^"']+)["']|^import\s*["']([^"']+)["']/gm)].map(m => m[1] ?? m[2])
    expect(loaded.length).toBeGreaterThan(0)
    expect(loaded.filter(id => !builtinModules.includes(id.replace(/^node:/, '')))).toEqual([])
  })

  it("has types that don't need another package", () => {
    const types = readFileSync(join(ROOT, 'dist', 'index.d.ts'), 'utf8')
    expect([...types.matchAll(/from\s+['"]([^'"]+)['"]|import\(['"]([^'"]+)['"]\)/g)].map(m => m[1] ?? m[2])).toEqual([])
  })

  it('carries the licences of what it contains', () => {
    expect(pkg.files).toContain('THIRD-PARTY-NOTICES.md')
    const notices = readFileSync(join(ROOT, 'THIRD-PARTY-NOTICES.md'), 'utf8')
    for (const name of ['@babel/parser', '@babel/types', '@modelcontextprotocol/sdk', 'fast-glob', 'picocolors', 'zod', 'path-to-regexp']) expect(notices).toContain(`${name} `)
    expect(notices).toContain('Copyright (c) 2014 Blake Embrey')
    expect(existsSync(join(ROOT, 'packages/prodlint-mcp/LICENSE'))).toBe(true)
  })

  it('works for require() as well as import', () => {
    expect(pkg.exports['.']).toEqual({ types: './dist/index.d.ts', default: './dist/index.js' })
  })

  it('is started by a launcher that asks for this very version', () => {
    const launcher = JSON.parse(readFileSync(join(ROOT, 'packages/prodlint-mcp/package.json'), 'utf8'))
    expect(launcher.dependencies.prodlint).toBe(pkg.version)
  })
})
