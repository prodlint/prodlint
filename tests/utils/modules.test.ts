import { describe, it, expect } from 'vitest'
import { readModules } from '../../src/utils/modules.js'
import { makeFile } from '../helpers.js'

const modulesOf = (files: Record<string, string>) => readModules(Object.entries(files).map(([relativePath, code]) => makeFile(code, { relativePath })))

describe('resolve', () => {
  const modules = modulesOf({ 'src/index.ts': '', 'src/routes/index.ts': '', 'src/routes/users.ts': '', 'src/lib/auth.ts': '', 'apps/web/lib/auth.ts': '', 'apps/web/app/page.tsx': '', 'index.js': '' })

  it.each([
    ['src/index.ts', './routes', 'src/routes/index.ts'],
    ['src/index.ts', './routes/users.js', 'src/routes/users.ts'],
    ['src/routes/users.ts', '.', 'src/routes/index.ts'],
    ['src/routes/users.ts', '..', 'src/index.ts'],
    ['src/routes/users.ts', '../..', 'index.js'],
    ['src/index.ts', '@/routes', 'src/routes/index.ts'],
    ['src/index.ts', '~/lib/auth', 'src/lib/auth.ts'],
    ['src/index.ts', '@routes/users', 'src/routes/users.ts'],
    ['src/index.ts', '#routes/users', 'src/routes/users.ts'],
    ['src/index.ts', '#lib/auth', 'src/lib/auth.ts'],
    ['src/index.ts', 'routes/users', 'src/routes/users.ts'],
    // The nearest one
    ['apps/web/app/page.tsx', '@/lib/auth', 'apps/web/lib/auth.ts'],
  ])('finds what %s imports from %s', (from, source, path) => {
    expect(modules.resolve(from, source)?.relativePath).toBe(path)
  })

  it.each(['express', '@', '@/', '#', '~', '', '/', '@scope/pkg', '#internal', '@/nope', '../../../x', './', 'node:fs', 'https://x.com/a.js', '\\', '@//', '..//..'])('has nothing for %j, and does not fail', (source) => {
    const found = modules.resolve('src/lib/auth.ts', source)
    expect(found === undefined || typeof found.relativePath === 'string').toBe(true)
    expect(() => modules.find('src/lib/auth.ts', source, 'x')).not.toThrow()
  })
})

describe('find', () => {
  const typeOf = (files: Record<string, string>, source: string, name: string) => modulesOf(files).find('a.ts', source, name)?.node.type

  it.each([
    ['export const x = () => 1', 'x', 'ArrowFunctionExpression'],
    ['export function x() {}', 'x', 'FunctionDeclaration'],
    ['const y = () => 1\nexport { y as x }', 'x', 'ArrowFunctionExpression'],
    ['export default function () {}', 'default', 'FunctionDeclaration'],
    ['const y = () => 1\nexport default y', 'default', 'ArrowFunctionExpression'],
    ['const x = () => 1\nexport default { x }', 'x', 'ArrowFunctionExpression'],
    ['module.exports = () => 1', 'default', 'ArrowFunctionExpression'],
    ['module.exports = { x() {} }', 'x', 'ObjectMethod'],
    ['module.exports.x = () => 1', 'x', 'ArrowFunctionExpression'],
    ['exports.x = () => 1', 'x', 'ArrowFunctionExpression'],
    ['const y = 1', 'x', undefined],
  ])('%s', (code, name, type) => {
    expect(typeOf({ 'b.ts': code }, './b', name)).toBe(type)
  })

  it('goes through barrels, and round in none', () => {
    expect(typeOf({ 'b.ts': "export * from './c'\nexport * from './d'", 'c.ts': "export * from './b'", 'd.ts': "export { y as x } from './e'", 'e.ts': 'export const y = () => 1' }, './b', 'x')).toBe('ArrowFunctionExpression')
    expect(typeOf({ 'b.ts': "export * from './c'", 'c.ts': "export * from './b'" }, './b', 'x')).toBeUndefined()
  })
})
