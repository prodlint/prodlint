import { describe, it, expect } from 'vitest'
import { scanFiles } from './helpers.js'
import { withDeadline, isTimeout, deadlines } from '../src/utils/deadline.js'
import { printable, printablePath } from '../src/utils/printable.js'

// What a file could do to lose its findings with nothing said, or to hold the scan up. Found by a
// review of 0.11.1.

const EXPRESS = '{ "dependencies": { "express": "5.0.0", "pg": "8.0.0" } }'
const ROUTES = `import express from 'express'
const app = express()
app.delete('/users/:id', async (req, res) => {
  await db.query(\`DELETE FROM users WHERE id = '\${req.params.id}'\`)
  res.end()
})
app.listen(3000)
`
const criticals = async (files: Record<string, string>) =>
  [...new Set((await scanFiles(files)).findings.filter(f => f.severity === 'critical').map(f => f.ruleId))].sort()

describe('what used to hide a finding', () => {
  // One error the parser can go on from dropped the whole tree
  it.each([
    ['an octal escape', 'console.log("\\033[0m hi")'],
    ['an octal number', 'fs.mkdirSync("up", 0755)'],
    ['a reserved word as a name', 'const package = require("./package.json")'],
  ])('%s in the file', async (_, line) => {
    expect(await criticals({ 'package.json': EXPRESS, 'server.js': `${ROUTES}${line}\n` })).toEqual(['auth-checks', 'sql-injection'])
  })

  it("a parameter decorator, as in every NestJS controller", async () => {
    const controller = (parameter: string) => `@Controller('users')\nexport class Users {\n  @Get()\n  list(${parameter}) { return this.db.query(\`SELECT * FROM users WHERE name = '\${b.name}'\`) }\n}\n`
    expect(await criticals({ 'package.json': EXPRESS, 'src/users.ts': controller('b') })).toEqual(['sql-injection'])
    expect(await criticals({ 'package.json': EXPRESS, 'src/users.ts': controller('@Body() b') })).toEqual(['sql-injection'])
  })

  // JavaScript ends a line at U+2028. The lines that rules read didn't, so the two came apart
  it('a line separator that no editor shows', async () => {
    const evil = 'export const run = (q) => eval(q)\n'
    for (const mark of ['', '\u2028', '\u2029\u2029\u2029\u2029\u2029\u2029']) {
      expect(await criticals({ 'package.json': EXPRESS, 'a.js': `const note = "${mark}"\n${evil}` }), JSON.stringify(mark)).toEqual(['eval-injection'])
    }
  })

  it('a comment that ends before the code on its line, and a string with a line that looks like one', async () => {
    expect(await criticals({ 'package.json': EXPRESS, 'a.js': '/**/ export const run = (q) => eval(q)\n' })).toEqual(['eval-injection'])
    expect(await criticals({ 'package.json': EXPRESS, 'a.js': 'const css = `\n/* theme\n`\nexport const run = (q) => eval(q)\n' })).toEqual(['eval-injection'])
    expect(await criticals({ 'package.json': EXPRESS, 'a.js': '/* one */ /* two */\n/*\n eval(q) */\n// eval(q)\n' })).toEqual([])
  })

  it('leaves // comments to the rules that read them', async () => {
    const { findings } = await scanFiles({ 'package.json': EXPRESS, 'a.js': '// TODO: finish this\nexport const a = 1\n/* one */ // TODO: not this\n' })
    expect(findings.filter(f => f.message.startsWith('TODO')).map(f => f.line)).toEqual([1])
  })

  it('a folder called test above a route', async () => {
    const route = 'export async function GET(req) {\n  return Response.json(eval(req.nextUrl.searchParams.get("q")))\n}\n'
    expect(await criticals({ 'package.json': EXPRESS, 'app/api/test/route.ts': route })).toContain('eval-injection')
    for (const test of ['tests/app/api/x/route.ts', 'app/api/x/route.test.ts']) expect(await criticals({ 'package.json': EXPRESS, [test]: route }), test).toEqual([])
  })

  it('a note in the middleware about auth that is still to be added', async () => {
    const route = { 'package.json': EXPRESS, 'app/api/items/route.ts': 'export async function DELETE(req) {\n  await db.item.delete({ where: { id: (await req.json()).id } })\n}\n' }
    expect(await criticals({ ...route, 'middleware.ts': '// TODO: add auth here, e.g. getUser() or a jwt\nexport function middleware() {}\n' })).toEqual(['auth-checks'])
  })

  it('a .mts file', async () => {
    expect(await criticals({ 'package.json': EXPRESS, 'a.mts': 'export const run = (q: string): unknown => eval(q)\n' })).toEqual(['eval-injection'])
  })

  it('and what goes with it: its imports, its tests, its config and its types', async () => {
    const result = await scanFiles({
      'package.json': '{ "private": true, "devDependencies": { "vitest": "5.0.0" } }',
      'src/a.mts': "import { used } from './b.mjs'\nused()\n",
      'src/b.mts': 'export const used = () => 1\nexport const unused = () => 2\nexport const unusedToo = 3\nexport const alsoUnused = 4\nexport const never = 5\nexport const nowhere = 6\n',
      'src/b.test.mts': "eval('1' + x)\n",
      'vitest.config.mts': "export default { test: {} }\n",
      'src/c.d.mts': 'export function fetch(url: string): Promise<string>\n',
      '.yarn/releases/yarn-4.cjs': 'eval(x)\n',
      '.pnp.cjs': 'eval(x)\n',
    })
    expect(result.findings.filter(f => f.severity === 'critical' || f.ruleId === 'unhandled-promise')).toEqual([])
    const dead = result.findings.filter(f => f.ruleId === 'dead-exports').map(f => f.message).join(' ')
    expect(dead).toMatch(/^5 exported symbols/) // Not six: used() is imported as ./b.mjs
    expect(result.filesScanned).toBe(5)
  })

  it('a file over 1 MB, which is said and not counted', async () => {
    const result = await scanFiles({ 'package.json': EXPRESS, 'a.js': `eval(q)\n/*${' '.repeat(1024 * 1024)}*/\n`, 'data.json': `[${'0,'.repeat(600_000)}0]` })
    expect(result.findings.filter(f => f.message.includes('over 1 MB'))).toEqual([expect.objectContaining({ file: 'a.js', severity: 'warning' })])
    expect(result.filesScanned).toBe(1)
  })

  it('a comment that silences it, which is counted', async () => {
    const result = await scanFiles({ 'package.json': EXPRESS, 'a.js': '// prodlint-disable eval-injection\nexport const run = (q) => eval(q)\n' })
    expect(result.findings.filter(f => f.severity === 'critical')).toEqual([])
    expect(result.suppressed).toBe(1)
  })
})

describe('what used to hold a scan up', () => {
  it("a file of 200 bytes, with a regex that one of prodlint's own read exponentially", async () => {
    const start = performance.now()
    await scanFiles({ 'package.json': EXPRESS, 'a.js': `export const f = (id) => { const s = id.replace(/[^${'\\d'.repeat(60)}$]/g, ''); return db.query(\`SELECT * FROM users WHERE id = '\${s}'\`) }\n` })
    expect(performance.now() - start).toBeLessThan(3000)
  })

  it('imports that never end, and a long name of an environment variable', async () => {
    const start = performance.now()
    await scanFiles({ 'package.json': EXPRESS, 'app/api/a/route.ts': `import${'\t'.repeat(20_000)}y @@@ {{{\n`, 'b.js': `process.env.${'KEY'.repeat(50_000)}\n` })
    expect(performance.now() - start).toBeLessThan(6000)
  }, 15_000)

  it('a list of middleware matchers that each stay just under the limit', async () => {
    const start = performance.now()
    const slow = Array.from({ length: 2000 }, () => "'/:p((?:[^!]+)+!)/aaaaaaaaaaaaaa'").join(', ')
    await scanFiles({ 'package.json': EXPRESS, 'middleware.ts': `export { auth as middleware } from './auth'\nexport const config = { matcher: [${slow}] }\n` })
    expect(performance.now() - start).toBeLessThan(5000)
  }, 15_000)

  // For the next one someone writes: a step limit doesn't count what a regex does
  it('any other regex, by the clock', () => {
    const forever = () => /^(a+)+$/.test(`${'a'.repeat(60)}!`)
    const start = performance.now()
    let error: unknown
    // Not even a rule that catches its own errors goes on
    try { withDeadline(200, () => { try { return forever() } catch { return 'went on' } }) } catch (e) { error = e }
    expect(isTimeout(error)).toBe(true)
    expect(performance.now() - start).toBeLessThan(2000)
    expect(withDeadline(200, () => 'fine')).toBe('fine')
    expect(() => withDeadline(200, () => { throw new Error('its own') })).toThrow('its own')
  })

  it('thousands of them, by what they have cost together', () => {
    const time = deadlines(20_000, 60_000)
    const given = Array.from({ length: 5 }, () => { const ms = time.next(); time.ranOut(ms); return ms })
    expect(given).toEqual([20_000, 20_000, 20_000, 1000, 1000])
  })
})

describe('what a name can do to whoever reads the report', () => {
  it('writes out what has no shape, and breaks up a runner command', () => {
    expect(printable('a\u200bb\u202ec')).toBe('a\\u200bb\\u202ec')
    expect(printable(`x${String.fromCodePoint(0xe0041)}`)).toBe('x\\u{e0041}')
    expect(printablePath('##[error]pwn.ts')).not.toContain('##[')
    expect(printable('naïve 日本語 🎉.ts')).toBe('naïve 日本語 🎉.ts')
  })
})
