import { describe, it, expect } from 'vitest'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { rules } from '../src/rules/index.js'
import { scan } from '../src/scanner.js'
import { readPackages } from '../src/utils/package-scope.js'
import { projectOnly } from '../src/utils/project-files.js'
import { readTsconfigs } from '../src/utils/tsconfig.js'
import { scanFiles } from './helpers.js'

// A scanned repo can be anyone's: it can't end the scan, hang it, or have it look outside itself

const EXPRESS = '{ "dependencies": { "express": "5.0.0", "next": "15.0.0" } }'
const EX = "const express = require('express')\nconst app = express()\n"
const repeat = (n: number, line: (i: number) => string) => Array.from({ length: n }, (_, i) => line(i)).join('')

describe('a file that is hard to read', () => {
  it('ends neither the scan nor what other files report', async () => {
    const sum = Array(20_000).fill("'a'").join('+')
    const { findings } = await scanFiles({
      'package.json': EXPRESS,
      'app/api/seed/route.ts': `export async function POST() { await db.t.create({ data: ${sum} }); return Response.json({}) }`,
      'app/actions.ts': `'use server'\nexport async function a() { await db.t.create({ data: ${sum} }) }`,
      'lib/db.ts': 'export const f = (id) => db.query(`DELETE FROM users WHERE id = ${id}`)',
    })
    expect(findings.some(f => f.file === 'lib/db.ts' && f.severity === 'critical')).toBe(true)
    // And it's read itself
    expect(findings.some(f => f.file === 'app/api/seed/route.ts' && f.ruleId === 'auth-checks' && f.severity === 'critical')).toBe(true)
  })

  it('is reported where a rule fails on it, and only that rule', async () => {
    const rule = rules.find(r => r.id === 'eval-injection')!
    const project = rules.find(r => r.id === 'dead-exports')!
    const { check } = rule
    const { checkProject } = project
    rule.check = () => { throw new RangeError('Maximum call stack size exceeded') }
    project.checkProject = () => { throw new Error('boom') }
    try {
      const { findings } = await scanFiles({ 'a.js': `eval(input)\nconst k = '${['sk', 'live', 'x1y2z3'.repeat(4)].join('_')}'` })
      expect(findings.filter(f => /couldn't read/.test(f.message)).map(f => `${f.ruleId} ${f.file} ${f.severity}`)).toEqual(['eval-injection a.js warning', 'dead-exports package.json warning'])
      expect(findings.some(f => f.ruleId === 'secrets')).toBe(true)
    } finally {
      rule.check = check
      project.checkProject = checkProject
    }
  })
})

// A call can be awaited or cast wherever a rule looks for one
describe('a call in any wrapping', () => {
  const calls = ["axios.get('/x')", 'h.update(x)', "s.replace(/a/g, 'b')", "l.join(',')", 'l.map(f)', "require('./x')", 'l.push(x)', 'L.includes(x)', "db.query('SELECT 1')", "fetch('/x')", 'bcrypt.compare(a, b)', 'S.parse(b)', 'Array(3).fill(x)', 'String(x)', "c.header('token')", "m.set('a', 1)", 'cookies()', 'bcrypt.hash(p, 10)', 'a?.b(x)', 'new Map(x)', 'f`x`']
  it.each(calls)('%s ends no rule', async (call) => {
    for (const e of [call, `await ${call}`, `(${call} as any)`, `(${call})!`, `((await ${call}) as any)`]) {
      const body = `const v = ${e}; const { k } = ${e}; if (${e} === y) return; if (!(${e})) return deny(401); el.innerHTML = ${e}; await db.query(\`SELECT * FROM t WHERE a = '\${${e}}' AND b IN (\${${e}})\`); prisma.$queryRawUnsafe(${e}); fs.readFile(path.join(d, ${e})); res.redirect(${e}); fetch(${e}); res.cookie('token', ${e}); (await cookies()).set('session', ${e}); await db.user.delete(${e}); console.log(${e})`
      const { findings } = await scanFiles({
        'package.json': EXPRESS,
        'server.ts': `import express from 'express'\nconst app = express()\napp.use(${call})\napp.delete('/users/:id', ${call}, async (req, res) => { ${body} })\napp.post('/webhook', async (req, res) => { ${body} })`,
        'app/api/a/route.ts': `export async function DELETE(req) { ${body} }`,
        'app/api/webhooks/a/route.ts': `export async function POST(req) { ${body} }`,
        'app/actions.ts': `'use server'\nexport async function a(formData) { formData.get('x'); try { ${body}; redirect('/') } catch (e) {} }\nexport async function b() { await auth(); await db.x.create({}) }`,
      })
      expect(findings.filter(f => /couldn't read/.test(f.message)).map(f => `${e}: ${f.ruleId} ${f.file}`)).toEqual([])
    }
  })
})

// Each took from many seconds to forever, or all the memory there is. Sizes where work that grows
// with the square of the file is a matter of minutes
describe('time and memory grow with the file', () => {
  it.each<[string, Record<string, string>]>([
    ['constants that double', { 'a.ts': repeat(20, c => `const v${c}_0 = 'SELECT * FROM users '\n${repeat(24, i => `const v${c}_${i + 1} = v${c}_${i} + v${c}_${i}\n`)}prisma.$queryRawUnsafe(v${c}_24)\n`) }],
    ['a long constant named a hundred thousand times', { 'a.ts': `const a = '${'x'.repeat(9000)}'\nprisma.$queryRawUnsafe(\`SELECT ${'${a}'.repeat(100_000)}\`)` }],
    ['a type made of itself', { 'a.ts': `type Foo = ${Array(20_000).fill('Foo').join('|')}\nexport function f(x: Foo) { return x.contains(1) }` }],
    ['callbacks in callbacks', { 'a.ts': `export function f(el, x) { el.innerHTML = ${'x.map(() => `${'.repeat(25)}x${'}`)'.repeat(25)} }` }],
    ['templates in templates, unparsed', { 'a.ts': 'const x = {{{ ;\nx.$queryRawUnsafe(`' + '${`'.repeat(20_000) }],
    ['thousands of checks and routes', { 'a.js': EX + repeat(6000, i => `app.use('/a${i}', mw${i})\napp.post('/r${i}', (req, res) => { res.json({}) })\n`) }],
    ['strings of SQL inside each other', { 'a.ts': `f(${repeat(400, () => '"SELECT" + a + g(\n')}1${')'.repeat(401)}` }],
    ['SQL on every line', { 'a.ts': `export const q = [${repeat(10_000, i => `("SELECT * FROM t" + a${i}),\n`)}]` }],
    ['.get< over and over', { 'a.js': `const express = 1\nconst s = "${'.get<'.repeat(100_000)}"` }],
    ['.get and spaces', { 'a.js': `const express = 1\nconst s = "${('.get' + ' '.repeat(50_000)).repeat(8)}"` }],
    ['a header of secrets', { 'a.js': `${EX}app.post('/x', (req, res) => { const a = req.headers["${'secret'.repeat(80_000)} "]; db.save() })` }],
    ['words that look like a check', { 'a.js': `${EX}app.get('/x', (req, res) => { res.redirect(req.query.u) })\nconst s = '${'valid'.repeat(100_000)}'` }],
    ['handlers that wrap handlers', { 'app/api/a/route.ts': `const a0 = async () => {}\n${repeat(40, i => `const a${i + 1} = w(a${i}, a${i})\n`)}export const POST = a40` }],
    ['functions that each call the next', { 'a.js': `${EX}${repeat(3000, i => `function f${i}(req) { return f${i + 1}(req) }\n`)}app.post('/x', (req, res) => { f0(req); db.save() })` }],
    ['a list that is pushed to and joined', { 'a.ts': `const w = []\n${repeat(10_000, i => `w.push("a = '" + b${i} + "'")\n`)}${repeat(300, () => 'db.query(`SELECT * FROM t WHERE ${w.join(" AND ")}`)\n')}` }],
    ['a thousand packages of one name', Object.fromEntries(Array.from({ length: 1000 }, (_, i) => [`p${i}/package.json`, '{ "name": "x", "dependencies": { "x": "1" } }']))],
    ['a workspace that expands to billions', { 'package.json': JSON.stringify({ workspaces: ['{a,b}'.repeat(40)] }) }],
    ['routers that mount each other', { 'app.js': `${EX}app.use('/a', require('./r0'))`, ...Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`r${i}.js`, `const router = require('express').Router()\n${repeat(12, j => `router.use('/${j}', require('./r${j}'))\n`)}router.post('/x', (req, res) => { db.save() })\nmodule.exports = router`])) }],
  ])('%s', async (_, files) => {
    // The time this process works for it, not the time it takes: a busy machine isn't a slow scan
    const before = process.cpuUsage()
    await scanFiles({ 'package.json': EXPRESS, ...files })
    const { user, system } = process.cpuUsage(before)
    expect((user + system) / 1000).toBeLessThan(8000)
  }, 60_000)
})

describe('what is outside the project', () => {
  /** A project at a/repo, next to and under folders that aren't its own */
  const withProject = async (files: Record<string, string>, run: (root: string, dir: string) => Promise<void>) => {
    const dir = mkdtempSync(join(tmpdir(), 'prodlint-outside-'))
    try {
      for (const [path, content] of Object.entries({ 'a/repo/package.json': '{}', ...files })) {
        mkdirSync(dirname(join(dir, path)), { recursive: true })
        writeFileSync(join(dir, path), content)
      }
      await run(join(dir, 'a/repo'), dir)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }

  it.each(['../../other/**', '{x,..}/../../other/**', '.{.,x}/../other/**', '{x,..}/{y,..}/other/*', 'x/../../../other/*'])('is not read by the workspace %s', async (pattern) => {
    await withProject({ 'a/repo/package.json': JSON.stringify({ workspaces: [pattern] }), 'other/pkg/package.json': '{ "name": "outside", "dependencies": { "@prisma/client": "1" } }' }, async (root) => {
      const { declaredDependencies, frameworks } = await readPackages(root)
      expect([...declaredDependencies]).toEqual([])
      expect([...frameworks.keys()]).toEqual([''])
    })
  })

  it('is not there for a glob, whatever leads to it', async () => {
    await withProject({ 'other/a.txt': '' }, async (root, dir) => {
      const { readdir } = projectOnly(root)
      const list = (path: string) => new Promise<string>(done => (readdir as any)(path, (error: Error | null, names: string[]) => done(error ? 'nothing' : names.join())))
      expect(await list(root)).toBe('package.json')
      expect(await list(join(dir, 'other'))).toBe('nothing')
      expect(await list(`${root}/../../other`)).toBe('nothing')
    })
  })

  it('still reads a workspace of the project, also one next to the folder that names it', async () => {
    await withProject({ 'a/repo/package.json': '{ "workspaces": ["packages/*"] }', 'a/repo/packages/db/package.json': '{ "name": "db" }', 'a/repo/tools/package.json': '{ "workspaces": ["../shared/*"] }', 'a/repo/shared/x/package.json': '{ "name": "x" }' }, async (root) => {
      expect([...(await readPackages(root)).declaredDependencies].sort()).toEqual(['db', 'x'])
    })
  })

  it('is not listed for a baseUrl that links out', async () => {
    await withProject({ 'a/repo/tsconfig.json': '{ "compilerOptions": { "baseUrl": "./out" } }', 'other/secret/index.ts': '' }, async (root, dir) => {
      symlinkSync(join(dir, 'other'), join(root, 'out'))
      const scope = (await readTsconfigs(root, ['tsconfig.json'])).get('')!
      expect([...scope.baseUrlFolders, ...scope.baseUrlModules]).toEqual([])
      await scan({ path: root })
    })
  })
})
