import { describe, it, expect } from 'vitest'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { rules } from '../src/rules/index.js'
import { scan } from '../src/scanner.js'
import { readPackages } from '../src/utils/package-scope.js'
import { readModules } from '../src/utils/modules.js'
import { projectOnly } from '../src/utils/project-files.js'
import { readServers } from '../src/utils/server-routes.js'
import { readTsconfigs } from '../src/utils/tsconfig.js'
import { TooMuchWork, limitEach, stepsUsed, withLimit, work } from '../src/utils/work.js'
import { makeFile, makeProject, scanFiles } from './helpers.js'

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
      expect(findings.filter(f => /couldn't read/.test(f.message)).map(f => `${f.ruleId} ${f.file} ${f.severity}`)).toEqual(['eval-injection a.js critical', 'dead-exports package.json warning'])
      expect(findings.some(f => f.ruleId === 'secrets')).toBe(true)
    } finally {
      rule.check = check
      project.checkProject = checkProject
    }
  })
})

describe('a file that is written to stop a check', () => {
  const OPEN = "app.delete('/users/:id', async (req, res) => { await db.user.delete({ where: { id: req.params.id } }); res.end() })"

  it('does not hide what another file has', async () => {
    const { findings } = await scanFiles({ 'package.json': EXPRESS, 'a-users.js': `const router = require('express').Router()\n${OPEN.replace('app.', 'router.')}\nmodule.exports = router`, 'server.js': `${EX}app.use((req, res, next) => { var info = info.data; info.save(); next() })\napp.use('/users', require('./a-users'))\napp.listen(3000)` })
    expect(findings.filter(f => f.ruleId === 'auth-checks').map(f => [f.file, f.severity])).toContainEqual(['a-users.js', 'critical'])
  })

  it('reads a name that is set to a part of itself', async () => {
    const { findings } = await scanFiles({ 'package.json': EXPRESS, 'server.js': `${EX}function root(node) { while (node.parent) node = node.parent; return node.toJSON() }\napp.delete('/x', async (req, res) => { await db.x.delete(root(req.body)); res.end() })\napp.listen(3000)` })
    expect(findings.filter(f => f.ruleId === 'auth-checks').map(f => f.message)).toEqual(['DELETE /x has no authentication check'])
  })

  it('stops at what a rule may do, and says so', () => {
    const steps = stepsUsed()
    expect(() => withLimit(10, () => { for (;;) work() })).toThrow(TooMuchWork)
    expect(stepsUsed() - steps).toBe(11)
    // What's around it has its own, and none here
    expect(withLimit(5, () => { expect(() => withLimit(2, () => work(3))).toThrow(); work(5); return 'done' })).toBe('done')
  })

  // Whatever was half known when it stopped has to be asked again, and not taken for the answer
  it.each([
    ['followed to a helper', 'const s = await mine(req)', [], 'async function mine(req) { return getServerSession(req) }'],
    ['by a cookie, and a 401', "const s = await load(req.cookies.get('sid')); const u = s?.who; if (!u) return new Response(null, { status: 401 })", ['warning'], ''],
  ])('is read again after it was stopped: a check %s', (_, check, severities, helper) => {
    const read = () => makeFile(`export async function DELETE(req) { ${check}; await db.x.delete(1) }\n${helper}`, { relativePath: 'app/api/x/route.ts' })
    const rule = rules.find(r => r.id === 'auth-checks')!
    const file = read()
    const from = stepsUsed()
    expect(rule.check(file, makeProject()).map(f => f.severity)).toEqual(severities)
    const needed = Math.ceil(stepsUsed() - from)
    let stopped = 0
    for (let limit = 0; limit < needed; limit++) {
      const file = read()
      try { withLimit(limit, () => rule.check(file, makeProject())) } catch { stopped++ }
      expect(rule.check(file, makeProject()).map(f => f.severity)).toEqual(severities)
    }
    expect(stopped).toBe(needed)
  })

  it('stops also where the rule goes on without what it could not read', () => {
    expect(() => withLimit(5, () => { try { work(6) } catch { /* The lines, then */ } return [] })).toThrow(TooMuchWork)
    expect(withLimit(5, () => { work(5); return 'done' })).toBe('done')
  })

  it('fails the scan where a rule runs out, and hides nothing', async () => {
    // Functions in functions, and in the last a list of thousands, which the rule reads for each of them
    const { findings } = await scanFiles({ 'a.js': `els[0].innerHTML = location.hash\n${repeat(110, i => `const f${i} = () => {`)}const x = [${'1,'.repeat(110_000)}]${'}'.repeat(110)}` })
    expect(findings.filter(f => f.ruleId === 'unsafe-html').map(f => [f.severity, /couldn't read/.test(f.message)])).toEqual([['critical', true]])
  }, 60_000)

  it('says so where a file is too much to read for what it mounts', () => {
    // Between what readServers() takes for a file and what a rule does, nothing else would say it
    const server = makeFile(`${EX}app.use('/users', require('./users'))`, { relativePath: 'server.js' })
    const rule = rules.find(r => r.id === 'auth-checks')!
    const servers = (failed: boolean) => makeProject({ servers: { modules: readModules([server]), guardOver: () => undefined, mayGuard: () => false, failed: () => failed } })
    expect(() => rule.check(server, servers(true))).toThrow(TooMuchWork)
    expect(rule.check(server, servers(false))).toEqual([])
  })

  it('knows which file that is, and no other', () => {
    const users = makeFile(`const router = require('express').Router()\n${OPEN.replace('app.', 'router.')}\nmodule.exports = router`, { relativePath: 'users.js' })
    // A check of a check of a check, in a list as long as the lengths multiplied
    const server = makeFile(`${EX}${repeat(700, i => `app.use(function m${i}(req, res, next) { ${repeat(300, j => `if (a${j}(b)) c(d);`)} next() })\n`)}app.use('/users', require('./users'))`, { relativePath: 'server.js' })
    const manifest = makeFile(EXPRESS, { relativePath: 'package.json', ast: undefined })
    const sources = [manifest, users, server]
    const servers = readServers(sources, readModules(sources), { packageScopes: undefined } as never)
    expect(sources.map(file => servers.failed(file))).toEqual([false, false, true])
    expect(servers.mayGuard('users.js')).toBe(false)
  }, 60_000)

  it('gives each of many slow files less, once they took too much together', () => {
    const files = [{ content: 'x'.repeat(100) }]
    const limit = limitEach(1000, files)
    expect(limit()).toBe(1000)
    withLimit(Infinity, () => work(100_051_000 - 1))
    expect(limit()).toBe(1000)
    work()
    expect(limit()).toBe(100)
    expect(limitEach(1000, files)()).toBe(1000)
  })

  it('counts a check only as deep as it is followed', async () => {
    const chain = repeat(60, i => `function f${i}(req) { return f${i + 1}(req) }\n`)
    const { findings } = await scanFiles({ 'package.json': EXPRESS, 'server.js': `${EX}${chain}function f60(req) { return 1 }\n${OPEN.replace('await db', 'f0(req); await db')}\napp.listen(3000)` })
    expect(findings.filter(f => f.ruleId === 'auth-checks').map(f => f.severity)).toEqual(['critical'])
  })

  it('takes a value for one when there are too many to read', async () => {
    const pieces = repeat(3000, i => `if (a${i}) w += c${i}\n`)
    // A table's names, each a warning at most, and past them a value
    const { findings } = await scanFiles({ 'a.js': `${repeat(3000, i => `const c${i} = ' AND a = 1'\n`)}let w = ''\n${pieces}w += \` AND b = '\${b}'\`\ndb.query(\`SELECT * FROM t WHERE c = \${w}\`)` })
    expect(findings.filter(f => f.ruleId === 'sql-injection').map(f => f.severity)).toEqual(['critical'])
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
    ['a barrel that passes itself on', { 'app.js': "import express from 'express'\nimport { nope } from './b'\nconst app = express()\napp.post('/x', nope, (req, res) => { db.save() })", 'b.js': "export * from './b'\n".repeat(60) }],
    ['barrels that pass on each other', { 'app.js': "import express from 'express'\nimport { nope } from './m0'\nconst app = express()\napp.post('/x', nope, (req, res) => { db.save() })", ...Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`m${i}.js`, repeat(12, j => `export * from './m${j}'\n`)])) }],
    ['routers mounted on routers, over and over', { 'app.js': EX + repeat(10, i => `const r${i} = express.Router()\n`) + repeat(9, i => repeat(12, j => `r${i + 1}.use('/${j}', r${i})\n`)) + "r0.post('/x', (req, res) => { db.save() })" }],
    ['lists of lists of middleware', { 'app.js': `${EX}const a0=[${'m,'.repeat(60)}]\n${repeat(3, i => `const a${i + 1}=[${`a${i},`.repeat(60)}]\n`)}app.post('/x', a3, (q, s) => { db.save() })` }],
    ['options spread into options', { 'app.js': `import { cookies } from 'next/headers'\nconst a={${repeat(400, i => `x${i}:1,`)}}\nconst b={${'...a,'.repeat(400)}}\ncookies().set('session', v, {${'...b,'.repeat(400)}})` }],
    ['a handler of thousands of routes', { 'app.js': `${EX}const h=(q,s)=>{${'x();'.repeat(10_000)}}\n${"app.post('/x',h)\n".repeat(2000)}` }],
    ['spaces before a statement', { 'a.js': `const q = \`${' '.repeat(200_000)}x\${a}\`\ndb.query(\`SELECT \${a}\`)` }],
    ['spaces in a list of values', { 'a.js': `const P = 'VALUES (${' '.repeat(288)})x'\nconst q = \`SELECT ${'${P}${a}'.repeat(4000)}\`` }],
    ['a query set to itself and more', { 'a.js': `let w = 'SELECT * FROM t WHERE a = 1'\n${"w = w + ' AND b = ' + x\n".repeat(3000)}db.query(\`SELECT \${w}\`)` }],
    ['a name that is set thousands of times', { 'app.js': `${EX}let x\n${'x=1;'.repeat(20_000)}` }],
    ['a page that is written line by line', { 'server.js': `${EX}let out = ''\n${"out += `<li>${a}</li>`\n".repeat(15_000)}` }],
    ['a handler in a wrapper of thousands of things', { 'app.js': `${EX}const h = wrap(${'a,'.repeat(20_000)}a)\n${"app.post('/x',h)\n".repeat(20_000)}` }],
    ['a long header over thousands of routes', { 'app.js': `${'//\n'.repeat(60_000)}${EX}const h = (q, s) => { db.save() }\n${"app.post('/x',h)\n".repeat(15_000)}` }],
    ['a password reset of thousands of routes', { 'app.js': `${EX}const h = (q, s) => { db.save() }\n${"app.post('/reset-password',h)\n".repeat(20_000)}` }],
    ['a long constant in thousands of queries', { 'a.js': `const P = 'SELECT ${'x'.repeat(200_000)}'\n${'db.query(`${P} ${a}`)\n'.repeat(15_000)}` }],
    ['thousands of routes of a router that is mounted everywhere', { 'app.js': EX + repeat(12, i => `const r${i} = express.Router()\n`) + repeat(11, i => repeat(12, j => `r${i + 1}.use('/${j}/a/b/c', attach, r${i})\n`)) + repeat(5000, i => `r0.post('/x${i}', (req, res) => { db.save() })\n`) }],
    ['names that are each two of the one before, in a check', { 'app.js': `${EX}app.post('/x', (req, res) => { const v0 = a + b; ${repeat(60, i => `const v${i + 1} = f(v${i}, v${i}) || v${i};`)} if (!v60) return res.status(401).end(); db.save() })` }],
    ['a workspace that is all stars', { 'package.json': JSON.stringify({ workspaces: ['*a*a*a*a*a*a*b'] }), ['a'.repeat(200) + '/package.json']: '{}' }],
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

// Large and not hostile: reading a thing once for each route or line would take it past the limit, and fail the scan
describe('a large file is read to its end', () => {
  const DELETES = '(q, s) => { db.user.delete(q.params.id) }'
  it.each<[string, Record<string, string>]>([
    ['a handler in a wrapper of many things', { 'app.js': `${EX}const h = wrap(${DELETES}, ${'a,'.repeat(3000)}a)\n${"app.delete('/x',h)\n".repeat(5000)}` }],
    ['middleware of many routes', { 'app.js': `${EX}const m = (q, s, n) => { ${'x();'.repeat(5000)} n() }\n${`app.delete('/x', m, ${DELETES})\n`.repeat(2000)}` }],
    ['many files that name what they check by what came before', Object.fromEntries(Array.from({ length: 20 }, (_, n) => [`app/api/r${n}/route.ts`, `export async function DELETE(req) { const v0 = a + b; ${repeat(60, i => `const v${i + 1} = f(v${i}, v${i}) || v${i};`)} if (!v60) return new Response(null, { status: 401 }); await db.x.delete(1) }`]))],
  ])('%s', async (_, files) => {
    const { findings } = await scanFiles({ 'package.json': EXPRESS, ...files })
    expect(findings.filter(f => /couldn't read/.test(f.message))).toEqual([])
    expect(findings.filter(f => f.ruleId === 'auth-checks').map(f => f.severity)).toEqual(Object.keys(files).map(() => 'critical'))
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

  it('is not there behind a link of the project', async () => {
    await withProject({ 'a/repo/package.json': '{ "workspaces": ["link/*"] }', 'other/pkg/package.json': '{ "name": "outside" }' }, async (root, dir) => {
      symlinkSync(join(dir, 'other'), join(root, 'link'))
      expect([...(await readPackages(root)).declaredDependencies]).toEqual([])
      const { readdir } = projectOnly(root)
      expect(await new Promise(done => (readdir as any)(join(root, 'link'), (error: Error | null) => done(error?.message)))).toMatch(/outside the project/)
    })
  })

  it('is told by where the project really is, when it is reached by a link', async () => {
    await withProject({ 'a/repo/package.json': '{ "workspaces": ["packages/*", "out/*"] }', 'a/repo/packages/db/package.json': '{ "name": "db" }', 'other/pkg/package.json': '{ "name": "outside" }' }, async (root, dir) => {
      symlinkSync(join(dir, 'other'), join(root, 'out'))
      symlinkSync(root, join(dir, 'link'))
      expect([...(await readPackages(join(dir, 'link'))).declaredDependencies]).toEqual(['db'])
      const { readdir } = projectOnly(join(dir, 'link'))
      const list = (path: string) => new Promise<string>(done => (readdir as any)(path, (error: Error | null, names: string[]) => done(error ? 'nothing' : names.sort().join())))
      expect(await list(join(dir, 'link'))).toBe('out,package.json,packages')
      expect(await list(join(dir, 'link/out'))).toBe('nothing')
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
