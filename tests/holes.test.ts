import { describe, it, expect } from 'vitest'
import { scanFiles } from './helpers.js'

// Whole projects through the scanner. In the first list each has a real hole that a name, a
// comment or a shortcut once hid. In the second each is right, and once failed the build.
// A change that moves one from its list is a miss or a false alarm

type Files = Record<string, string>
const NEXT = '{ "dependencies": { "next": "15.0.0", "react": "19.0.0", "pg": "8.0.0" } }'
const EXPRESS = '{ "dependencies": { "express": "5.0.0" } }'
const EX = "const express = require('express')\nconst app = express()\n"
const DELETES = 'async (req, res) => { await db.user.delete({ where: { id: req.params.id } }); res.json({}) }'
const db = (code: string): Files => ({ 'package.json': NEXT, 'lib/db.ts': `import { pool as db } from './pool'\n${code}` })
const route = (path: string, code: string): Files => ({ 'package.json': NEXT, [`app/api/${path}/route.ts`]: code })
const page = (code: string): Files => ({ 'package.json': NEXT, 'components/page.tsx': code })
const server = (code: string, more: Files = {}, pkg = EXPRESS): Files => ({ 'package.json': pkg, 'server.js': code, ...more })

const worst = async (rule: string, files: Files) => {
  const found = (await scanFiles(files)).findings.filter(f => f.ruleId === rule).map(f => f.severity)
  return (['critical', 'warning', 'info'] as const).find(s => found.includes(s)) ?? 'none'
}

describe('a hole that something about it once hid', () => {
  it.each<[string, string, Files]>([
    // SQL
    ['a helper called sanitize that only trims', 'sql-injection', db("const sanitizeInput = (s) => s.trim().replace(/[<>]/g, '')\nexport const f = (req) => db.query(`SELECT * FROM users WHERE email = '${sanitizeInput(req.body.email)}'`)")],
    ['an HTML sanitizer in SQL', 'sql-injection', db("export const f = (name) => db.query(`SELECT * FROM users WHERE name = '${DOMPurify.sanitize(name)}'`)")],
    ['a name that has "quote" in it', 'sql-injection', db("export const f = (id) => db.query(`SELECT * FROM quotes WHERE id = '${fetchQuote(id)}'`)")],
    ['only the first quote doubled', 'sql-injection', db("export const f = (name) => db.query(`SELECT * FROM users WHERE name = '${name.replace(\"'\", \"''\")}'`)")],
    ['doubled quotes with none around', 'sql-injection', db("export const f = (id) => db.query(`SELECT * FROM users WHERE id = ${id.replace(/'/g, \"''\")}`)")],
    ['a condition added with +=', 'sql-injection', db("export function f(req) {\n  let where = 'WHERE 1=1'\n  if (req.query.name) where += ` AND name = '${req.query.name}'`\n  return db.query(`SELECT * FROM users ${where}`)\n}")],
    ['a condition under a name', 'sql-injection', db("export function f(req) {\n  const c = \"name = '\" + req.body.x + \"'\"\n  return db.query(`SELECT * FROM t WHERE ${c}`)\n}")],
    ['conditions pushed on a list', 'sql-injection', db("export function f(name) {\n  const where = []\n  if (name) where.push(`name = '${name}'`)\n  return db.query(`SELECT * FROM users WHERE ${where.join(' AND ')}`)\n}")],
    ['conditions pushed on a list in an object', 'sql-injection', db("export function f(name) {\n  const q = { where: [] }\n  q.where.push(\"name = '\" + name + \"'\")\n  return db.query(`SELECT * FROM users WHERE ${q.where.join(' AND ')}`)\n}")],
    ['rows mapped into values', 'sql-injection', db("export const f = (rows) => db.query(`INSERT INTO users (name) VALUES ${rows.map(r => `('${r.name}')`).join(', ')}`)")],
    ['placeholders that hold the values', 'sql-injection', db("export function f(names) {\n  const placeholders = names.map(n => `'${n}'`).join(',')\n  return db.query(`SELECT * FROM users WHERE name IN (${placeholders})`)\n}")],
    ['a number that is set to input', 'sql-injection', db('export function f(opts) {\n  let offset = 0\n  if (opts.offset) offset = opts.offset\n  return db.query(`SELECT * FROM users LIMIT 10 OFFSET ${offset}`)\n}')],
    ['a search in double quotes', 'sql-injection', db('export const f = (q) => db.query(`SELECT * FROM posts WHERE title LIKE "%${q}%"`)')],
    ['a column out of the body', 'sql-injection', db('export async function f(req) {\n  const body = await req.json()\n  return db.query(`SELECT * FROM t ORDER BY ${body.sort}`)\n}')],
    ['a base query in capitals', 'sql-injection', db("const BASE_SELECT = 'SELECT * FROM users'\nexport const f = (name) => db.query(BASE_SELECT + \" WHERE name = '\" + name + \"'\")")],
    ['a regex that only finds the first quote', 'sql-injection', db("export const f = (name) => db.query(`SELECT * FROM users WHERE name = '${name.replace(/'/, \"''\")}'`)")],
    ['a helper that looks and lets it through', 'sql-injection', db("function safe(name) {\n  if (!/^\\w+$/.test(name)) console.warn(name)\n  return name\n}\nexport const f = (name) => db.query(`SELECT * FROM users WHERE name = '${safe(name)}'`)")],
    ['a text called quotedText, in quotes', 'sql-injection', db("export const f = (quotedText) => db.query(`UPDATE posts SET body = '${quotedText}'`)")],
    ['a list filled with the value', 'sql-injection', db("export const f = (id) => db.query(`SELECT * FROM t WHERE id IN (${Array(3).fill(id).join(',')})`)")],
    ['a value a regex looked at, that lets quotes through', 'sql-injection', db("const EMAIL = /^\\S+@\\S+$/\nexport function f(req) {\n  const { email } = req.body\n  if (!EMAIL.test(email)) return\n  return db.query(`SELECT * FROM users WHERE email = '${email}'`)\n}")],
    ['a value that another handler looked up', 'sql-injection', db("const STATUSES = ['a', 'b']\nexport function patch(status) { if (!STATUSES.includes(status)) return; return go(status) }\nexport function get(status) { return db.query(`SELECT * FROM t WHERE status = '${status}'`) }")],
    ['a condition about something else', 'sql-injection', db("export const f = (tab, userId) => db.query(`SELECT * FROM posts ${tab === 'mine' ? `WHERE author = '${userId}'` : ''}`)")],
    ['a pair in a list of pairs', 'sql-injection', db('export const f = (a, b) => db.query(`SELECT * FROM t WHERE (org, id) IN ((${a}, ${b}))`)')],
    // HTML
    ['unescape(), which has escape in it', 'unsafe-html', page('export const P = ({ body }) => <div dangerouslySetInnerHTML={{ __html: _.unescape(body) }} />')],
    ['a template filled in by a callback', 'unsafe-html', page("const T = '<p>{{name}}</p>'\nexport const show = (el, data) => { el.innerHTML = T.replace(/{{(\\w+)}}/g, (_, key) => data[key]) }")],
    ['a prop called svgContent', 'unsafe-html', page('export const P = ({ svgContent }) => <div dangerouslySetInnerHTML={{ __html: svgContent }} />')],
    ['a highlighter that marks the text as it is', 'unsafe-html', page("const highlightMatch = (t, q) => t.replace(q, '<mark>$&</mark>')\nexport const P = ({ t, q }) => <p dangerouslySetInnerHTML={{ __html: highlightMatch(t, q) }} />")],
    ["a user's name in a script", 'unsafe-html', page('export const P = ({ user }) => <script dangerouslySetInnerHTML={{ __html: `window.name = "${user.name}"` }} />')],
    ['a list of names put in tags', 'unsafe-html', page("export const show = (el, names) => { el.innerHTML = names.map(n => '<b>' + n + '</b>').join('') }")],
    ['a counter that anyone can set', 'unsafe-html', page('let count = 0\nexport const set = (el, n) => { count = n; el.innerHTML = `${count}` }\nset(root, 0)')],
    ['HTML next to a database called prisma', 'unsafe-html', page("import { prisma } from '@/lib/prisma'\nimport { marked } from 'marked'\nexport async function P({ id }) {\n  const post = await prisma.post.findUnique({ where: { id } })\n  const html = await marked(post.content)\n  return <div dangerouslySetInnerHTML={{ __html: html }} />\n}")],
    ["a translation with someone's name put in", 'unsafe-html', page("export const P = ({ post }) => <p dangerouslySetInnerHTML={{ __html: t('by', { name: post.author }) }} />")],
    // Secrets
    ['a password with a * in it', 'secrets', db("export const url = 'postgresql://admin:Tr0ub4dor*3x@prod.abcd1234.us-east-1.rds.amazonaws.com:5432/app'")],
    ['an easy password on a hosted database', 'secrets', db("export const url = 'mongodb+srv://admin:admin@cluster0.ab1cd.mongodb.net/app'")],
    ['a hosted database in a test', 'secrets', { 'package.json': NEXT, 'tests/db.test.ts': "const url = 'postgresql://app:k8Jd72hSl0q@prod.abcd1234.us-east-1.rds.amazonaws.com:5432/app'" }],
    ['a password with an escape in it', 'secrets', db("export const url = 'postgresql://app:%40cme9Kd72h@prod.abcd1234.us-east-1.rds.amazonaws.com:5432/app'")],
    ['an easy password of two words', 'secrets', db("export const url = 'mongodb+srv://app:mypassword@cluster0.ab1cd.mongodb.net/app'")],
    // Supabase
    ["a '/*' in a string before the table", 'supabase-missing-rls', { 'supabase/migrations/1.sql': "insert into storage.buckets (id, allowed_mime_types) values ('a', array['image/*']);\ncreate table payments (id uuid);\n" }],
    // Webhooks
    ['a handler called webhookHandler', 'missing-webhook-verification', { 'package.json': NEXT, 'pages/api/webhooks/stripe.ts': 'export default async function webhookHandler(req, res) { await fulfil(req.body.data.object); res.end() }' }],
    ['a jwt.verify() for another route', 'missing-webhook-verification', server(`${EX}app.post('/notes', (req, res) => { jwt.verify(req.headers.authorization, S); res.end() })\napp.post('/webhook', async (req, res) => { await db.order.update(req.body); res.end() })\napp.listen(3000)`)],
    ["a router in a file that's called webhooks", 'missing-webhook-verification', server(`${EX}app.use('/webhooks', require('./routes/webhooks'))\napp.listen(3000)`, { 'routes/webhooks.js': "const router = require('express').Router()\nrouter.post('/stripe', async (req, res) => { await db.order.update(req.body); res.end() })\nmodule.exports = router" })],
    // Imports
    ['a type imported first', 'hallucinated-imports', db("import type { A } from 'left-out-pkg'\nimport { b } from 'left-out-pkg'\nexport const c: A = b()")],
    // Actions
    ['a check in the action next to it', 'next-server-action-validation', { 'package.json': NEXT, 'app/actions.ts': "'use server'\nexport async function a(formData) { const n = formData.get('n'); if (typeof n !== 'string') return; await save(n) }\nexport async function b(formData) { await save(formData.get('m')) }" }],
    ['redirect() out of an import()', 'redirect-in-try-catch', { 'package.json': NEXT, 'app/actions.ts': "'use server'\nexport async function a() {\n  const { redirect } = await import('next/navigation')\n  try { await save(); redirect('/') } catch (e) { log(e) }\n}" }],
    ["redirect() of a workspace's package", 'redirect-in-try-catch', { 'package.json': NEXT, 'app/actions.ts': "import { redirect } from '@acme/i18n'\nexport async function a() { try { await save(); redirect('/') } catch (e) { log(e) } }" }],
    // Logins, Next.js
    ["a change of anyone's password", 'auth-checks', route('users/[id]', 'export async function PATCH(req, { params }) { const { password } = await req.json(); await db.user.update({ where: { id: params.id }, data: { password: await bcrypt.hash(password, 10) } }); return Response.json({}) }')],
    ['a new password for any email address', 'auth-checks', route('reset-password', 'export async function POST(req) { const { email, password } = await req.json(); await db.user.update({ where: { email }, data: { password } }); return Response.json({}) }')],
    ['a 401 for an ID that was not sent', 'auth-checks', route('notes', "export async function DELETE(req) { const { userId } = await req.json(); if (!userId) return new Response(null, { status: 401 }); await db.note.deleteMany({ where: { userId } }); return Response.json({}) }")],
    ['a 401 for a key the server lacks', 'auth-checks', route('chat', "export async function POST(req) { if (!process.env.OPENAI_API_KEY) return new Response('no key', { status: 401 }); return Response.json(await openai.chat.completions.create(await req.json())) }")],
    ['a 401 in a catch', 'auth-checks', route('notes', "export async function POST(req) { try { await db.note.create({ data: await req.json() }); return Response.json({}) } catch (e) { if (e.message === 'Unauthorized') return new Response(null, { status: 401 }); return new Response(null, { status: 500 }) } }")],
    ['a 401 of the error helper', 'auth-checks', { ...route('notes', "import { handleError } from '@/lib/errors'\nexport async function POST(req) { try { await db.note.create({ data: await req.json() }); return Response.json({}) } catch (e) { return handleError(e) } }"), 'lib/errors.ts': "export function handleError(e) {\n  if (e.name === 'AuthError') return Response.json({ error: 'Unauthorized' }, { status: 401 })\n  return Response.json({ error: 'failed' }, { status: 500 })\n}" }],
    ['a password typed twice', 'auth-checks', route('users/[id]/password', "export async function PUT(req, { params }) { const { password, confirmPassword } = await req.json(); if (password !== confirmPassword) return Response.error(); await db.user.update({ where: { id: params.id }, data: { password } }); return Response.json({}) }")],
    ['a look at how a password is written', 'auth-checks', route('users/[id]', "export async function PUT(req) { const { email, password } = await req.json(); if (!validateUserInput(email, password)) return Response.error(); await db.user.update({ data: { email, password } }); return Response.json({}) }")],
    ['a body called event', 'auth-checks', route('logs', "export async function POST(req) { const event = await req.json(); await db.log.create({ data: { userId: event.userId } }); return Response.json({}) }")],
    ['a key of the server that has to be set', 'auth-checks', route('chat', "export async function POST(req) { if (process.env.OPENAI_API_KEY === undefined) return Response.error(); await openai.chat.completions.create(await req.json()); return Response.json({}) }")],
    ['an ensureUser() that makes one', 'auth-checks', { ...route('notes', "import { ensureUser } from '@/lib/users'\nexport async function POST(req) { const { email, text } = await req.json(); const user = await ensureUser(email); await db.note.create({ data: { userId: user.id, text } }); return Response.json({}) }"), 'lib/users.ts': "export async function ensureUser(email) { return db.user.upsert({ where: { email }, create: { email }, update: {} }) }" }],
    ['a sign-up that takes a role', 'auth-checks', route('users', 'export async function POST(req) { const { email, password, role } = await req.json(); await db.user.create({ data: { email, role, password: await bcrypt.hash(password, 10) } }); return Response.json({}) }')],
    ["the caller's own key for a model", 'auth-checks', route('chat', "export async function POST(req) { const key = req.headers.get('x-openai-api-key'); await db.chat.create({ data: await req.json() }); return Response.json({}) }")],
    ['a webhook that names a user', 'missing-webhook-verification', { 'package.json': NEXT, 'app/api/webhooks/slack/route.ts': "export async function POST(req) { const event = await req.json(); await db.log.create({ data: { user: event.user } }); return Response.json({}) }" }],
    ['a helper that looks up a chat session', 'auth-checks', { ...route('notes', "import { help } from '@/lib/help'\nexport async function DELETE(req) { const body = await req.json(); await help(body.to); await db.note.delete({ where: { id: body.id } }); return Response.json({}) }"), 'lib/help.ts': 'export async function help(id) { const s = await getSession(id); return s.send(1) }' }],
    ['a helper that connects to the database', 'auth-checks', { ...route('notes', "import { help } from '@/lib/help'\nexport async function DELETE(req) { const body = await req.json(); await help(); await db.note.delete({ where: { id: body.id } }); return Response.json({}) }"), 'lib/help.ts': 'export async function help() { await sequelize.authenticate() }' }],
    ['a helper that manages accounts', 'auth-checks', { ...route('notes', "import { help } from '@/lib/help'\nexport async function DELETE(req) { const body = await req.json(); await help(body.id); await db.note.delete({ where: { id: body.id } }); return Response.json({}) }"), 'lib/help.ts': 'export async function help(uid) { await admin.auth().deleteUser(uid); await getAuth().setCustomUserClaims(uid, {}) }' }],
    ["a helper that gets the server's own token", 'auth-checks', { ...route('notes', "import { help } from '@/lib/help'\nexport async function DELETE(req) { const body = await req.json(); await help(); await db.note.delete({ where: { id: body.id } }); return Response.json({}) }"), 'lib/help.ts': 'export async function help() { const t = await getToken(); return fetch(URL_, { headers: { a: t } }) }' }],
    ['a new password for any email address, hashed', 'auth-checks', route('reset-password', "export async function POST(req) { const { email, newPassword } = await req.json(); const password = await bcrypt.hash(newPassword, 10); await db.user.update({ where: { email }, data: { password } }); return Response.json({}) }")],
    ...['checkout/refund', 'leads/bulk-delete', 'leads/import', 'quiz/generate', 'booking/[id]/cancel', 'analytics/reset'].map((path): [string, string, Files] =>
      [`${path}, which has a word of something public`, 'auth-checks', route(path, 'export async function POST(req) { await db.t.create({ data: await req.json() }); return Response.json({}) }')]),
    ["a body that's called an event", 'auth-checks', route('notes', "export async function DELETE(req) { const event = await req.json(); if (!event.user) return new Response(null, { status: 401 }); await db.note.deleteMany({ where: { by: event.user } }); return Response.json({}) }")],
    ["the caller's own key for a model", 'auth-checks', route('chat', "export async function POST(req) { const key = req.headers.get('x-openai-api-key'); if (!key) return new Response(null, { status: 401 }); await db.chat.create({ data: await req.json() }); return Response.json({}) }")],
    ['a 401 for a header anyone can write', 'auth-checks', route('notes', "export async function DELETE(req) { const id = req.headers.get('x-user-id'); if (!id) return new Response(null, { status: 401 }); await db.note.deleteMany({ where: { by: id } }); return Response.json({}) }")],
    ["a 401 for what the server isn't set up with", 'auth-checks', route('notes', "export async function DELETE(req) { const url = process.env.API_URL; if (!url) return new Response(null, { status: 401 }); await db.note.deleteMany({ where: await req.json() }); return Response.json({}) }")],
    ['a user that is made, not checked', 'auth-checks', route('notes', "import { ensureUser } from '@acme/users'\nexport async function POST(req) { const body = await req.json(); await ensureUser(body.email); await db.note.create({ data: body }); return Response.json({}) }")],
    ['a 401 for an ID that a body lacks', 'auth-checks', route('notes', "export async function DELETE(req) { const body = await req.json(); if (!body.userId) return new Response(null, { status: 401 }); await db.note.deleteMany({ where: { userId: body.userId } }); return Response.json({}) }")],
    ...[["const session = require('express-session')", 'session({ secret })'], ["const passport = require('passport')", 'passport.initialize()'], ["const { clerkMiddleware } = require('@clerk/express')", 'clerkMiddleware()']].map(([from, use]): [string, string, Files] =>
      [`behind ${use}, which stops no one`, 'auth-checks', server(`${EX}${from}\napp.use(${use})\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)]),
    ...['const cached = await cache.match(request); if (cached) return cached', 'const limited = await rateLimit(request); if (limited) return limited', 'const invalid = await check(request); if (invalid) return invalid', 'const denied = isDenied(1); if (denied) return denied'].map((early): [string, string, Files] =>
      [`an early answer that is no refusal: ${early.slice(6, 24)}`, 'auth-checks', route('tasks/[id]', `export async function DELETE(request, { params }) { ${early}; await db.task.delete({ where: { id: params.id } }); return Response.json({}) }`)]),
    ['a key of the server and what was sent', 'auth-checks', route('notes', "export async function DELETE(req) { const body = await req.json(); const answer = await ask(body.text, process.env.APP_SECRET); if (!answer) return new Response(null, { status: 401 }); await db.note.deleteMany({ where: body }); return Response.json({}) }")],
    ['a router that a loop mounts behind a session store', 'auth-checks', server(`${EX}app.use(session({ secret }))\nfs.readdirSync('routes').forEach(f => app.use(require('./routes/' + f)))\napp.listen(3000)`, { 'routes/users.js': `const router = require('express').Router()\nrouter.delete('/:id', ${DELETES})\nmodule.exports = router` })],
    ["a controller by an alias, next to a router of its name", 'auth-checks', { 'package.json': EXPRESS, 'src/app.ts': "import express from 'express'\nimport posts from '@routes/posts'\nconst app = express()\napp.use('/posts', posts)\napp.listen(3000)", 'src/routes/posts.ts': "import { Router } from 'express'\nimport { remove } from '@controllers/posts'\nconst router = Router()\nrouter.delete('/:id', remove)\nexport default router", 'src/controllers/posts.ts': `export const remove = ${DELETES}` }],
    // Logins, servers
    ['an open route after a comment that lets one through', 'auth-checks', server(`${EX}// prodlint-disable-next-line auth-checks\napp.post('/visits', async (req, res) => { await db.visit.create({}); res.end() })\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['a check on another path of the app', 'auth-checks', server(`${EX}app.use('/admin', requireAdmin)\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['a check that an example app has', 'auth-checks', server(`${EX}app.delete('/users/:id', ${DELETES})\napp.listen(3000)`, { 'examples/a/package.json': EXPRESS, 'examples/a/app.js': `${EX}app.use(requireAuth)\napp.listen(1)` })],
    ['middleware that looks at the body', 'auth-checks', server(`${EX}const { validateUser } = require('./validate')\napp.delete('/users/:id', validateUser, ${DELETES})\napp.listen(3000)`, { 'validate.js': 'exports.validateUser = (req, res, next) => { if (!req.body.name) return res.status(400).end(); next() }' })],
    ["a database on this machine, which isn't the server", 'auth-checks', server(`${EX}const conn = mysql.createConnection({ host: 'localhost' })\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['an open route next to one that awaits a get()', 'auth-checks', server(`${EX}app.get('/a', async (req, res) => { const { data } = await axios.get('https://x.com'); res.json(data) })\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['a router of the file that is mounted twice, once with no check', 'auth-checks', server(`${EX}const users = express.Router()\nusers.delete('/:id', ${DELETES})\napp.use('/a', requireAuth, users)\napp.use('/b', users)\napp.listen(3000)`)],
    ['a router that one file mounts with no check', 'auth-checks', server(`${EX}app.use('/a', requireAuth, require('./routes/users'))\napp.use('/b', require('./routes/users'))\napp.listen(3000)`, { 'routes/users.js': `const router = require('express').Router()\nrouter.delete('/:id', ${DELETES})\nmodule.exports = router` })],
    ["a handler in another file's controller", 'auth-checks', server(`${EX}const users = require('./users')\napp.delete('/users/:id', users.remove)\napp.listen(3000)`, { 'users.js': `exports.remove = ${DELETES}` })],
    ['a router that the first of two files mounts with no check', 'auth-checks', server(`${EX}app.use('/b', require('./routes/users'))\napp.use('/a', requireAuth, require('./routes/users'))\napp.listen(3000)`, { 'routes/users.js': `const router = require('express').Router()\nrouter.delete('/:id', ${DELETES})\nmodule.exports = router` })],
    ["a check on the file's other app", 'auth-checks', server(`${EX}const admin = express()\nadmin.use(requireAuth)\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ["a router called auth in front of everything", 'auth-checks', server(`${EX}const auth = require('./routes/auth')\napp.use(auth)\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`, { 'routes/auth.js': "const router = require('express').Router()\nrouter.post('/login', (req, res) => res.end())\nmodule.exports = router" })],
    ['a check that another router has for itself', 'auth-checks', server(`${EX}for (const f of fs.readdirSync('./routes')) app.use(require('./routes/' + f))\napp.listen(3000)`, { 'routes/a.js': "const router = require('express').Router()\nrouter.use(requireAuth)\nmodule.exports = router", 'routes/b.js': `const router = require('express').Router()\nrouter.delete('/:id', ${DELETES})\nmodule.exports = router` })],
    ['a function that checks some routes of the app', 'auth-checks', server(`${EX}const routes = (app) => { app.get('/me', requireAuth, me) }\napp.use(routes)\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['a password out of the body, kept', 'auth-checks', server(`${EX}app.put('/users/:id', async (req, res) => { await db.user.update({ where: { id: req.params.id }, data: { password: await bcrypt.hash(req.body.password, 10) } }); res.end() })\napp.listen(3000)`)],
    ['a user the handler sets itself', 'auth-checks', server(`${EX}app.delete('/users/:id', async (req, res) => { req.user = await load(req.body.id); await db.user.delete(1); res.end() })\napp.listen(3000)`)],
    ['the last of a long chain', 'auth-checks', { 'package.json': '{ "dependencies": { "hono": "4.0.0" } }', 'src/index.ts': "import { Hono } from 'hono'\nexport default new Hono()\n  .get('/a', a)\n  .get('/b', b)\n  .get('/c', c)\n  .get('/d', d)\n  .post('/notes', async (c) => { await db.note.insert(await c.req.json()); return c.body(null) })" }],
    ["restify's del()", 'auth-checks', server(`const restify = require('restify')\nconst server = restify.createServer()\nserver.del('/users/:id', ${DELETES})\nserver.listen(3000)`, {}, '{ "dependencies": { "restify": "11.0.0" } }')],
    // Imports by a name that only another file's object has
    ['an alias in a file that is no config', 'hallucinated-imports', { 'package.json': NEXT, 'lib/a.ts': "import x from 'lodahs'\nexport const options = { resolve: { alias: { lodahs: './src' } } }\nexport default x" }],
    ["an app that's made in one file and handed to another", 'auth-checks', { 'package.json': EXPRESS, 'server/index.ts': "import express from 'express'\nimport { registerRoutes } from './routes'\nconst app = express()\nregisterRoutes(app)\napp.listen(5000)", 'server/routes.ts': `import type { Express } from 'express'\nimport { createServer } from 'http'\nexport async function registerRoutes(app: Express) {\n  app.delete('/api/users/:id', ${DELETES})\n  return createServer(app)\n}` }],
    ["a plugin that Fastify's autoload adds", 'auth-checks', { 'package.json': '{ "dependencies": { "fastify": "5.0.0" } }', 'src/app.ts': "import AutoLoad from '@fastify/autoload'\nexport default async (fastify, opts) => { fastify.register(AutoLoad, { dir: 'routes' }) }", 'src/routes/users/index.ts': "export default async (fastify) => { fastify.delete('/:id', async (request) => { await fastify.db.delete(request.params.id) }) }" }],
    ["a router by '@/routes', with no check", 'auth-checks', { 'package.json': EXPRESS, 'src/app.ts': "import express from 'express'\nimport routes from '@/routes'\nconst app = express()\napp.use('/api', routes)\napp.listen(3000)", 'src/routes/index.ts': `import { Router } from 'express'\nconst routes = Router()\nroutes.delete('/users/:id', ${DELETES})\nexport default routes` }],
    ['an app in an .mjs file', 'auth-checks', { 'package.json': EXPRESS, 'server.mjs': `import express from 'express'\nconst app = express()\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)` }],
  ])('%s', async (_, rule, files) => {
    expect(await worst(rule, files)).toBe('critical')
  })
})

const FASTIFY = '{ "dependencies": { "fastify": "5.0.0" } }'
const KOA = '{ "dependencies": { "koa": "2.0.0", "koa-router": "12.0.0", "koa-jwt": "4.0.0" } }'
const HONO = '{ "dependencies": { "hono": "4.0.0" } }'
const FD = "const fastify = require('fastify')()\n"
const FDELETES = 'async (request) => { await db.user.delete({ where: { id: request.params.id } }); return {} }'
const TOKEN = "const jwt = require('jsonwebtoken')\nmodule.exports.NAME = (req, res, next) => { try { req.user = jwt.verify(req.cookies.jwt, process.env.S); next() } catch { res.status(401).end() } }"

describe('code that is right', () => {
  it.each<[string, string, Files]>([
    // SQL
    ['a helper that doubles the quotes', 'sql-injection', db("const lit = (s) => `'${s.replace(/'/g, \"''\")}'`\nexport const f = (name) => db.query(`SELECT * FROM users WHERE name = ${lit(name)}`)")],
    ['a helper that lets only a name through', 'sql-injection', db("function safe(name) {\n  if (!/^\\w+$/.test(name)) throw new Error('no')\n  return name\n}\nexport const f = (table) => db.query(`SELECT * FROM ${safe(table)}`)")],
    ['conditions with placeholders', 'sql-injection', db("export function f(name, params) {\n  const where = ['a = 1']\n  if (name) where.push(`name = $${params.length}`)\n  return db.query(`SELECT * FROM users WHERE ${where.join(' AND ')}`, params)\n}")],
    ['a page counted up', 'sql-injection', db('export function f() {\n  let page = 0\n  page = page + 1\n  return db.query(`SELECT * FROM users LIMIT 10 OFFSET ${page * 10}`)\n}')],
    ['a helper that gives a ? for each', 'sql-injection', db("const marks = (list) => list.map(() => '?').join(',')\nexport const f = (ids) => db.query(`SELECT * FROM t WHERE id IN (${marks(ids)})`, ids)")],
    ['a value that is made here', 'sql-injection', db("export const f = () => db.query(`UPDATE t SET at = '${new Date().toISOString()}'`)")],
    ['a table through six names', 'sql-injection', db("const a = 'users'\nconst b = a\nconst c = b\nconst d = c\nconst e = d\nconst f = e\nexport const g = () => db.query(`SELECT * FROM ${f} WHERE active = true`)")],
    // HTML and secrets
    ['a number handed from function to function', 'unsafe-html', page('export function counter(el) {\n  let n = 0\n  const set = (count) => { n = count; el.innerHTML = `count is ${n}` }\n  el.onclick = () => set(n + 1)\n  set(0)\n}')],
    ['a helper that writes &lt;', 'unsafe-html', page("const esc = (s) => s.replace(/</g, '&lt;')\nexport const show = (el, name) => { el.innerHTML = `<p>${esc(name)}</p>` }")],
    ['a password to fill in', 'secrets', db("export const url = 'postgresql://postgres:[YOUR-PASSWORD]@db.abcdefghijklmnopqrst.supabase.co:5432/postgres'")],
    // What an error is shown to
    ['a stack in development only', 'verbose-error-response', server(`${EX}app.use((err, req, res, next) => {\n  res.status(500).json({\n    stack: process.env.NODE_ENV === 'production' ? null : err.stack,\n  })\n})\napp.get('/', (req, res) => res.end())\napp.listen(3000)`)],
    ['a stack in a log over several lines', 'verbose-error-response', server(`${EX}app.get('/', async (req, res) => {\n  try { await go() } catch (error) {\n    logger.error({\n      stack: error.stack,\n    })\n    res.status(500).end()\n  }\n})\napp.listen(3000)`)],
    ['whether a secret is set', 'env-fallback-secret', page("export const P = () => <p>{process.env.NEXTAUTH_SECRET ? '***' : 'Not configured'}</p>")],
    // Nothing to protect
    ['a page that is not found', 'auth-checks', server(`${EX}app.all('*', (req, res) => res.status(404).send('Not found'))\napp.listen(3000)`)],
    // Checks, as the frameworks' docs write them
    ["Fastify's jwtVerify in a hook", 'auth-checks', server(`${FD}fastify.addHook('onRequest', async (request) => { await request.jwtVerify() })\nfastify.delete('/users/:id', ${FDELETES})`, {}, FASTIFY)],
    ["Fastify's options under a name", 'auth-checks', server(`${FD}const opts = { preHandler: [verifyJwt] }\nfastify.delete('/users/:id', opts, ${FDELETES})`, {}, FASTIFY)],
    ["Fastify's hook as a method", 'auth-checks', server(`${FD}fastify.delete('/users/:id', { async preHandler(request) { await request.jwtVerify() } }, ${FDELETES})`, {}, FASTIFY)],
    ["Koa's jwt().unless()", 'auth-checks', server("const Koa = require('koa')\nconst Router = require('koa-router')\nconst jwt = require('koa-jwt')\nconst app = new Koa()\nconst router = new Router()\napp.use(jwt({ secret }).unless({ path: [/^\\/public/] }))\nrouter.delete('/users/:id', async (ctx) => { await db.user.delete({ where: { id: ctx.params.id } }) })\napp.use(router.routes())", {}, KOA)],
    ["Hono's jwt() in a function of its own", 'auth-checks', { 'package.json': HONO, 'src/index.ts': "import { Hono } from 'hono'\nimport { jwt } from 'hono/jwt'\nconst app = new Hono()\napp.use('/api/*', (c, next) => jwt({ secret: c.env.S })(c, next))\napp.delete('/api/users/:id', async (c) => { await db.user.delete(c.req.param('id')); return c.body(null) })\nexport default app" }],
    ["app.all('/api/*', requireAuth)", 'auth-checks', server(`${EX}app.all('/api/*', requireAuth)\napp.delete('/api/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['route().all(requireAuth)', 'auth-checks', server(`${EX}app.route('/users/:id').all(requireAuth).delete(${DELETES})\napp.listen(3000)`)],
    ["Hono's use() in a chain", 'auth-checks', { 'package.json': HONO, 'src/index.ts': "import { Hono } from 'hono'\nexport default new Hono()\n  .use(requireAuth)\n  .post('/notes', async (c) => { await db.note.insert(await c.req.json()); return c.body(null) })" }],
    // Checks by what they do
    ...['protectRoute', 'fetchuser', 'userExtractor', 'verify', 'admin', 'secured'].map((name): [string, string, Files] =>
      [`middleware of another file, called ${name}`, 'auth-checks', server(`${EX}const { ${name} } = require('./mw')\napp.delete('/users/:id', ${name}, ${DELETES})\napp.listen(3000)`, { 'mw.js': TOKEN.replace('NAME', name) })]),
    ['a check a barrel passes on', 'auth-checks', server(`import express from 'express'\nimport { gate } from './middleware/index.js'\nconst app = express()\napp.delete('/users/:id', gate, ${DELETES})\napp.listen(3000)`, { 'middleware/index.js': "export * from './gate.js'", 'middleware/gate.js': 'export const gate = (req, res, next) => { if (!req.headers.authorization) return res.status(401).end(); next() }' })],
    ["a router by '@/routes' and its folder's index", 'auth-checks', { 'package.json': EXPRESS, 'src/app.ts': "import express from 'express'\nimport routes from '@/routes'\nconst app = express()\napp.use('/api', requireAuth, routes)\napp.listen(3000)", 'src/routes/index.ts': `import { Router } from 'express'\nconst routes = Router()\nroutes.delete('/users/:id', ${DELETES})\nexport default routes` }],
    ['a check in front of the router of another file', 'auth-checks', server(`${EX}app.use('/api', requireAuth)\napp.use('/api/users', require('./routes/users'))\napp.listen(3000)`, { 'routes/users.js': `const router = require('express').Router()\nrouter.delete('/:id', ${DELETES})\nmodule.exports = router` })],
    ['a check on the path another file adds to the app', 'auth-checks', server(`${EX}app.use('/admin/*', requireAuth)\nrequire('./admin')(app)\napp.listen(3000)`, { 'admin.js': `module.exports = (app) => { app.delete('/admin/users/:id', ${DELETES}) }` })],
    ['const { user } = req', 'auth-checks', server(`${EX}app.delete('/posts/:id', async (req, res) => { const { user } = req; if (!user) return res.end(); await db.post.delete({ where: { userId: user.id } }); res.end() })\napp.listen(3000)`)],
    ['(req as any).user', 'auth-checks', { 'package.json': EXPRESS, 'server.ts': "import express from 'express'\nconst app = express()\napp.delete('/posts/:id', async (req, res) => { await db.post.delete({ where: { userId: (req as any).user.id } }); res.end() })\napp.listen(3000)" }],
    ...["const authReq = req as AuthedRequest; if (!authReq.user) return res.status(401).end()", 'const { user } = req as AuthedRequest; if (!user) return res.status(401).end()', 'const r = req; if (!r.user) return res.status(401).end()'].map((check): [string, string, Files] =>
      [`the caller of a request with a type: ${check.slice(0, 26)}`, 'auth-checks', { 'package.json': EXPRESS, 'server.ts': `import express from 'express'\nconst app = express()\napp.delete('/users/:id', async (req, res) => { ${check}; await db.user.delete({ where: { id: req.params.id } }); res.end() })\napp.listen(3000)` }]),
    ['a caller by a name of its own', 'auth-checks', server(`${EX}app.post('/chat', async (req, res) => { const ctx = req.s2sAuth; await db.chat.create({ data: { by: ctx.id } }); res.end() })\napp.listen(3000)`)],
    ["a password reset by a token its controller reads", 'auth-checks', server(`${EX}const users = require('./users')\napp.post('/reset-password', users.reset)\napp.listen(3000)`, { 'users.js': 'exports.reset = async (req, res) => { const { token, password } = req.body; await db.user.update({ where: { token }, data: { password } }); res.end() }' })],
    ['a secret in the query, compared', 'auth-checks', server(`${EX}app.post('/jobs', async (req, res) => { if (req.query.secret !== process.env.JOB_SECRET) return res.end(); await db.job.create({}); res.end() })\napp.listen(3000)`)],
    ["a helper of another file in a Next.js route", 'auth-checks', { ...route('posts', "import { whoami } from '@/lib/who'\nexport async function DELETE(req) { const u = await whoami(req); if (!u) return Response.error(); await db.post.delete({ where: { id: u.id } }); return Response.json({}) }"), 'lib/who.ts': "import { jwtVerify } from 'jose'\nexport async function whoami(req) { return (await jwtVerify(req.cookies.get('t').value, key)).payload }" }],
    ['a router by an alias of tsconfig', 'auth-checks', { 'package.json': EXPRESS, 'tsconfig.json': '{ "compilerOptions": { "baseUrl": ".", "paths": { "@routes/*": ["src/routes/*"] } } }', 'src/app.ts': "import express from 'express'\nimport orderRoutes from '@routes/orders'\nconst app = express()\napp.use('/api/orders', authenticate, orderRoutes)\napp.listen(3000)", 'src/routes/orders.ts': `import { Router } from 'express'\nconst router = Router()\nrouter.delete('/:id', ${DELETES})\nexport default router` }],
    ['a router by a bare path under baseUrl', 'auth-checks', { 'package.json': EXPRESS, 'tsconfig.json': '{ "compilerOptions": { "baseUrl": "src" } }', 'src/app.ts': "import express from 'express'\nimport orderRoutes from 'routes/orders'\nconst app = express()\napp.use('/api/orders', authenticate, orderRoutes)\napp.listen(3000)", 'src/routes/orders.ts': `import { Router } from 'express'\nconst router = Router()\nrouter.delete('/:id', ${DELETES})\nexport default router` }],
    ["a hook in a Fastify scope called secured", 'auth-checks', server(`${FD}fastify.register(async (secured) => {\n  secured.addHook('onRequest', verifyJwt)\n  secured.delete('/users/:id', ${FDELETES})\n})`, {}, FASTIFY)],
    ['a session looked up, and an else', 'auth-checks', server(`${EX}app.use(async (req, res, next) => { const user = await load(req.cookies.sid); if (user) { req.user = user; next() } else { res.status(401).end() } })\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['a session looked up, and a 401 after it', 'auth-checks', server(`${EX}app.use(async (req, res, next) => { const user = await load(req.cookies.sid); if (user) return next(); res.status(401).end() })\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['rows of a session', 'auth-checks', server(`${EX}app.use(async (req, res, next) => { const result = await pool.query('SELECT * FROM sessions WHERE id = $1', [req.cookies.sid]); if (result.rows.length === 0) return res.status(401).end(); next() })\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['a session in Redis', 'auth-checks', server(`${EX}app.use(async (req, res, next) => { const s = await redis.get('sess:' + req.cookies.sid); if (!s) return res.status(401).end(); next() })\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['a signature that fails with an error', 'auth-checks', server(`${EX}app.use(async (req, res, next) => { try { unsign(req.cookies.sid, process.env.S); next() } catch { res.status(401).end() } })\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ['middleware by an alias, next to a router of its name', 'auth-checks', { 'package.json': EXPRESS, 'src/app.ts': `import express from 'express'\nimport auth from '@middleware/auth'\nconst app = express()\napp.delete('/users/:id', auth, ${DELETES})\napp.listen(3000)`, 'src/middleware/auth.ts': "import jwt from 'jsonwebtoken'\nexport default (req, res, next) => { req.user = jwt.verify(req.cookies.t, S); next() }", 'src/routes/auth.ts': "import { Router } from 'express'\nconst router = Router()\nrouter.post('/login', login)\nexport default router" }],
    ['a check of access that is handed the request', 'auth-checks', route('projects/[id]', "import { ensureProjectAccess } from '@acme/access'\nexport async function DELETE(req, { params }) { await ensureProjectAccess(req, params.id); await db.project.delete({ where: { id: params.id } }); return Response.json({}) }")],
    // Webhooks
    ["a package's middleware", 'missing-webhook-verification', server(`${EX}const line = require('@line/bot-sdk')\napp.post('/webhook', line.middleware(config), async (req, res) => { await handle(req.body); res.end() })\napp.listen(3000)`)],
    ["the project's own middleware", 'missing-webhook-verification', server(`${EX}const { verifyShopifyWebhook } = require('./shopify')\napp.post('/webhooks/orders', verifyShopifyWebhook, async (req, res) => { await db.order.create(req.body); res.end() })\napp.listen(3000)`)],
    ['a helper of another file', 'missing-webhook-verification', server(`${EX}const { fromShopify } = require('./shopify')\napp.post('/webhooks/orders', async (req, res) => { if (!fromShopify(req)) return res.end(); await db.order.create(req.body); res.end() })\napp.listen(3000)`, { 'shopify.js': "const crypto = require('crypto')\nexports.fromShopify = (req) => { const h = crypto.createHmac('sha256', S).update(req.rawBody).digest('base64'); return h === req.get('X-Shopify-Hmac-Sha256') }" })],
    ["a package's handler, where a secret is set", 'missing-webhook-verification', { 'package.json': NEXT, 'app/api/webhooks/pay/route.ts': "import { createWebhookHandler } from 'paykit'\nconst secret = process.env.S\nexport const POST = secret ? createWebhookHandler({ secret, onPaid }) : () => Response.error()" }],
    ["a user's own webhooks", 'missing-webhook-verification', server(`${EX}app.post('/webhooks', async (req, res) => { await db.webhook.create({ userId: req.user.id, url: req.body.url }); res.end() })\napp.listen(3000)`)],
    // Imports
    ["one of Nuxt's own", 'hallucinated-imports', { 'package.json': '{ "dependencies": { "nuxt": "4.0.0" } }', 'server/api/a.ts': "import { defineEventHandler } from 'h3'\nexport default defineEventHandler(() => 1)" }],
  ])('%s', async (_, rule, files) => {
    expect(await worst(rule, files)).toBe('none')
  })
})

describe("what the code doesn't settle is lowered, not dropped", () => {
  it.each<[string, string, string, Files]>([
    ['a table from a parameter', 'warning', 'sql-injection', db('export const f = (table) => db.query(`SELECT * FROM ${table}`)')],
    ['a value looked up in a list first', 'warning', 'sql-injection', db("const STATUSES = ['a', 'b']\nexport function f(req) {\n  const { status } = req.query\n  if (!STATUSES.includes(status)) return\n  return db.query(`SELECT * FROM t WHERE status = '${status}'`)\n}")],
    ['the columns of ON CONFLICT', 'warning', 'sql-injection', db('export const f = (key) => db.query(`INSERT INTO t (a) VALUES ($1) ON CONFLICT (${key}) DO NOTHING`, args)')],
    ['a table in a subquery among values', 'warning', 'sql-injection', db('export const f = (table) => db.query(`INSERT INTO t (a, b) VALUES ($1, (SELECT id FROM ${table} WHERE a = $2))`)')],
    ['a value its caller says is quoted', 'warning', 'sql-injection', db('export const f = (quotedName) => db.query(`SELECT * FROM t WHERE name = ${quotedName}`)')],
    ['a column looked up in a list', 'warning', 'sql-injection', db("const SORTS = ['a', 'b']\nexport function f(req) {\n  const { sort } = req.query\n  if (!SORTS.includes(sort)) return\n  return db.query(`SELECT * FROM t ORDER BY ${sort}`)\n}")],
    ['conditions that another function adds to', 'warning', 'sql-injection', db('export function f(filter) {\n  const where = []\n  addFilters(where, filter)\n  return db.query(`SELECT * FROM t WHERE ${where.join(" AND ")}`)\n}')],
    ['CSS from somewhere else, which can close its tag', 'warning', 'unsafe-html', page('export const P = ({ site }) => <style dangerouslySetInnerHTML={{ __html: site.customCss }} />')],
    ['a diagram, by the library that draws it', 'warning', 'unsafe-html', page("import mermaid from 'mermaid'\nexport const P = ({ svg }) => <div dangerouslySetInnerHTML={{ __html: svg }} />")],
    ["the answer of something that refuses", 'warning', 'auth-checks', route('tasks/[id]', "import { refuse } from '@/lib/contract'\nexport async function DELETE(request, { params }) { const refused = refuse(request, params.id); if (refused) return refused; await db.task.delete({ where: { id: params.id } }); return Response.json({}) }")],
    ["Telegram's data, signed", 'warning', 'auth-checks', route('score', "export async function POST(req) { const valid = checkInitData(req.headers.get('x-telegram-init-data'), process.env.BOT_TOKEN); if (!valid) return new Response(null, { status: 401 }); await db.score.create({ data: await req.json() }); return Response.json({}) }")],
    ['middleware that is a method', 'info', 'auth-checks', server(`${EX}app.use(new Gate().handle)\napp.delete('/users/:id', ${DELETES})\napp.listen(3000)`)],
    ["Discord's key, checked in the handler", 'warning', 'auth-checks', route('interactions', "export async function POST(req) { const signature = req.headers.get('x-signature-ed25519'); const raw = await req.text(); const isValid = await verifyKey(raw, signature, process.env.PUBLIC_KEY); if (!isValid) return new Response('bad', { status: 401 }); await db.event.create({ data: { raw } }); return Response.json({}) }")],
    ...[["useMemo(() => Prism.highlight(code, g, 'js'), [code])", "import Prism from 'prismjs'"], ["hljs.highlight(code, { language: 'js' }).value", "import hljs from 'highlight.js'"], ["highlighter.codeToHtml(code, {})", "import { createHighlighter } from 'shiki'\nconst highlighter = await createHighlighter({})"], ["useState('')[0]", "import { codeToHtml } from 'shiki'"]].map(([made, from]): [string, string, string, Files] =>
      [`highlighted code: ${made.slice(0, 24)}`, 'warning', 'unsafe-html', page(`${from}\nexport function P({ code }) { const html = ${made}; return <pre dangerouslySetInnerHTML={{ __html: html }} /> }`)]),
    ['a token that is read and never compared', 'warning', 'auth-checks', route('files', "export async function DELETE(req) { const token = new URL(req.url).searchParams.get('token'); await db.file.delete({ where: { token } }); return Response.json({}) }")],
    ['a requireUser() that asks nothing it shows', 'warning', 'auth-checks', server(`${EX}function requireUser(req) { return sdk.users.require(req) }\napp.delete('/users/:id', async (req, res) => { await requireUser(req); await db.user.delete(1); res.end() })\napp.listen(3000)`)],
    ['a token that only has to be there', 'warning', 'auth-checks', route('files', "export async function DELETE(req) { const token = new URL(req.url).searchParams.get('token'); if (token === null) return Response.error(); await db.file.delete({ where: { token } }); return Response.json({}) }")],
    ['a checkout in Next.js', 'warning', 'auth-checks', route('checkout', 'export async function POST(req) { const s = await stripe.checkout.sessions.create(await req.json()); return Response.json(s) }')],
    ...['checkout/address', 'checkout/session', 'token'].map((path): [string, string, string, Files] => [`${path}, before there is an account`, 'warning', 'auth-checks', route(path, 'export async function POST(req) { await db.cart.create({ data: await req.json() }); return Response.json({}) }')]),
    ["Stripe's quickstart", 'warning', 'auth-checks', server(`${EX}app.post('/create-checkout-session', async (req, res) => { const s = await stripe.checkout.sessions.create({}); res.redirect(303, s.url) })\napp.listen(3000)`)],
    ['a code sent to sign in with', 'warning', 'auth-checks', server(`${EX}app.post('/send-otp', async (req, res) => { await sms.send(req.body.phone); res.end() })\napp.listen(3000)`)],
    ['routers a loop mounts behind a check', 'info', 'auth-checks', server(`${EX}app.use('/api', require('./routes'))\napp.listen(3000)`, { 'routes/index.js': "const router = require('express').Router()\nrouter.use(requireAuth)\nfs.readdirSync(__dirname).forEach(f => router.use(require('./' + f)))\nmodule.exports = router", 'routes/users.js': `const router = require('express').Router()\nrouter.delete('/:id', ${DELETES})\nmodule.exports = router` })],
    ['middleware out of sight', 'info', 'auth-checks', server(`${EX}app.delete('/users/:id', deps.gate, ${DELETES})\napp.listen(3000)`)],
    ["a library's router, which its user mounts", 'info', 'auth-checks', { 'package.json': EXPRESS, 'index.js': `const router = require('express').Router()\nrouter.delete('/:id', ${DELETES})\nmodule.exports = router` }],
    ['one of two form fields checked', 'warning', 'next-server-action-validation', { 'package.json': NEXT, 'app/actions.ts': "'use server'\nexport async function a(formData) { const n = formData.get('n'); if (typeof n !== 'string') return; await save(n, formData.get('m')) }" }],
    ['cookie options of the same file', 'warning', 'insecure-cookie', route('login', "import { cookies } from 'next/headers'\nconst options = { maxAge: 60 }\nexport async function POST() { (await cookies()).set('session', token, options); return Response.json({}) }")],
  ])('%s', async (_, severity, rule, files) => {
    expect(await worst(rule, files)).toBe(severity)
  })
})

it('names the first of the open routes of a chain', async () => {
  const { findings } = await scanFiles({ 'package.json': HONO, 'src/index.ts': "import { Hono } from 'hono'\nexport default new Hono()\n  .post('/a', async (c) => { await db.a.insert(1) })\n  .post('/b', async (c) => { await db.b.insert(1) })" })
  expect(findings.filter(f => f.ruleId === 'auth-checks').map(f => [f.line, f.message])).toEqual([[3, 'POST /a has no authentication check, nor does 1 other route in this file']])
})

it('knows an alias of a list', async () => {
  const vite = (find: string) => ({ 'package.json': '{ "dependencies": { "react": "19.0.0" } }', 'vite.config.ts': `export default { resolve: { alias: [{ find: '${find}', replacement: './src' }] } }`, 'src/a.ts': "import x from 'ui/button'\nexport default x" })
  expect(await worst('hallucinated-imports', vite('ui'))).toBe('none')
  expect(await worst('hallucinated-imports', vite('other'))).toBe('critical')
})
