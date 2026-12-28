import { describe, it, expect } from 'vitest'
import { authChecksRule } from '../../src/rules/auth-checks.js'
import { makeFile, makeProject, scanFiles } from '../helpers.js'

describe('auth-checks rule', () => {
  it('flags POST API route without auth as critical (mutation)', () => {
    const file = makeFile(
      `export async function POST() {\n  return Response.json({ ok: true })\n}`,
      { relativePath: 'app/api/users/route.ts' },
    )
    const project = makeProject()
    const findings = authChecksRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('critical')
  })

  it('flags DELETE API route without auth as critical (mutation)', () => {
    const file = makeFile(
      `export async function DELETE() {\n  return Response.json({ ok: true })\n}`,
      { relativePath: 'app/api/users/route.ts' },
    )
    const project = makeProject()
    const findings = authChecksRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('critical')
  })

  it('flags PUT API route without auth as critical (mutation)', () => {
    const file = makeFile(
      `export async function PUT() {\n  return Response.json({ ok: true })\n}`,
      { relativePath: 'app/api/users/route.ts' },
    )
    const project = makeProject()
    const findings = authChecksRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('critical')
  })

  it('flags GET API route without auth as info (read-only)', () => {
    const file = makeFile(
      `export async function GET() {\n  return Response.json({ ok: true })\n}`,
      { relativePath: 'app/api/users/route.ts' },
    )
    const project = makeProject()
    const findings = authChecksRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('info')
  })

  it('passes when getServerSession is used', () => {
    const file = makeFile(
      `import { getServerSession } from 'next-auth'\nexport async function GET() {\n  const session = await getServerSession()\n  if (!session) return new Response(null, { status: 401 })\n}`,
      { relativePath: 'app/api/users/route.ts' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('passes when auth() is used', () => {
    const file = makeFile(
      `export async function GET() {\n  const session = await auth()\n  if (!session) return new Response(null, { status: 401 })\n}`,
      { relativePath: 'app/api/users/route.ts' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('passes when getAuth() (Clerk) is used', () => {
    const file = makeFile(
      `export async function GET() {\n  const { userId } = getAuth(req)\n  if (!userId) return new Response(null, { status: 401 })\n}`,
      { relativePath: 'app/api/users/route.ts' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it("doesn't take a session for a check when nothing is done with it", () => {
    const critical = (body: string) => authChecksRule.check(makeFile(
      `import { auth } from '@/auth'\nimport jwt from 'jsonwebtoken'\nexport async function DELETE(req) {\n  const { id } = await req.json()\n  ${body}\n  await db.user.delete({ where: { id } })\n}`,
      { relativePath: 'app/api/users/route.ts' }), makeProject()).map(f => f.severity)
    for (const idle of ['const session = await auth()', 'const { data } = await supabase.auth.getUser()', "console.log(req.headers.get('authorization'))"]) expect(critical(idle), idle).toEqual(['critical'])
    for (const used of [
      'const session = await auth()\n  if (!session) return new Response(null, { status: 401 })',
      'const { userId } = await auth()\n  await log(userId)',
      'await auth.protect()',
      'const { userId } = await auth.protect()',
      "const user = await stack.getUser({ or: 'throw' })",
      'const { data } = await supabase.auth.getClaims()\n  if (!data?.claims) return new Response(null, { status: 401 })',
    ]) expect(critical(used), used).toEqual([])
    // Anyone can write { "role": "admin" } in a token that's decoded and not verified
    const decoded = (call: string) => critical(`const user = ${call}(req.headers.get('authorization'))\n  if (user?.role !== 'admin') return new Response(null, { status: 403 })`)
    expect(decoded('jwt.decode')).toEqual(['warning'])
    expect(decoded('jwt.verify')).toEqual([])
  })

  it("reads Clerk's middleware by whether it protects anything", async () => {
    const route = { 'app/api/items/route.ts': 'export async function POST() {\n  await db.item.create({})\n}\n' }
    const severity = async (middleware: string) => (await scanFiles({ ...route, 'proxy.ts': `import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server'\n${middleware}\n` }))
      .findings.filter(f => f.ruleId === 'auth-checks').map(f => f.severity)
    // "By default, clerkMiddleware will not protect any routes"
    expect(await severity('export default clerkMiddleware()')).toEqual(['critical'])
    expect(await severity('// auth.protect() goes here\nexport default clerkMiddleware((auth, req) => { console.log(req.url) })')).toEqual(['critical'])
    expect(await severity("const open = createRouteMatcher(['/'])\nexport default clerkMiddleware(async (auth, req) => { if (!open(req)) await auth.protect() })")).toEqual(['info'])
    expect(await severity('export default clerkMiddleware(async auth => { const { userId, redirectToSignIn } = await auth(); if (!userId) return redirectToSignIn() })')).toEqual(['info'])
  })

  it('exempts auth routes', () => {
    const file = makeFile(
      `export async function POST() {}`,
      { relativePath: 'app/api/auth/login/route.ts' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('exempts webhook routes', () => {
    const file = makeFile(
      `export async function POST() {}`,
      { relativePath: 'app/api/webhook/route.ts' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('exempts health check routes', () => {
    const file = makeFile(
      `export async function GET() {}`,
      { relativePath: 'app/api/health/route.ts' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('exempts stripe routes', () => {
    const file = makeFile(
      `export async function POST() {}`,
      { relativePath: 'app/api/stripe/webhook/route.ts' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('downgrades to info when middleware auth detected', () => {
    const file = makeFile(
      `export async function POST() {\n  return Response.json({ ok: true })\n}`,
      { relativePath: 'app/api/users/route.ts' },
    )
    const project = makeProject({ hasAuthMiddleware: true })
    const findings = authChecksRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('info')
    expect(findings[0].message).toContain('middleware')
  })

  // Through the scanner: Next.js 16 renamed middleware.ts to proxy.ts
  it('downgrades to info when a Next.js 16 proxy does the auth', async () => {
    const route = { 'app/api/items/route.ts': 'export async function POST() {\n  return Response.json({ ok: true })\n}\n' }
    const severities = async (files: Record<string, string>) =>
      (await scanFiles(files)).findings.filter(f => f.ruleId === 'auth-checks').map(f => f.severity)

    expect(await severities(route)).toEqual(['critical'])
    expect(await severities({ ...route, 'proxy.ts': "import { clerkMiddleware } from '@clerk/nextjs/server'\n\nexport default clerkMiddleware(async auth => { await auth.protect() })\n" })).toEqual(['info'])
    expect(await severities({ ...route, 'proxy.ts': "export { auth as proxy } from '@/auth'\n" })).toEqual(['info'])
  })

  it('skips non-API files', () => {
    const file = makeFile(
      `export function Page() { return <div>Hello</div> }`,
      { relativePath: 'app/page.tsx' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('reports correct handler line', () => {
    const file = makeFile(
      `import { NextResponse } from 'next/server'\n\nexport async function GET() {\n  return NextResponse.json({})\n}`,
      { relativePath: 'app/api/data/route.ts' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings[0].line).toBe(3)
  })

  it('works with Pages Router API routes', () => {
    const file = makeFile(
      `export default function handler(req, res) {\n  res.json({ ok: true })\n}`,
      { relativePath: 'pages/api/users.ts' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(1)
  })

  it('does not count an upstream Authorization header as an auth check', () => {
    const file = makeFile([
      'export async function POST(req: Request) {',
      '  const body = await req.json()',
      "  const res = await fetch('https://api.openai.com/v1/chat/completions', {",
      "    method: 'POST',",
      '    headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY}` },',
      '    body: JSON.stringify(body),',
      '  })',
      '  return Response.json(await res.json())',
      '}',
    ].join('\n'), { relativePath: 'app/api/chat/route.ts' })
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('critical')
  })

  it('still counts reading the incoming Authorization header', () => {
    const appRouter = makeFile([
      'export async function POST(req: Request) {',
      "  const token = req.headers.get('Authorization')?.replace('Bearer ', '')",
      "  if (!token) return new Response('Unauthorized', { status: 401 })",
      '}',
    ].join('\n'), { relativePath: 'app/api/items/route.ts' })
    const nextHeaders = makeFile([
      'export async function DELETE() {',
      "  const auth = (await headers()).get('authorization')",
      '}',
    ].join('\n'), { relativePath: 'app/api/items/route.ts' })
    const pagesRouter = makeFile([
      'export default function handler(req, res) {',
      '  const token = req.headers.authorization',
      '}',
    ].join('\n'), { relativePath: 'pages/api/items.ts' })
    const project = makeProject()
    expect(authChecksRule.check(appRouter, project)).toHaveLength(0)
    expect(authChecksRule.check(nextHeaders, project)).toHaveLength(0)
    expect(authChecksRule.check(pagesRouter, project)).toHaveLength(0)
  })

  it('does not suppress auth check when bearer is in an error string', () => {
    const file = makeFile(
      `export async function POST() {\n  return Response.json({ error: "Missing bearer token" })\n}`,
      { relativePath: 'app/api/data/route.ts' },
    )
    const findings = authChecksRule.check(file, makeProject())
    expect(findings).toHaveLength(1)
  })
})

// Handlers wrapped in an auth helper, and handlers exported as consts, on both code paths
describe.each([
  { path: 'AST', withAst: true },
  { path: 'regex fallback', withAst: false },
])('auth-checks handler exports ($path)', ({ withAst }) => {
  const check = (lines: string[], relativePath = 'app/api/items/route.ts', project = makeProject()) =>
    authChecksRule.check(makeFile(lines.join('\n'), { relativePath, withAst }), project)

  it('passes handlers wrapped in a with* helper imported from the auth module', () => {
    // dub's withWorkspace and withAdmin live in @/lib/auth
    expect(check([
      "import { withWorkspace } from '@/lib/auth'",
      '',
      'export const GET = withWorkspace(async ({ workspace }) => {',
      '  return Response.json(workspace)',
      '})',
      '',
      'export const POST = withWorkspace(',
      '  async ({ req, workspace }) => Response.json(await createLink(workspace, await req.json())),',
      "  { requiredPermissions: ['links.write'] },",
      ')',
    ])).toHaveLength(0)
    expect(check([
      'import { withAdmin } from "@/lib/auth/admin";',
      'export const DELETE = withAdmin(async ({ params }) => Response.json(await ban(params.id)));',
    ])).toHaveLength(0)
  })

  it('passes handlers wrapped in a helper whose name says auth or session', () => {
    // NextAuth v5's auth(handler), Auth0's withApiAuthRequired, a local session helper
    expect(check([
      "import { auth } from '@/auth'",
      'export const POST = auth(async (req) => {',
      "  if (!req.auth) return Response.json({ error: 'Not signed in' }, { status: 401 })",
      '  return Response.json(await save(await req.json()))',
      '})',
    ])).toHaveLength(0)
    expect(check([
      "import { withApiAuthRequired } from '@auth0/nextjs-auth0'",
      'export default withApiAuthRequired(async function handler(req, res) {',
      '  res.json(await listItems())',
      '})',
    ], 'pages/api/items.ts')).toHaveLength(0)
    expect(check([
      "import { withUserSession } from '@/lib/api'",
      'export const DELETE = withUserSession(async ({ user }) => Response.json(await removeItem(user)))',
    ])).toHaveLength(0)
  })

  it('follows curried and nested wrappers', () => {
    expect(check([
      "import { withTeam } from '@/lib/auth/team'",
      "export const POST = withTeam({ role: 'owner' })(async ({ team }) => Response.json(await invite(team)))",
    ])).toHaveLength(0)
    expect(check([
      "import { withAxiom } from 'next-axiom'",
      "import { withWorkspace } from '@/lib/auth'",
      'export const POST = withAxiom(withWorkspace(async ({ req }) => Response.json(await save(req))))',
    ])).toHaveLength(0)
  })

  it('follows handlers bound to another name', () => {
    expect(check([
      "import { withWorkspace } from '@/lib/auth'",
      'export const PATCH = withWorkspace(async ({ req }) => Response.json(await update(req)))',
      'export const PUT = PATCH',
    ])).toHaveLength(0)
    expect(check([
      "import { withSession } from '@/lib/auth'",
      'const handler = withSession(async ({ req }) => Response.json(await save(req)))',
      'export { handler as GET, handler as POST }',
    ])).toHaveLength(0)
  })

  it('does not ask for auth on an OPTIONS (CORS preflight) handler', () => {
    expect(check([
      "import { withPublishableKey } from '@/lib/auth/publishable-key'",
      'export const OPTIONS = () => new Response(null, { status: 204, headers: CORS_HEADERS })',
      'export const POST = withPublishableKey(async ({ req }) => Response.json(await track(req)))',
    ])).toHaveLength(0)
  })

  it('still flags handlers whose wrapper is not an auth helper', () => {
    const wrappers = [
      ["import { withAxiom } from 'next-axiom'", 'withAxiom('],
      ["import { withErrorHandler } from '@/lib/api/errors'", 'withErrorHandler('],
      // calcom's withMiddleware runs API-key checks, but only its config in another file says so
      ["import { withMiddleware } from '~/lib/helpers/withMiddleware'", 'withMiddleware()('],
      // hands the handler a service-role client; it doesn't check that the caller is an admin
      ["import { withAdmin } from '@/lib/supabase/admin'", 'withAdmin('],
      ["import { withPostAuthor } from '@/lib/blog'", 'withPostAuthor('],
      ["import { withoutAuth } from '@/lib/auth'", 'withoutAuth('],
      ["import { withPublicAccess } from '@/lib/auth'", 'withPublicAccess('],
    ]
    for (const [importLine, call] of wrappers) {
      const findings = check([importLine, `export const POST = ${call}async (req) => Response.json(await save(req)))`])
      expect(findings, call).toHaveLength(1)
      expect(findings[0].severity, call).toBe('critical')
      expect(findings[0].line, call).toBe(2)
    }
  })

  it('flags the handler a wrapper does not cover', () => {
    const findings = check([
      "import { withWorkspace } from '@/lib/auth'",
      'export const GET = withWorkspace(async ({ workspace }) => Response.json(workspace))',
      '',
      'export async function POST(req: Request) {',
      '  return Response.json(await save(await req.json()))',
      '}',
    ])
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('critical')
    expect(findings[0].line).toBe(4)
  })

  it('flags an export const POST arrow as critical, at its line', () => {
    const findings = check([
      "import { NextResponse } from 'next/server'",
      '',
      'export const POST = async (req: Request) => {',
      '  const body = await req.json()',
      '  return NextResponse.json(await db.item.create({ data: body }))',
      '}',
    ])
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('critical')
    expect(findings[0].line).toBe(3)
  })

  it('treats PUT, PATCH and DELETE consts, typed or not, as mutations', () => {
    for (const handler of [
      'export const PUT = async () => Response.json({})',
      'export const PATCH = async function () { return Response.json({}) }',
      'export let DELETE = (req) => Response.json({})',
      'export const POST: RouteHandler = async () => Response.json({})',
      'export const DELETE = removeItem',
    ]) {
      const findings = check(['async function removeItem() { return Response.json({}) }', handler])
      expect(findings, handler).toHaveLength(1)
      expect(findings[0].severity, handler).toBe('critical')
      expect(findings[0].line, handler).toBe(2)
    }
  })

  it('reads a handler bound across lines and exported from a list', () => {
    const findings = check([
      'const execute = async (',
      '  req: Request,',
      ') => Response.json(await run(await req.json()))',
      '',
      'export {',
      '  execute as GET,',
      '  execute as POST,',
      '}',
    ])
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('critical')
    expect(findings[0].line).toBe(6)
  })

  it('keeps a const mutation at info when its code is in another file', () => {
    // the auth check may be in the imported handler, which this file can't see
    for (const lines of [
      ["import { removeItem } from '@/lib/items'", 'export const DELETE = removeItem'],
      ["import { handler } from '@/lib/items'", 'export const POST = defaultResponder(handler)'],
      ["export { POST } from '../items/route'"],
    ]) {
      const findings = check(lines)
      expect(findings, lines.join('; ')).toHaveLength(1)
      expect(findings[0].severity, lines.join('; ')).toBe('info')
    }
  })

  it('keeps a tRPC route at info: the router checks auth per procedure', () => {
    // create-t3-app's src/app/api/trpc/[trpc]/route.ts, and the same handler as a function
    const t3 = check([
      "import { fetchRequestHandler } from '@trpc/server/adapters/fetch'",
      "import { appRouter } from '~/server/api/root'",
      '',
      'const handler = (req: Request) =>',
      "  fetchRequestHandler({ endpoint: '/api/trpc', req, router: appRouter, createContext: () => ({}) })",
      '',
      'export { handler as GET, handler as POST }',
    ], 'src/app/api/trpc/[trpc]/route.ts')
    const fn = check([
      "import { fetchRequestHandler } from '@trpc/server/adapters/fetch'",
      'export async function POST(req: Request) {',
      "  return fetchRequestHandler({ endpoint: '/api/trpc', req, router: appRouter, createContext: () => ({}) })",
      '}',
    ], 'app/api/trpc/[trpc]/route.ts')
    for (const findings of [t3, fn]) {
      expect(findings).toHaveLength(1)
      expect(findings[0].severity).toBe('info')
    }
  })

  it('keeps const GET handlers at info, at their line', () => {
    const findings = check(["import { db } from '@/lib/db'", 'export const GET = async () => Response.json(await db.item.findMany())'])
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('info')
    expect(findings[0].line).toBe(2)
  })

  it('keeps const mutations at info when middleware auth is detected', () => {
    const findings = check(['export const POST = async () => Response.json({})'], 'app/api/items/route.ts', makeProject({ hasAuthMiddleware: true }))
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('info')
  })

  it("reports a Pages Router handler at its default export's line", () => {
    const findings = check([
      "import type { NextApiRequest, NextApiResponse } from 'next'",
      '',
      'export default async function handler(req: NextApiRequest, res: NextApiResponse) {',
      '  res.json(await listItems())',
      '}',
    ], 'pages/api/items.ts')
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('info')
    expect(findings[0].line).toBe(3)
  })
})

// Middleware whose config.matcher leaves out /api doesn't run on API routes, so it can't
// vouch for them
describe('auth-checks when the auth middleware matcher excludes /api', () => {
  const project = makeProject({ hasAuthMiddleware: true, authMiddlewareExcludesApi: true })
  const POST = 'export async function POST() {\n  return Response.json({ ok: true })\n}'
  const check = (relativePath: string, code = POST) => authChecksRule.check(makeFile(code, { relativePath }), project)

  it('rates API routes as it would with no middleware', () => {
    for (const path of ['app/api/items/route.ts', 'src/app/api/items/route.ts', 'app/(admin)/api/items/route.ts', 'app/api/(v1)/items/route.ts']) {
      const findings = check(path)
      expect(findings, path).toHaveLength(1)
      expect(findings[0].severity, path).toBe('critical')
      expect(findings[0].message, path).toBe('API route has no authentication check (middleware auth detected, but its matcher excludes /api)')
    }
    const get = check('app/api/items/route.ts', 'export async function GET() {\n  return Response.json([])\n}')
    expect(get).toHaveLength(1)
    expect(get[0].severity).toBe('info')
    const pages = check('pages/api/items.ts', 'export default function handler(req, res) {\n  res.json({ ok: true })\n}')
    expect(pages).toHaveLength(1)
    expect(pages[0].message).toContain('its matcher excludes /api')
  })

  it('still downgrades route handlers the middleware may run on', () => {
    // served at /dashboard/export and /en/api/items, which a matcher excluding /api reaches,
    // and at /api itself, which dub's /((?!api/|_next/).*) still matches
    for (const path of ['app/dashboard/export/route.ts', 'app/[locale]/api/items/route.ts', 'app/api/route.ts', 'pages/api/index.ts']) {
      const findings = check(path)
      expect(findings, path).toHaveLength(1)
      expect(findings[0].severity, path).toBe('info')
      expect(findings[0].message, path).toContain('middleware auth detected — verify coverage')
    }
  })

  // Through the scanner: Auth.js's docs leave /api out of the middleware with this matcher
  it("reads the matcher from the project's middleware or proxy", async () => {
    const route = { 'app/api/items/route.ts': `${POST}\n` }
    const middleware = "import NextAuth from 'next-auth'\nimport authConfig from './auth.config'\n\nexport const { auth: middleware } = NextAuth(authConfig)\n"
    const proxy = "export { auth as proxy } from '@/auth'\n"
    const config = "\nexport const config = {\n  matcher: ['/((?!api|_next/static|_next/image|favicon.ico).*)'],\n}\n"
    const severities = async (files: Record<string, string>) =>
      (await scanFiles(files)).findings.filter(f => f.ruleId === 'auth-checks').map(f => f.severity)

    expect(await severities(route)).toEqual(['critical'])
    expect(await severities({ ...route, 'middleware.ts': middleware })).toEqual(['info'])
    expect(await severities({ ...route, 'middleware.ts': middleware + config })).toEqual(['critical'])
    // Next.js 16's proxy.ts
    expect(await severities({ ...route, 'proxy.ts': proxy })).toEqual(['info'])
    expect(await severities({ ...route, 'proxy.ts': proxy + config })).toEqual(['critical'])
  })

  const severities = (code: string, relativePath = 'app/api/notes/route.ts') =>
    authChecksRule.check(makeFile(code, { relativePath }), makeProject()).map(f => f.severity)

  // What the README of an auth library, or a project's own lib/auth, calls it
  it.each([
    'await currentUser()', 'await requireUser()', 'await requireAdmin()', 'await verifySession(req)', 'await getCurrentUser(req)',
    'await getUser()', 'await validateRequest()', 'await checkAuth(req)', 'assertAuthenticated(req)', "await requireRole('admin')",
    "await getCurrentUser(req.headers.get('cookie'))", 'await lib.getSessionUser(await cookies())',
    "req.headers.get('x-cron-secret') === process.env.CRON_SECRET", "req.nextUrl.searchParams.get('secret') === expected",
    "isValidApiKey(req.headers.get('x-api-key'))", 'await user.comparePassword(password)', 'await bcrypt.compare(password, user.password)',
  ])('passes a handler that calls %s', (guard) => {
    expect(severities(`export async function DELETE(req) {\n  const who = ${guard}\n  if (!who) return deny()\n  await db.note.delete({ where: { id: 1 } })\n}`)).toEqual([])
  })

  // Asks for something, and the code doesn't show it's checked: worth a look, not a failed build
  it.each([
    "req.headers.get('x-cron-secret')", "req.nextUrl.searchParams.get('token')", 'await validateRequest(req)', 'await checkAccess(projectId)',
  ])('lowers a handler that only calls %s', (guard) => {
    expect(severities(`export async function DELETE(req) {\n  const who = ${guard}\n  if (!who) return deny()\n  await db.note.delete({ where: { id: 1 } })\n}`)).toEqual(['warning'])
  })

  it('takes a 401 for a check it cannot read', () => {
    expect(severities("export async function DELETE(req) {\n  const who = await whoami(req)\n  if (!who) return new Response(null, { status: 401 })\n  await db.note.delete({ where: { id: 1 } })\n}")).toEqual(['warning'])
  })

  // Each was taken for a login check, and none is one
  it.each([
    ['hashing a new password', 'app/api/users/[id]/route.ts', "export async function PATCH(req, { params }) { const { password } = await req.json(); await db.user.update({ where: { id: params.id }, data: { password: await bcrypt.hash(password, 10) } }) }"],
    ['an admin made by anyone', 'app/api/admin/users/route.ts', "export async function POST(req) { const { password } = await req.json(); await db.user.create({ data: { password: await hash(password, 10) } }) }"],
    ["a workout's session", 'app/api/workout-sessions/[id]/route.ts', 'export async function DELETE(req) { await db.workout.delete({ where: { id: 1 } }) }'],
    ["a chat's session", 'app/api/chat/sessions/[id]/route.ts', 'export async function DELETE(req) { await db.chat.delete({ where: { id: 1 } }) }'],
    ['what was sent, by a name about users', 'app/api/members/route.ts', 'export async function POST(req) { const data = validateUser(await req.json()); await db.user.create({ data }) }'],
    ['a role out of the body', 'app/api/members/route.ts', 'export async function POST(req) { const { role } = await req.json(); validateRole(role); await db.user.create({ data: { role } }) }'],
    ['someone else, by an ID', 'app/api/users/[id]/route.ts', 'export async function DELETE(req, context) { const user = await getUser(context.params.id); await db.user.delete({ where: { id: user.id } }) }'],
    ['a token that is an ID', 'app/api/nft/route.ts', "export async function DELETE(req) { const id = req.nextUrl.searchParams.get('tokenId'); await db.nft.delete({ where: { id } }) }"],
    ['how long a password is', 'app/api/users/[id]/route.ts', 'export async function PUT(req) { const { password } = await req.json(); validatePassword(password); await db.user.update({ data: { password } }) }'],
    ['sending a newsletter out', 'app/api/newsletter/send/route.ts', 'export async function POST(req) { await mailer.send(await req.json()) }'],
    ['deleting feedback', 'app/api/feedback/[id]/route.ts', 'export async function DELETE(req) { await db.feedback.delete({ where: { id: 1 } }) }'],
  ])('is not cleared by %s', (_, path, code) => {
    expect(severities(code, path)).toEqual(['critical'])
  })

  it('lowers a sign-up, which can ask no one', () => {
    expect(severities('export async function POST(req) { const { password } = await req.json(); await db.user.create({ data: { password: await bcrypt.hash(password, 10) } }) }', 'app/api/users/route.ts')).toEqual(['info'])
  })

  it('follows a handler into the functions of its file', () => {
    expect(severities('function allowed(req) { return requireUser(req) }\nexport const POST = async (req) => { if (await allowed(req)) await save() }')).toEqual([])
  })

  // The same words, about something else
  it.each([
    'await getUser(id)', 'await getUser({ id })', 'await validateUser(body)', 'validateRequest(schema, body)', 'checkUserInput(body)',
    'await createSession(user)', 'await findUserByEmail(email)', "req.headers.get('x-request-id')", "searchParams.get('page')",
  ])('still flags a handler that only calls %s', (call) => {
    expect(severities(`export async function DELETE(req) {\n  const x = ${call}\n  await db.note.delete({ where: { id: 1 } })\n}`)).toEqual(['critical'])
  })

  it("doesn't let one handler's check cover another", () => {
    const code = 'export async function GET(req) { return list(await requireUser(req)) }\nexport async function DELETE(req) { await db.note.delete({ where: { id: 1 } }) }'
    expect(severities(code)).toEqual(['critical'])
  })

  it('rates a public form as info', () => {
    const code = 'export async function POST(req) { await send(await req.json()) }'
    expect(severities(code, 'app/api/contact/route.ts')).toEqual(['info'])
    expect(severities(code, 'app/api/contracts/route.ts')).toEqual(['critical'])
  })

  // Each of these used to clear the route
  it.each([
    ['a comment that says to add one', '// TODO: add auth() before launch\nexport async function DELETE(req) { await db.user.delete({ where: { id: 1 } }) }'],
    ['a check in the handler next to it', 'export async function GET(req) { const s = await auth(); return list(s) }\nexport async function DELETE(req) { await db.user.delete({ where: { id: 1 } }) }'],
  ])("isn't cleared by %s", (_, code) => {
    expect(severities(code)).toEqual(['critical'])
  })

  it('takes a check at the top of the file, or in a function it does not follow, for every handler', () => {
    expect(severities('const client = createRouteHandlerClient({ cookies })\nexport async function POST(req) { await client.from("t").insert(await req.json()) }')).toEqual([])
  })

  it('exempts a route by a word of its URL, not by letters in it or by the folder it is in', () => {
    const code = 'export async function DELETE(req) { await db.t.delete({ where: { id: 1 } }) }'
    for (const path of ['app/api/shipping/route.ts', 'app/api/authors/route.ts', 'app/api/republication/route.ts', 'app/api/stripe/refund/route.ts', 'health-app/app/api/notes/route.ts']) {
      expect(severities(code, path), path).toEqual(['critical'])
    }
    for (const path of ['app/api/ping/route.ts', 'app/api/auth/route.ts', 'app/(public)/api/x/route.ts', 'app/api/stripe/checkout/route.ts', 'app/api/webhooks/x/route.ts', 'pages/api/sign-up.ts']) {
      expect(severities(code, path), path).toEqual([])
    }
  })

  describe('in an Express, Hono, Fastify or Koa app', () => {
    const express = "import express from 'express'\nconst app = express()\n"
    const server = (code: string, project = makeProject(), relativePath = 'src/server.ts') =>
      authChecksRule.check(makeFile(code, { relativePath }), project).map(f => [f.line, f.severity])
    const WRITE = 'async (req, res) => { await db.users.delete(req.params.id); res.json({ ok: true }) }'

    it.each([
      ['Express', express + `app.delete('/users/:id', ${WRITE})`, 3],
      ['a CommonJS router', `const express = require('express')\nconst router = express.Router()\nrouter.delete('/:id', ${WRITE})`, 3],
      ['router.route()', express + `app.route('/users/:id')\n  .get(list)\n  .delete(${WRITE})`, 5],
      ['a wrapped handler', express + `app.delete('/users/:id', asyncHandler(${WRITE}))`, 3],
      ['a handler with a name', express + `const remove = ${WRITE}\napp.delete('/users/:id', remove)`, 4],
      ['Hono, chained', "import { Hono } from 'hono'\nexport default new Hono()\n  .get('/a', (c) => c.text('a'))\n  .post('/notes', async (c) => { await db.notes.insert(await c.req.json()) })", 4],
      ['Fastify', "import Fastify from 'fastify'\nconst fastify = Fastify()\nfastify.post('/notes', { schema }, async (request) => { await db.notes.insert(request.body) })", 3],
      ['Fastify.route()', "import Fastify from 'fastify'\nconst fastify = Fastify()\nfastify.route({ method: 'POST', url: '/notes', handler: async (request) => { await db.notes.insert(request.body) } })", 3],
      ['a function that is handed the app', "import type { Express } from 'express'\nexport function routes(app: Express) {\n  app.post('/notes', async (req, res) => { await db.notes.insert(req.body) })\n}", 3],
      ['a check that comes after it', express + `app.delete('/users/:id', ${WRITE})\napp.use(requireAuth)`, 3],
      ['a check on another path', express + `app.use('/admin', requireAuth)\napp.delete('/users/:id', ${WRITE})`, 4],
      ['a session store, which checks nothing', express + `app.use(session({ secret }))\napp.use(authLimiter)\napp.delete('/users/:id', ${WRITE})`, 5],
    ])('flags an open route: %s', (_, code, line) => {
      expect(server(code)).toEqual([[line, code.includes('session({') ? 'info' : 'critical']])
    })

    it.each([
      ['in front of the route', express + `app.delete('/users/:id', requireAuth, ${WRITE})`],
      ['by a name without auth in it', express + `app.delete('/users/:id', isAdmin, ${WRITE})`],
      ['passport', express + `app.delete('/users/:id', passport.authenticate('jwt'), ${WRITE})`],
      ['in a list', express + `app.delete('/users/:id', [limit, verifyToken], ${WRITE})`],
      ['before the routes', express + `app.use(requireAuth)\napp.delete('/users/:id', ${WRITE})`],
      ['before a path', express + `app.use('/users', checkJwt)\napp.delete('/users/:id', ${WRITE})`],
      ['in a middleware written in the file', express + `app.use((req, res, next) => { if (!req.headers.authorization) return res.sendStatus(401); next() })\napp.delete('/users/:id', ${WRITE})`],
      ['in the handler', express + "app.delete('/me', async (req, res) => { await db.users.delete(req.user.id) })"],
      ["in Hono's middleware", "import { Hono } from 'hono'\nconst app = new Hono().use('*', bearerAuth({ token }))\napp.post('/users', async (c) => { await db.users.insert(await c.req.json()) })"],
      ["in Fastify's hook", "import Fastify from 'fastify'\nconst app = Fastify()\napp.addHook('preHandler', verifyJwt)\napp.post('/users', async (request) => { await db.users.insert(request.body) })"],
      ["in Fastify's options", "import Fastify from 'fastify'\nconst app = Fastify()\napp.post('/users', { preHandler: [app.authenticate] }, async (request) => { await db.users.insert(request.body) })"],
    ])('passes one with a check %s', (_, code) => {
      expect(server(code)).toEqual([])
    })

    it.each([
      ['a login', "app.post('/login', async (req, res) => { await db.sessions.create(req.body) })"],
      ['a read', "app.get('/users', async (req, res) => { res.json(await db.users.all()) })"],
    ])('leaves %s', (_, code) => {
      expect(server(express + code)).toEqual([])
    })

    it('leaves an API client, and an app of something else', () => {
      expect(server("import axios from 'axios'\nconst api = axios.create()\napi.post('/users', data)\nexport const save = async () => { await api.delete('/users/1', opts) }")).toEqual([])
      expect(server(`const app = express()\napp.delete('/users/:id', ${WRITE})`)).toEqual([])
      expect(server(express + `app.delete('/users/:id', ${WRITE})`, makeProject(), 'test/server.ts')).toEqual([])
    })

    it('rates what only computes as a warning, and what may be checked out of sight as info', () => {
      expect(server(express + "app.post('/add', (req, res) => { res.json({ sum: req.body.a + req.body.b }) })")).toEqual([[3, 'warning']])
      expect(server(express + "app.post('/users', users.create)")).toEqual([[3, 'info']])
      expect(server(express + "app.post('/users', async (req, res) => { await db.users.create({ password: await bcrypt.hash(req.body.password, 10) }) })")).toEqual([[3, 'warning']])
      expect(server(express + "app.post('/admin/users', async (req, res) => { await db.users.create(req.body) })")).toEqual([[3, 'critical']])
      expect(server(express + "app.post('/contact', async (req, res) => { await mailer.send(req.body) })")).toEqual([[3, 'info']])
      expect(server(express + `app.delete('/users/:id', ${WRITE})`, makeProject(), 'examples/basic/server.ts')).toEqual([[3, 'info']])
      expect(server(express + `app.delete('/users/:id', ${WRITE})\napp.listen(3000, '127.0.0.1')`)).toEqual([[3, 'info']])
    })

    it('counts the open routes of a file once', () => {
      const [finding] = authChecksRule.check(makeFile(express + `app.delete('/a', ${WRITE})\napp.delete('/b', ${WRITE})\napp.delete('/c', ${WRITE})`, { relativePath: 'src/server.ts' }), makeProject())
      expect(finding.message).toBe('DELETE /a has no authentication check, nor do 2 others in this file')
    })

    it('sees a check that another file puts in front of a router', async () => {
      const auth = async (files: Record<string, string>) => (await scanFiles({ 'package.json': '{ "dependencies": { "express": "5.0.0" } }', ...files })).findings.filter(f => f.ruleId === 'auth-checks').map(f => `${f.file} ${f.severity}`)
      const router = `const router = require('express').Router()\nrouter.delete('/:id', ${WRITE})\nmodule.exports = router`
      expect(await auth({ 'routes/users.js': router, 'app.js': "const app = require('express')()\napp.use('/users', require('./routes/users'))" })).toEqual(['routes/users.js critical'])
      expect(await auth({ 'routes/users.js': router, 'app.js': "const app = require('express')()\napp.use('/users', requireAuth, require('./routes/users'))" })).toEqual([])
    })
  })
})
