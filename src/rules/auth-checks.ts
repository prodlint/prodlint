import type { Rule, Finding, FileContext, ProjectContext, Severity } from '../types.js'
import type { Node, Program } from '@babel/types'
import { blankNodes, unwrapExpression } from '../utils/ast.js'
import { AUTH_PATTERNS, callerChecks, isAuthHelper } from '../utils/auth-calls.js'
import { mayServe, readServerRoutes } from '../utils/server-routes.js'
import type { ServerRoute } from '../utils/server-routes.js'
import { blankOut, isApiRoute, isCommentLine, isScriptFile, isTestFile, nameWords, saysAuth } from '../utils/patterns.js'

// Routes that typically don't need auth, by a word in their path: api/auth, webhooks/stripe,
// health, (public). A whole word, so "ping" isn't in api/shipping
const EXEMPT_WORD = /^(?:login|logout|signin|signout|signup|register|registration|callback|webhooks?|health|healthz|healthcheck|ping|cron|inngest|public|csp)$/i
const EXEMPT_WORDS = /\b(?:sign (?:in|out|up)|log (?:in|out)|csp report|forgot password|reset password|verify email)\b/
// Stripe calls its webhook, and checkout often comes before an account. Not what moves money back
// or shows an account's billing
const STRIPE_ACCOUNT = /^(?:refunds?|cancel|portal|payouts?|transfers?|subscriptions?|customers?|invoices?)$/i

function isExempt(path: string): boolean {
  const words = nameWords(path)
  if (words.some(word => EXEMPT_WORD.test(word)) || EXEMPT_WORDS.test(words.join(' ').toLowerCase())) return true
  if (path.split('/').some(part => saysAuth(part))) return true
  return words.some(word => /^stripe$/i.test(word)) && !words.some(word => STRIPE_ACCOUNT.test(word))
}

/** The part of a Next.js route's file path that's its URL: apps/ping/app/(public)/api/x/route.ts → (public)/api/x */
function urlOf(relativePath: string): string {
  const segments = relativePath.split('/')
  const at = Math.max(segments.lastIndexOf('app'), segments.lastIndexOf('pages'))
  return segments.slice(at + 1).join('/').replace(/(?:^|\/)route\.\w+$|\.\w+$/, '')
}

// A form that's open to the public, by a word in the route's path
const PUBLIC_FORM = /^(?:contact|newsletter|waitlist|feedback|subscribe|unsubscribe)$/i
const isPublicForm = (path: string) => nameWords(path).some(word => PUBLIC_FORM.test(word))

// Changes something, or sends or runs it. A POST that does none of this may only compute. Not
// res.send(), which answers
const HAS_EFFECT = /(?<!\b(?:res|response|reply))\.(?:create|insert|update|upsert|delete|remove|save|destroy|put|patch|post|send|query|execute|run|exec|write|unlink|charge|cancel|refund)\w*\s*\(|(?<![\w$.])(?:fetch|insert|update|delete|create|remove|save|send|write|unlink|rm|spawn|exec)\w*\s*\(/i
// Only this machine can reach it
const LOCAL_ONLY = /\.listen\s*\([^)]*['"`](?:127\.0\.0\.1|localhost|::1)['"`]|\bhost(?:name)?\s*:\s*['"`](?:127\.0\.0\.1|localhost|::1)['"`]/

// HTTP methods that indicate mutations (higher risk without auth)
const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

// Route handler exports that need auth. OPTIONS is left out: it answers CORS preflight,
// which browsers send without credentials.
const HANDLER_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'])

// A tRPC route passes every request to the router, which checks auth per procedure
const TRPC_ROUTE = /['"]@trpc\/server\/adapters\//

// Whether a route file is served under /api/: pages/api/**, or app/api/** once route groups
// like (admin) are dropped. app/[locale]/api/** is served at /en/api/**, and app/api/route.ts
// at /api itself, which dub's /((?!api/|_next/).*) still matches.
function servedUnderApi(relativePath: string): boolean {
  const pages = /(?:^|\/)pages\/api\/(.+)$/.exec(relativePath)
  if (pages) return !/^index\.\w+$/.test(pages[1])
  const segments = relativePath.split('/')
  const app = segments.indexOf('app')
  if (app === -1) return false
  const url = segments.slice(app + 1, -1).filter(s => !/^\(.*\)$/.test(s) && !s.startsWith('@'))
  return url[0] === 'api' && url.length > 1
}

interface Handler {
  method: string // GET … DELETE, 'default' for a Pages Router handler, '*' for export *
  line: number
  authed: boolean // wrapped in an auth helper
  local: boolean // its code is in this file, so a missing check is visible here
}

type Verdict = Pick<Handler, 'authed' | 'local'>
const AUTHED: Verdict = { authed: true, local: true }
const LOCAL: Verdict = { authed: false, local: true }
const ELSEWHERE: Verdict = { authed: false, local: false }

function handlersFromAst(program: Program, asks: (code: Node) => boolean): Handler[] {
  const imports = new Map<string, string>()
  const bindings = new Map<string, Node>()
  for (const st of program.body) {
    if (st.type === 'ImportDeclaration') {
      for (const s of st.specifiers) imports.set(s.local.name, st.source.value)
      continue
    }
    const decl = st.type === 'ExportNamedDeclaration' || st.type === 'ExportDefaultDeclaration' ? st.declaration : st
    if (decl?.type === 'FunctionDeclaration' && decl.id) bindings.set(decl.id.name, decl)
    if (decl?.type === 'VariableDeclaration') {
      for (const d of decl.declarations) {
        if (d.id.type === 'Identifier' && d.init) bindings.set(d.id.name, d.init)
      }
    }
  }

  // The helper a call runs: auth(h) → auth, withMiddleware()(h) → withMiddleware, lib.withSession(h) → withSession
  const helperOf = (callee: Node): { name: string; source?: string } | null => {
    if (callee.type === 'CallExpression') return helperOf(callee.callee)
    if (callee.type === 'Identifier') return { name: callee.name, source: imports.get(callee.name) }
    if (callee.type === 'MemberExpression' && callee.property.type === 'Identifier') {
      let root: Node = callee.object
      while (root.type === 'MemberExpression') root = root.object
      return { name: callee.property.name, source: root.type === 'Identifier' ? imports.get(root.name) : undefined }
    }
    return null
  }

  const classify = (node: Node, seen: Set<string>): Verdict => {
    node = unwrapExpression(node)
    switch (node.type) {
      case 'FunctionDeclaration':
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        return asks(node) ? AUTHED : LOCAL
      case 'Identifier': {
        // export const PUT = PATCH, export { handler as GET }; an imported handler's code is elsewhere
        const bound = bindings.get(node.name)
        if (!bound || seen.has(node.name)) return ELSEWHERE
        return classify(bound, new Set(seen).add(node.name))
      }
      case 'CallExpression': {
        const helper = helperOf(node.callee)
        if (helper && isAuthHelper(helper.name, helper.source)) return AUTHED
        // Nested wrappers and the wrapped handler: withAxiom(withWorkspace(h)), defaultResponder(handler)
        let local = false
        for (const arg of node.callee.type === 'CallExpression' ? [node.callee, ...node.arguments] : node.arguments) {
          const verdict = classify(arg, seen)
          if (verdict.authed) return verdict
          local ||= verdict.local
        }
        return { authed: false, local }
      }
    }
    return ELSEWHERE
  }

  const handlers: Handler[] = []
  const add = (method: string, at: Node, verdict: Verdict) => {
    handlers.push({ method, line: at.loc?.start.line ?? 1, ...verdict })
  }
  for (const st of program.body) {
    if (st.type === 'ExportNamedDeclaration') {
      const decl = st.declaration
      if (decl?.type === 'FunctionDeclaration') {
        if (decl.id && HANDLER_METHODS.has(decl.id.name)) add(decl.id.name, st, classify(decl, new Set()))
      } else if (decl?.type === 'VariableDeclaration') {
        for (const d of decl.declarations) {
          if (d.id.type === 'Identifier' && HANDLER_METHODS.has(d.id.name)) {
            add(d.id.name, d, d.init ? classify(d.init, new Set()) : ELSEWHERE)
          } else if (d.id.type === 'ObjectPattern') {
            // export const { GET, POST } = handlers: built by a library, out of sight
            for (const p of d.id.properties) {
              if (p.type === 'ObjectProperty' && p.value.type === 'Identifier' && HANDLER_METHODS.has(p.value.name)) {
                add(p.value.name, d, ELSEWHERE)
              }
            }
          }
        }
      } else if (!decl) {
        for (const s of st.specifiers) {
          if (s.type !== 'ExportSpecifier') continue
          const name = s.exported.type === 'Identifier' ? s.exported.name : s.exported.value
          if (name === 'default' || HANDLER_METHODS.has(name)) add(name, s, st.source ? ELSEWHERE : classify(s.local, new Set()))
        }
      }
    } else if (st.type === 'ExportDefaultDeclaration') {
      add('default', st, classify(st.declaration, new Set()))
    } else if (st.type === 'ExportAllDeclaration') {
      add('*', st, ELSEWHERE)
    }
  }
  return handlers
}

// Regex fallback for files Babel can't parse: the same handler forms, read from the
// export line and the few code lines after it
const METHOD = '(GET|HEAD|POST|PUT|PATCH|DELETE)'
const EXPORT_FUNCTION = new RegExp(`^\\s*export\\s+(?:async\\s+)?function\\s*\\*?\\s*${METHOD}(?![\\w$])`)
const EXPORT_CONST = new RegExp(`^\\s*export\\s+(?:const|let|var)\\s+${METHOD}(?![\\w$])\\s*(?::[^=]*)?=(?![=>])(.*)$`)
const EXPORT_DESTRUCTURED = /^\s*export\s+(?:const|let|var)\s*\{([^}]*)\}\s*=/
const EXPORT_DEFAULT = /^\s*export\s+default\s+(.*)$/
const EXPORT_ALL = /^\s*export\s*\*\s*from\b/
const EXPORT_LIST = /\bexport\s*\{([^}]*)\}(\s*from\b)?/g
const IMPORT = /\bimport\s+(?!type\b)([\w$*{}\s,]+?)\s+from\s*['"]([^'"]+)['"]/g
const INLINE_FUNCTION = /^(?:async\b|function\b|\([^)]*\)\s*(?::[^=]+)?=>|[\w$]+\s*=>)/
const CALL = /^([A-Za-z_$][\w$]*)(?:\s*\.\s*([A-Za-z_$][\w$]*))*\s*(?:<[^>()]*>)?\s*\(/
const IDENTIFIER = /^([A-Za-z_$][\w$]*)\s*(?:[,);\n]|$)/

function handlersFromText(file: FileContext): Handler[] {
  const imports = new Map<string, string>()
  for (const m of file.content.matchAll(IMPORT)) {
    for (const part of m[1].replace(/[{}]/g, ',').split(',')) {
      const spec = /^\s*(?:type\s+)?(?:\*\s+as\s+)?([\w$]+)(?:\s+as\s+([\w$]+))?\s*$/.exec(part)
      if (spec) imports.set(spec[2] ?? spec[1], m[2])
    }
  }
  const code = (i: number) => !isCommentLine(file.lines, i, file.commentMap)
  // A value that starts on line i: enough of it to see the callee chain and the first argument
  const value = (i: number, head: string) =>
    [head, ...file.lines.slice(i + 1, i + 5).filter((_, k) => code(i + 1 + k))].join('\n')

  const resolve = (name: string, seen: Set<string>): Verdict => {
    const id = name.replace(/\$/g, '\\$')
    const fn = new RegExp(`^\\s*(?:export\\s+)?(?:default\\s+)?(?:async\\s+)?function\\s*\\*?\\s*${id}(?![\\w$])`)
    const variable = new RegExp(`^\\s*(?:export\\s+)?(?:const|let|var)\\s+${id}(?![\\w$])\\s*(?::[^=]*)?=(?![=>])(.*)$`)
    for (let i = 0; i < file.lines.length; i++) {
      if (!code(i)) continue
      if (fn.test(file.lines[i])) return LOCAL
      const m = variable.exec(file.lines[i])
      if (m) return classify(value(i, m[1]), seen)
    }
    return ELSEWHERE
  }

  // `text` starts at the handler's value: async (req) => …, withWorkspace(…), handler
  const classify = (text: string, seen: Set<string>): Verdict => {
    const t = text.trim().replace(/^await\s+/, '')
    if (INLINE_FUNCTION.test(t)) return LOCAL
    const call = CALL.exec(t)
    if (call) {
      if (isAuthHelper(call[2] ?? call[1], imports.get(call[1]))) return AUTHED
      // Read the first argument; a curried call's second argument list: withMiddleware()(handler)
      let args = t.slice(call[0].length)
      const curried = /^[^()]*\)\s*\(/.exec(args)
      if (curried) args = args.slice(curried[0].length)
      return classify(args, seen)
    }
    const id = IDENTIFIER.exec(t)
    if (id && !seen.has(id[1])) return resolve(id[1], new Set(seen).add(id[1]))
    return ELSEWHERE
  }

  const handlers: Handler[] = []
  for (let i = 0; i < file.lines.length; i++) {
    if (!code(i)) continue
    const line = file.lines[i]
    let m: RegExpExecArray | null
    if ((m = EXPORT_FUNCTION.exec(line))) {
      handlers.push({ method: m[1], line: i + 1, ...LOCAL })
    } else if ((m = EXPORT_CONST.exec(line))) {
      handlers.push({ method: m[1], line: i + 1, ...classify(value(i, m[2]), new Set()) })
    } else if ((m = EXPORT_DESTRUCTURED.exec(line))) {
      for (const part of m[1].split(',')) {
        const name = part.split(':').pop()?.trim() ?? ''
        if (HANDLER_METHODS.has(name)) handlers.push({ method: name, line: i + 1, ...ELSEWHERE })
      }
    } else if ((m = EXPORT_DEFAULT.exec(line))) {
      handlers.push({ method: 'default', line: i + 1, ...classify(value(i, m[1]), new Set()) })
    } else if (EXPORT_ALL.test(line)) {
      handlers.push({ method: '*', line: i + 1, ...ELSEWHERE })
    }
  }
  const lineAt = (offset: number) => file.content.slice(0, offset).split('\n').length
  for (const m of file.content.matchAll(EXPORT_LIST)) {
    if (!code(lineAt(m.index) - 1)) continue
    let offset = m.index + m[0].indexOf('{') + 1
    for (const part of m[1].split(',')) {
      const spec = /^\s*(?:type\s+)?([\w$]+)(?:\s+as\s+([\w$]+))?\s*$/.exec(part)
      const name = spec ? spec[2] ?? spec[1] : ''
      if (spec && (name === 'default' || HANDLER_METHODS.has(name))) {
        const line = lineAt(offset + part.length - part.trimStart().length)
        handlers.push({ method: name, line, ...(m[2] ? ELSEWHERE : classify(spec[1], new Set())) })
      }
      offset += part.length + 1
    }
  }
  return handlers.sort((a, b) => a.line - b.line)
}

/** The code of a route file that's in none of its handlers, comments left out */
function codeAround(file: FileContext, program: Program): string {
  const handlers = program.body.filter(st => st.type === 'ExportDefaultDeclaration' || (st.type === 'ExportNamedDeclaration' && st.declaration && (
    (st.declaration.type === 'FunctionDeclaration' && HANDLER_METHODS.has(st.declaration.id?.name ?? '')) ||
    (st.declaration.type === 'VariableDeclaration' && st.declaration.declarations.some(d => d.id.type === 'Identifier' && HANDLER_METHODS.has(d.id.name))))))
  const imports = program.body.filter(st => st.type === 'ImportDeclaration')
  return blankNodes(file.content, [...(file.ast?.comments ?? []), ...handlers, ...imports])
}

/**
 * An Express, Hono, Fastify or Koa app's routes, in whatever file they are. One that changes
 * something with no check in front of it or in its code is critical. It's info where the check may
 * be out of sight: the handler is in another file, or another file puts one in front of its routers
 */
function checkServer(file: FileContext, project: ProjectContext): Finding[] {
  if (!file.ast || isTestFile(file.relativePath) || isScriptFile(file.relativePath) || !mayServe(file.content)) return []
  let open: { route: ServerRoute; severity: Severity }[]
  try {
    const asks = callerChecks(file, file.ast.program)
    const source = blankNodes(file.content, file.ast.comments ?? [])
    const { routes } = readServerRoutes(file.ast.program, asks, project.servesRoutes === true)
    const localOnly = LOCAL_ONLY.test(source)
    open = routes
      .filter(route => (MUTATION_METHODS.has(route.method) || route.method === 'ALL') && route.guard !== 'checks')
      // The file's name is part of what a router is mounted under: routes/auth.ts
      .filter(route => !isExempt(route.path) && !isExempt(file.relativePath.split('/').pop()!.replace(/\.\w+$/, '')))
      .filter(route => !(route.handler && asks(route.handler)))
      .map((route) => {
        const outOfSight = !route.handler || route.guard === 'attaches' || project.guardsRouters === true || localOnly || isPublicForm(route.path)
        const code = route.handler ? source.slice(route.handler.start ?? 0, route.handler.end ?? 0) : ''
        return { route, severity: outOfSight ? 'info' : HAS_EFFECT.test(code) ? 'critical' : 'warning' }
      })
  } catch {
    return [] // Nested too deep to walk
  }
  const worst = open.find(o => o.severity === 'critical') ?? open.find(o => o.severity === 'warning') ?? open[0]
  if (!worst) return []
  const { route, severity } = worst
  const others = open.filter(o => o.severity === severity).length - 1
  return [{
    ruleId: 'auth-checks',
    file: file.relativePath,
    line: route.line,
    column: 1,
    message: `${route.method} ${route.path || '/'} has no authentication check${others > 0 ? `, nor ${others === 1 ? 'does 1 other route' : `do ${others} others`} in this file` : ''}`,
    severity,
    category: 'security',
    fix: "Put a check in front of the route, app.post('/users', requireUser, handler), or of every route after it, app.use('/api', requireUser)",
  }]
}

export const authChecksRule: Rule = {
  id: 'auth-checks',
  name: 'Missing Auth Checks',
  description: 'Detects API routes that lack authentication checks',
  category: 'security',
  severity: 'warning',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx'],

  check(file: FileContext, project: ProjectContext): Finding[] {
    if (!isApiRoute(file.relativePath)) return checkServer(file, project)

    // Check if route is exempt
    if (isExempt(urlOf(file.relativePath))) return []

    // Handlers wrapped in an auth helper, or that ask who's calling, are covered; the rest are exposed
    let handlers: Handler[]
    if (file.ast) {
      const { program } = file.ast
      handlers = handlersFromAst(program, callerChecks(file, program))
      // A check in the file outside its handlers may be theirs, in a way that isn't followed
      if (AUTH_PATTERNS.some(p => p.test(codeAround(file, program)))) return []
    } else {
      if (AUTH_PATTERNS.some(p => p.test(blankOut(file.content, false)))) return []
      handlers = handlersFromText(file)
    }
    const exposed = handlers.filter(h => !h.authed)
    if (handlers.length > 0 && exposed.length === 0) return []

    // Middleware auth covers the route, unless its matcher keeps it off /api
    const middlewareSkipsRoute = project.hasAuthMiddleware && project.authMiddlewareExcludesApi === true && servedUnderApi(file.relativePath)
    const middlewareAuth = project.hasAuthMiddleware && !middlewareSkipsRoute
    const publicForm = isPublicForm(urlOf(file.relativePath))

    // Determine severity based on context
    let severity: 'critical' | 'warning' | 'info'
    if (middlewareAuth) {
      // Middleware handles auth — just an informational note
      severity = 'info'
    } else if (publicForm) {
      // A contact form's route is meant for everyone
      severity = 'info'
    } else if (exposed.some(h => h.local && MUTATION_METHODS.has(h.method)) && !TRPC_ROUTE.test(file.content)) {
      // Mutation route without any auth middleware — high confidence risk
      severity = 'critical'
    } else {
      // Read-only GET routes without auth are common (public APIs), and a handler
      // whose code is in another file (an import, a tRPC router) may check auth there
      severity = 'info'
    }

    // Report at the first exposed handler
    const handlerLine = exposed[0]?.line ?? 1

    const message = middlewareAuth
      ? 'API route has no inline auth check (middleware auth detected — verify coverage)'
      : middlewareSkipsRoute
        ? 'API route has no authentication check (middleware auth detected, but its matcher excludes /api)'
        : 'API route has no authentication check'

    return [{
      ruleId: 'auth-checks',
      file: file.relativePath,
      line: handlerLine,
      column: 1,
      message,
      severity,
      category: 'security',
      fix: "Add authentication check: const session = await auth(); if (!session) return new Response('Unauthorized', { status: 401 })",
    }]
  },
}
