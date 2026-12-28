import type { Rule, Finding, FileContext, ProjectContext, Severity } from '../types.js'
import type { Node, Program } from '@babel/types'
import { blankNodes, subtreeContains, unwrapExpression } from '../utils/ast.js'
import { AUTH_PATTERNS, asksOf, sessionCheck, isAuthHelper, surer } from '../utils/auth-calls.js'
import type { Answer, Asks } from '../utils/auth-calls.js'
import type { Modules } from '../utils/modules.js'
import { calledName, readValues } from '../utils/values.js'
import { TooMuchWork } from '../utils/work.js'
import { DEVELOPMENT_ONLY, mayServe, serverRoutesOf } from '../utils/server-routes.js'
import type { ServerRoute } from '../utils/server-routes.js'
import { blankOut, isApiRoute, isCommentLine, isLineSuppressed, isScriptFile, isTestFile, nameWords } from '../utils/patterns.js'

// Routes that typically don't need auth, by a word in their path: api/auth, webhooks/stripe,
// health, (public). A whole word, so "ping" isn't in api/shipping
const EXEMPT_WORD = /^(?:login|logout|signin|signout|signup|register|registration|callback|webhooks?|health|healthz|healthcheck|ping|cron|inngest|public|csp)$/i
// A login, by a whole part of the path: api/auth/[...all], oauth/github, api/session. A chat's or a
// workout's sessions are only things with a start and an end
const LOGIN_PART = /^(?:(?:next|better)?-?auth|oauth2?|sso|saml|authentication|session|2fa|mfa|otp|passkeys?|webauthn)$/i
const EXEMPT_WORDS = /\b(?:sign (?:in|out|up)|log (?:in|out)|csp report|forg[oe]t password)\b/
// Open to whoever has the token that was mailed to them. One that takes an email address and a new
// password is open to anyone
const BY_TOKEN = /\b(?:(?:reset|update|change|set) password|password reset|verify (?:email|user|account)|email verification|confirm(?: email)?|activate)\b/
const HAS_TOKEN = /[tT]oken|\b(?:code|otp|exchangeCodeForSession|verifyOtp)\b/
// Stripe calls its webhook, and checkout often comes before an account. Not what moves money back
// or shows an account's billing
const STRIPE_ACCOUNT = /^(?:refunds?|cancel|portal|payouts?|transfers?|subscriptions?|customers?|invoices?)$/i

/** Sets the password of an account that's there: /reset-password. It hashes one like a sign-up does */
const setsPassword = (path: string): boolean => BY_TOKEN.test(nameWords(path).join(' ').toLowerCase())

/** @param hasToken whether the code reads one, asked only where the path says it's about a password */
function isExempt(path: string, hasToken: () => boolean): boolean {
  const words = nameWords(path)
  const said = words.join(' ').toLowerCase()
  // authRoutes.ts, auth.controller.ts
  if (LOGIN_PART.test(path.replace(/[-_.]?(?:routes?|router|controller|api)$/i, ''))) return true
  if (words.some(word => EXEMPT_WORD.test(word)) || EXEMPT_WORDS.test(said) || (BY_TOKEN.test(said) && hasToken())) return true
  // A checkout's session is Stripe's
  if (path.split('/').some((part, i, parts) => LOGIN_PART.test(part) && !/checkout/i.test(parts[i - 1] ?? ''))) return true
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
/** Sending the form, and not reading, sending out or deleting what it took in: POST api/contact, not newsletter/send */
const isPublicForm = (path: string, methods: string[]): boolean => methods.every(method => /^(?:POST|default|ALL|OPTIONS|\*)$/.test(method)) &&
  nameWords(path.split('/').pop() ?? '').some(word => PUBLIC_FORM.test(word))

// Changes something, or sends or runs it. A POST that does none of this may only compute
const EFFECT = /^(?:create|insert|update|upsert|delete|remove|save|destroy|put|patch|post|send|query|execute|run|exec|write|unlink|charge|cancel|refund|bulk|truncate|rename|find\w+And(?:Delete|Remove|Update|Replace))/i
const EFFECT_ALONE = /^(?:fetch|insert|update|delete|create|remove|save|send|write|unlink|rm|spawn|exec)/i
// Only computes, reads or answers, whatever its first word is
const NO_EFFECT = /^(?:create(?:Hash|Hmac|Error|HttpError|ReadStream|Cipher\w*|Decipher\w*|Element|Context|Interface|Response|URL)|send(?:Status|File)|write(?:Head|Status|Continue)|remove(?:Header|Listener|AllListeners)|updateHash|execPath)$/

// How many functions a handler is followed through
const MAX_FOLLOWED = 30

/** The answer itself, however it's put together: res.status(404).send('Not found'), reply.code(200).send(x) */
function answers(callee: Node): boolean {
  let node = unwrapExpression(callee)
  for (let steps = 0; steps < 20; steps++) {
    if (node.type === 'MemberExpression') node = unwrapExpression(node.object)
    else if (node.type === 'CallExpression') node = unwrapExpression(node.callee)
    else break
  }
  return node.type === 'Identifier' && /^(?:res|response|reply|rep)$/.test(node.name)
}

/**
 * Whether a handler's code changes something, sends it or runs it, itself or by a function of the
 * project it calls. Reading isn't: db.query('SELECT …')
 */
function hasEffect(handler: Node, file: FileContext, modules: Modules | undefined, seen = new Set<Node>()): boolean {
  const before = effects.get(handler)
  if (before !== undefined) return before
  if (seen.has(handler) || seen.size > MAX_FOLLOWED) return false
  const first = seen.size === 0
  seen.add(handler)
  const effect = readEffect(handler, file, modules, seen)
  // What a function that calls this one and is still being read does isn't known yet
  if (effect || first) effects.set(handler, effect)
  return effect
}
// One handler can be a thousand routes'
const effects = new WeakMap<Node, boolean>()

function readEffect(handler: Node, file: FileContext, modules: Modules | undefined, seen: Set<Node>): boolean {
  return subtreeContains(handler, (node) => {
    if (node.type !== 'CallExpression') return false
    const name = calledName(node)
    const callee = unwrapExpression(node.callee)
    const alone = callee.type === 'Identifier'
    if (!(alone ? EFFECT_ALONE : EFFECT).test(name) || NO_EFFECT.test(name) || (!alone && answers(node.callee))) {
      const values = readValues(file.ast!.program)
      const own = alone ? values.functionOf(callee) : undefined
      if (own) return hasEffect(own, file, modules, seen)
      const imported = modules && values.importedAs(callee)
      const found = imported && modules.find(file.relativePath, imported.source, imported.name)
      return found !== undefined && found.file.ast !== undefined && /Function|^ObjectMethod$/.test(found.node.type) && hasEffect(found.node, found.file, modules, seen)
    }
    const [first] = node.arguments
    // A GET of something, and crypto.createHash('sha256').update(text)
    if (alone && name === 'fetch' && node.arguments.length === 1) return false
    if (name === 'update' && subtreeContains(node.callee, n => /^create(?:Hash|Hmac)$/.test(calledName(n)))) return false
    const sql = first?.type === 'StringLiteral' ? first.value : first?.type === 'TemplateLiteral' ? first.quasis[0].value.raw : ''
    return !(/^(?:query|execute|run|exec)$/.test(name) && /^\s*SELECT\b/i.test(sql))
  })
}

// Only this machine can reach it: where the server listens, and not where its database is
const LOCAL_ONLY = /\.listen\s{0,5}\([^)]{0,200}['"`](?:127\.0\.0\.1|localhost|::1)['"`]|\bserve\s{0,5}\(\s{0,5}\{[^}]{0,300}\bhost(?:name)?\s{0,5}:\s{0,5}['"`](?:127\.0\.0\.1|localhost|::1)['"`]/

// A sign-up, which can't ask who's calling: a POST to users. Not one of an admin's, nor a change to
// an account that's there
const USERS = /^(?:users?|accounts?|members?|customers?|people)$/i
const HASHES = /^(?:hash|hashSync|hashPassword|encryptPassword|scrypt|scryptSync|pbkdf2|pbkdf2Sync)$/
const hashing = new WeakMap<Node, boolean>()
const hashes = (code: Node): boolean => {
  if (!hashing.has(code)) hashing.set(code, subtreeContains(code, n => HASHES.test(calledName(n))))
  return hashing.get(code)!
}
// Whoever signs up can't say they're an admin
const TAKES_ROLE = /\b(?:role|roles|isAdmin|is_admin|permissions?)\b/
// Often open on purpose, by a word of a route's path: a checkout before there's an account, a
// code to sign in with, a form, a counter
const OFTEN_PUBLIC = /\b(?:checkout|payment intent|otp|one time (?:code|password)|magic link|resend|inquir(?:y|ies)|enquir(?:y|ies)|track(?:ing)?|analytics|page ?views?|shorten|rsvp|survey|poll|vote|quiz|leads?|waitlist|book(?:ing)?|demo request|(?:access |refresh )?token|refresh)\b/
// What's done to what a public form or a checkout left, which isn't for everyone
const MANAGES = /\b(?:admin|refund|delete|remove|import|export|cancel|reset|bulk|generate|approve|reject|update|edit|manage|assign|sync)\b/
// Says nothing by itself: checkout/session, track/create
const NEUTRAL = /^(?:create|session|start|submit|send|new|intent|verify|stripe|paypal|index)$/i
/** By the end of the path: api/leads, and not api/leads/import or api/booking/[id]/cancel */
const isOftenPublic = (path: string): boolean => {
  const words = (part: string) => nameWords(part).join(' ').toLowerCase()
  if (MANAGES.test(words(path))) return false
  // Every step of a checkout, and of signing in with a code
  if (/\b(?:checkout|payment intent|otp|magic link)\b/.test(words(path))) return true
  const parts = path.split('/').filter(Boolean)
  while (parts.length > 1 && NEUTRAL.test(parts[parts.length - 1])) parts.pop()
  return OFTEN_PUBLIC.test(words(parts.pop() ?? ''))
}
/** `name` is what a router's file is about, for one that's added at '/' */
const makesUser = (path: string, method: string, name = ''): boolean => method === 'POST' && !/admin|:/i.test(path + name) &&
  USERS.test(path.replace(/\/(?:create|add|new)?\/?$/, '').split('/').pop() || name)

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
  authed: boolean // wrapped in an auth helper, or it asks who's calling
  local: boolean // its code is in the project, so a missing check is visible here
  doubt?: Answer // it may ask, in a way that isn't followed
}

type Verdict = Pick<Handler, 'authed' | 'local' | 'doubt'>
const AUTHED: Verdict = { authed: true, local: true }
const LOCAL: Verdict = { authed: false, local: true }
const ELSEWHERE: Verdict = { authed: false, local: false }

function handlersFromAst(program: Program, asks: Asks, askElsewhere: (source: string, name: string) => Verdict): Handler[] {
  const imports = new Map<string, string>()
  const importedNames = new Map<string, string>()
  const bindings = new Map<string, Node>()
  for (const st of program.body) {
    if (st.type === 'ImportDeclaration') {
      for (const s of st.specifiers) {
        imports.set(s.local.name, st.source.value)
        importedNames.set(s.local.name, s.type === 'ImportSpecifier' ? (s.imported.type === 'Identifier' ? s.imported.name : s.imported.value) : 'default')
      }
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

  // Each wrapper once: a1 = wrap(a0, a0), a2 = wrap(a1, a1) doubles the work at every step
  const known = new Map<Node, Verdict>()
  const classify = (node: Node, seen: Set<string>): Verdict => {
    node = unwrapExpression(node)
    const before = known.get(node)
    if (before) return before
    known.set(node, ELSEWHERE)
    const verdict = read(node, seen)
    known.set(node, verdict)
    return verdict
  }
  const read = (node: Node, seen: Set<string>): Verdict => {
    switch (node.type) {
      case 'FunctionDeclaration':
      case 'FunctionExpression':
      case 'ArrowFunctionExpression': {
        const answer = asks(node)
        return answer === 'yes' ? AUTHED : answer === 'no' ? LOCAL : { ...LOCAL, doubt: answer }
      }
      case 'Identifier': {
        // export const PUT = PATCH, export { handler as GET }; an imported handler's code is elsewhere
        const bound = bindings.get(node.name)
        const source = imports.get(node.name)
        if (!bound && source) return askElsewhere(source, importedNames.get(node.name) ?? 'default')
        if (!bound || seen.has(node.name)) return ELSEWHERE
        return classify(bound, new Set(seen).add(node.name))
      }
      case 'CallExpression': {
        const helper = helperOf(node.callee)
        if (helper && isAuthHelper(helper.name, helper.source)) return AUTHED
        // What the wrapper does, where the project has it: createRoute(handler) of '@/lib/route'
        const wrapper = helper?.source ? askElsewhere(helper.source, importedNames.get(helper.name) ?? helper.name)
          : helper && bindings.has(helper.name) ? classify(bindings.get(helper.name)!, new Set(seen).add(helper.name)) : ELSEWHERE
        if (wrapper.authed) return wrapper
        // Nested wrappers and the wrapped handler: withAxiom(withWorkspace(h)), defaultResponder(handler)
        let local = false
        let doubt = wrapper.doubt ?? 'no' as Answer
        for (const arg of node.callee.type === 'CallExpression' ? [node.callee, ...node.arguments] : node.arguments) {
          const verdict = classify(arg, seen)
          if (verdict.authed) return verdict
          local ||= verdict.local
          doubt = surer(doubt, verdict.doubt ?? 'no')
        }
        return { authed: false, local, doubt }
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
          if (name === 'default' || HANDLER_METHODS.has(name)) add(name, s, st.source ? askElsewhere(st.source.value, s.local.name) : classify(s.local, new Set()))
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
const IMPORT = /\bimport\s{1,50}(?!type\b)([\w$*{}][\w$*{}\s,]{0,2000}?)\sfrom\s{0,50}['"]([^'"]+)['"]/g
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

// Not what's deployed
const EXAMPLE = /(?:^|\/)(?:examples?|samples?|demos?|ai-docs|fixtures?|playgrounds?|experiments?)\/|(?:^|\/)tests?\.\w+$|\.tst\.\w+$/i

/** What a router's file is about: routes/contact.ts, routes/contact/router.ts → contact */
const routerName = (relativePath: string): string => {
  const [file, folder = ''] = relativePath.split('/').reverse()
  const name = file.replace(/\.\w+$/, '').replace(/[-_.]?(?:routes?|router|index|handler|controller|api)$/i, '')
  // server/api/user(auth)/index.js
  return (name || folder).replace(/\W.*$/, '')
}

const RANK = { critical: 2, warning: 1, info: 0 } as const

/**
 * An Express, Hono, Fastify or Koa app's routes, in whatever file they are. One that changes
 * something with no check in front of it or in its code is critical. It's lowered where there may be
 * one that can't be read: a handler or a router out of sight, a 401 of its own, or a path that's
 * often open on purpose
 */
function checkServer(file: FileContext, project: ProjectContext): Finding[] {
  if (!file.ast || isTestFile(file.relativePath) || isScriptFile(file.relativePath) || !mayServe(file.content)) return []
  const { routes, maybeGuarded } = serverRoutesOf(file, project)
  const modules = project.servers?.modules
  const codeOf = ({ handler, elsewhere }: ServerRoute) => (elsewhere ?? file).content.slice(handler?.start ?? 0, Math.min(handler?.end ?? 0, (handler?.start ?? 0) + 2000))
  let localOnly: boolean | undefined
  let hasToken: boolean | undefined
  const fileHasToken = () => (hasToken ??= HAS_TOKEN.test(file.content))
  if (isExempt(file.relativePath.split('/').pop()!.replace(/\.\w+$/, ''), fileHasToken)) return []
  const open: { route: ServerRoute; severity: Severity }[] = []
  for (const route of routes) {
    if (!(MUTATION_METHODS.has(route.method) || route.method === 'ALL') || route.guard === 'checks') continue
    // The file's name is part of what a router is mounted under: routes/auth.ts
    if (isExempt(route.path, () => fileHasToken() || HAS_TOKEN.test(codeOf(route)))) continue
    // One that's meant to be public, which a comment above it says. The others in the file still count
    if (isLineSuppressed(file.lines, route.line - 1, 'auth-checks')) continue
    const answer = route.handler ? asksOf(route.elsewhere ?? file, modules)(route.handler) : 'no'
    if (answer === 'yes') continue
    const effect = route.handler !== null && hasEffect(route.handler, route.elsewhere ?? file, modules)
    // app.all('*', (req, res) => res.status(404).json({ … })) answers whatever has no route
    if (route.handler && !effect && route.method === 'ALL') continue
    localOnly ??= LOCAL_ONLY.test(blankNodes(file.content, file.ast.comments ?? []))
    const outOfSight = !route.handler || route.guard === 'attaches' || maybeGuarded || localOnly || isPublicForm(route.path.replace(/\/$/, '') || routerName(file.relativePath), [route.method]) || DEVELOPMENT_ONLY.test(codeOf(route)) ||
      EXAMPLE.test(file.relativePath) || /^\/?:_/.test(route.path)
    // POST /users may be how people sign up, and may let anyone in: the code doesn't show which
    const maybePublic = route.method === 'POST' && !/admin/i.test(route.path) && (isOftenPublic(route.path) ||
      ((makesUser(route.path, route.method, routerName(file.relativePath)) || (route.handler !== null && !route.path.includes(':') && !setsPassword(route.path) && hashes(route.handler))) && !TAKES_ROLE.test(codeOf(route))))
    open.push({ route, severity: outOfSight ? 'info' : effect && answer === 'no' && !maybePublic ? 'critical' : 'warning' })
  }
  if (open.length === 0) return []
  const { route, severity } = open.reduce((a, b) => (RANK[b.severity] > RANK[a.severity] ? b : a))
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
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'],

  check(file: FileContext, project: ProjectContext): Finding[] {
    // The other files' routes were judged without what this one puts in front of them
    if (project.servers?.failed(file)) throw new TooMuchWork(`What ${file.relativePath} mounts can't be read`)
    if (!isApiRoute(file.relativePath)) return checkServer(file, project)

    // Check if route is exempt
    if (isExempt(urlOf(file.relativePath), () => HAS_TOKEN.test(file.content))) return []

    // Handlers wrapped in an auth helper, or that ask who's calling, are covered; the rest are exposed
    let handlers: Handler[] | undefined
    if (file.ast) {
      const { program } = file.ast
      const modules = project.servers?.modules
      const askElsewhere = (source: string, name: string): Verdict => {
        const found = modules?.find(file.relativePath, source, name)
        const answer = found?.file.ast ? asksOf(found.file, modules)(found.node) : 'no'
        // A handler of another file is in sight there, but it's that file's to be reported
        return answer === 'yes' ? AUTHED : { ...ELSEWHERE, doubt: answer }
      }
      handlers = handlersFromAst(program, asksOf(file, modules), askElsewhere)
      // A check in the file outside its handlers may be theirs, in a way that isn't followed
      if (AUTH_PATTERNS.some(p => p.test(codeAround(file, program)))) return []
    }
    if (!handlers) {
      if (AUTH_PATTERNS.some(p => p.test(blankOut(file.content, false)))) return []
      handlers = handlersFromText(file)
    }
    // One that's meant to be public, which a comment above it says. The others in the file still count
    const exposed = handlers.filter(h => !h.authed && !isLineSuppressed(file.lines, h.line - 1, 'auth-checks'))
    if (handlers.length > 0 && exposed.length === 0) return []

    // Middleware auth covers the route, unless its matcher keeps it off /api
    const middlewareSkipsRoute = project.hasAuthMiddleware && project.authMiddlewareExcludesApi === true && servedUnderApi(file.relativePath)
    const middlewareAuth = project.hasAuthMiddleware && !middlewareSkipsRoute
    const publicForm = isPublicForm(urlOf(file.relativePath), exposed.map(h => h.method))
    // The worst of them. One that turns people away with a 401 may do so by a check this can't read
    const open = TRPC_ROUTE.test(file.content) ? [] : exposed.filter(h => h.local && MUTATION_METHODS.has(h.method))
    const worst = open.find(h => (h.doubt ?? 'no') === 'no') ?? open[0]
    const signUp = worst !== undefined && open.length === 1 && file.ast ? makesUser(urlOf(file.relativePath), worst.method) && hashes(file.ast.program) && !TAKES_ROLE.test(file.content) : false

    // Determine severity based on context
    let severity: 'critical' | 'warning' | 'info'
    if (middlewareAuth) {
      // Middleware handles auth — just an informational note
      severity = 'info'
    } else if (publicForm || signUp) {
      // A contact form's route is meant for everyone, and so is a sign-up's
      severity = 'info'
    } else if (worst) {
      // Mutation route without any auth middleware — high confidence risk, unless it's one that's
      // often open on purpose
      const maybePublic = open.every(h => h.method === 'POST') && isOftenPublic(urlOf(file.relativePath))
      severity = (worst.doubt ?? 'no') === 'no' && !maybePublic ? 'critical' : 'warning'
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
      fix: `Add authentication check: ${sessionCheck(project)} return new Response('Unauthorized', { status: 401 })`,
    }]
  },
}
