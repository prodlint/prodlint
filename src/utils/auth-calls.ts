import type { Node, Program } from '@babel/types'
import { blankNodes, subtreeContains, unwrapExpression } from './ast.js'
import { nameWords, saysAuth, saysNoAuth } from './patterns.js'
import type { Modules } from './modules.js'
import { calledName, pathOf, readValues } from './values.js'
import { work } from './work.js'
import type { Values } from './values.js'
import type { FileContext, ProjectContext } from '../types.js'

// Whether code asks who's calling, for the rules that read a route's handler.

// Patterns that indicate auth is being checked
export const AUTH_PATTERNS = [
  /getServerSession\s*\(/,
  /getSession\s*\(/,
  /\.auth\.get(?:User|Claims)\s*\(/,
  /\bauth\.protect\s*\(/,
  /\.getUser\(\s*\{\s*or:/,
  /\bverifySignature(?:AppRouter|Edge)?\s*\(/,
  /auth\(\)/,
  /authenticate\s*\(/,
  /isAuthenticated/,
  /requireAuth/,
  /withAuth/,
  /NextAuth/,
  /getToken\s*\(/,
  /verifyToken\s*\(/,
  /jwt\.verify\s*\(/,
  // jose's and Fastify's
  /\bjwtVerify\s*\(/,
  /createRouteHandlerClient/,
  /createServerComponentClient/,
  /createMiddlewareClient/,
  // Reading the request's Authorization header, not sending one upstream:
  // headers.get('authorization'), req.headers.authorization, req.headers['authorization'], req.header('Authorization')
  /\.(?:get|header)\(\s*['"`]authorization['"`]/i,
  /\.headers\??\.authorization\b(?!\s*=(?!=))/i,
  /\.headers\[\s*['"`]authorization['"`]\s*\](?!\s*=(?!=))/i,
  /getAuth\s*\(/,
  /withPageAuth/,
  /cookies\(\)[^]{0,500}?auth/,
]

/**
 * Whether code asks who's calling. `likely`: it turns someone away with a 401, by a check this can't
 * read. `maybe`: only a name or a word says so. A finding is lowered for those, and not dropped
 */
export type Answer = 'yes' | 'likely' | 'maybe' | 'no'

const ANSWERS = { no: 0, maybe: 1, likely: 2, yes: 3 } as const
export const surer = (a: Answer, b: Answer): Answer => (ANSWERS[a] >= ANSWERS[b] ? a : b)

// The ones that say it in a function a handler calls, too. The rest are about something else as often
// there: getSession(chatId), sequelize.authenticate(), admin.auth().deleteUser(id), a getToken() of the
// server's own. Those are read by what they're handed
const FOLLOWED_PATTERNS = [
  /getServerSession\s*\(/, /\.auth\.get(?:User|Claims)\s*\(/, /\bauth\.protect\s*\(/, /\breq(?:uest)?\.isAuthenticated\b/, /requireAuth/, /withAuth/,
  /\bverify(?:Id|Access|Auth|Session)?(?:Token|Cookie|Jwt|JWT)\s*\(/, /jwt\.verify\s*\(/, /\bjwtVerify\s*\(/,
  ...AUTH_PATTERNS.filter(p => p.source.includes('authorization')),
]

// Calls that check who's asking, which the patterns above don't know. By the whole name, in the
// handler's own code or in what it calls, so a mention elsewhere doesn't count
const WHOM = '(?:User|Admin|Owner(?:ship)?|Roles?|Permissions?|Member(?:ship)?|Access|LoggedIn|SignedIn|Auth|Authenticated|Authorized|Authorization|Session|ApiKey|Token|Signature)(?:OrThrow|OrRedirect|FromRequest)?'
// Stops who may not: requireUser(), assertAdmin(), ensureAuthenticated()
const INSISTS = new RegExp(`^(?:require|assert|ensure|must|enforce)\\w*${WHOM}$|^(?:authorize|authorise)\\w*$`)
// Looks at one thing or another: verifySession(req) at who's calling, validateRole(role) at what was
// sent. validateRequest() can be either
const LOOKS_AT = new RegExp(`^(?:check|verify|validate|guard|protect)\\w*(?:${WHOM}|Request)$`)
const LOOKS_UP_CALLER = /^(?:current(?:User|Session)|(?:get|fetch|load|read|use|decrypt|find)(?:Current|LoggedIn|Authenticated|Authed|Signed|SignedIn|Session|Server|App|Request|Active)?(?:User|Viewer|Me|Member|Session)(?:Id|Session)?(?:From(?:Request|Req|Server|Session|Cookies?|Headers?|Token))?(?:OrThrow|OrRedirect|OrFail|OrNull)?)$/
// By its name, also in capitals and with what its type says: authReq
const REQUEST = '_?(?:auth(?:ed|enticated)?|typed)?_?[rR]eq(?:uest)?'
const REQUEST_NAME = new RegExp(`^(?:${REQUEST}|headers?|cookies?|cookieStore|ctx|context|c|event)$`)
// What someone sent, and not who they are: req.params.id, await request.json()
const PAYLOAD = /^(?:params|query|body|searchParams|nextUrl|url|json|form|formData|parseBody|text|param|valid|files?)$/
const PAYLOAD_NAME = /^(?:body|data|input|payload|params|query|form|formData|values|dto)$/
// A header or a query value that only a caller with the secret can send
const SECRET_NAME = /(?:^|[-_]|(?<=[a-z]))(?:secret|api[-_]?key|token|signature|hmac|password|passcode)$/i
const SECRET_ENV = /SECRET|TOKEN|KEY|PASSWORD|PASSCODE/
// Compares a password with the one on record, which is how someone says who they are. Hashing one
// only keeps it: whoever calls, for whatever user
const COMPARES_PASSWORD = /^(?:(?:verify|compare|check|validate|match|isValid|isCorrect)\w*Password|passwords?Match(?:es)?|comparePass)$/
const HASHER = /^(?:bcrypt|bcryptjs|argon2|scrypt|hasher)$/i
const COMPARES = /verif|compar|equal|valid|decode|check|match/i
// Who's calling, which only a check before the handler can have set: req.user, c.get('user')
const CALLER = /^(?:user|auth|session|userId|currentUser|account|jwtPayload|signedCookies|principal|decoded|uid)$/
// req.s2sAuth, req.authUser, c.get('adminSession')
const isCallerName = (name: string): boolean => CALLER.test(name) || /(?:User|Auth|Session|Claims)$/.test(name)
const CARRIES_CALLER = new RegExp(`^(?:(?:${REQUEST}|ctx|c|context|event|res)(?:\\.(?:state|locals|var|raw))?|locals|Astro\\.locals)$`)
const UNAUTHORIZED = /^(?:un-?authori[sz]ed|unauthenticated|not (?:logged|signed) in|(?:log|sign) in (?:first|required)|(?:login|authentication) required)\b/i
const FORBIDDEN = /^forbidden\b|\baccess denied\b|\bnot (?:allowed|authori[sz]ed|permitted) to\b|\bpermission/i
// A header that says who's calling. x-user-id says whatever someone writes in it
const HEADER_OF_CALLER = /auth|token|secret|signature|hmac|api[-_]?key|session|cookie|bearer/i
// What a parameter is called that holds them, and what looks them up with nothing handed to it
const WHO = /^(?:user|session|viewer|account|currentUser|auth|identity|principal|claims)$/
const LOOKS_UP_WHO = /auth|session|user|viewer|who|current|login|account|identity|^me$|^getMe$/i
// How many functions deep, each calling the next, a check is followed
const MAX_CALLS = 40

// Looks a session up and turns no one away. Unlike requireAuth(), auth.protect() or verifyToken()
const LOOKS_UP = /^(?:auth|getServerSession|getSession|getAuth|getUser|getClaims|getToken)$/
// Reads what a token says without checking who signed it, so anyone can write { "role": "admin" }
const DECODES = /\b(?:jwt|jsonwebtoken|jose)\s*\.\s*decode(?:Jwt)?\s*\(|\b(?:jwtDecode|jwt_decode|decodeJwt)\s*\(/
const VERIFIES = /verif|timingSafeEqual/i

/**
 * What mentions who's calling and does nothing about it: a session that's looked up and never used
 * again (const session = await auth()), and what's only logged.
 */
function idleMentions(code: Node, text: string): Node[] {
  const start = code.start ?? 0
  const idle: Node[] = []
  const kept: { node: Node; names: string[] }[] = []
  subtreeContains(code, node => {
    if (node.type === 'CallExpression' && node.callee.type === 'MemberExpression' && node.callee.object.type === 'Identifier' && node.callee.object.name === 'console') idle.push(node)
    if (node.type !== 'VariableDeclarator' || !node.init) return false
    const value = unwrapExpression(node.init)
    if (value.type !== 'CallExpression' || !LOOKS_UP.test(calledName(value)) || value.arguments.some(a => a.type === 'ObjectExpression' && propertyNames(a).includes('or'))) return false
    const names: string[] = []
    subtreeContains(node.id, n => { if (n.type === 'Identifier') names.push(n.name); return false })
    kept.push({ node, names })
    return false
  })
  if (kept.length > 0) {
    // Once each for the handler, however many sessions it looks up
    const uses = new Map<string, number>()
    for (const [word] of text.matchAll(/[\w$]+/g)) uses.set(word, (uses.get(word) ?? 0) + 1)
    for (const { node, names } of kept) {
      const own = new Map<string, number>()
      for (const [word] of text.slice(node.start! - start, node.end! - start).matchAll(/[\w$]+/g)) own.set(word, (own.get(word) ?? 0) + 1)
      if (names.every(name => uses.get(name) === own.get(name))) idle.push(node)
    }
  }
  return idle
}

/**
 * The first half of a check to paste, for the library that the project has. Clerk's auth() always
 * returns an object, so there `if (!session)` would stop nobody and silence the finding.
 */
export function sessionCheck(project: ProjectContext): string {
  const uses = (name: string) => project.declaredDependencies.has(name)
  if (uses('@clerk/nextjs')) return 'const { userId } = await auth(); if (!userId)'
  if (uses('@supabase/ssr')) return 'const { data } = await supabase.auth.getClaims(); if (!data?.claims)'
  if (uses('better-auth')) return 'const session = await auth.api.getSession({ headers: await headers() }); if (!session)'
  return 'const session = await auth(); if (!session)'
}

/** What an argument is: the request itself, its headers or cookies, what was sent in it, or something else */
function kindOfArgument(argument: Node, values: Values): 'caller' | 'payload' | 'other' {
  let node = unwrapExpression(argument)
  if (node.type === 'Identifier' && PAYLOAD_NAME.test(node.name)) return 'payload'
  for (let steps = 0; steps < 20; steps++) {
    if (node.type === 'CallExpression') node = unwrapExpression(node.callee)
    else if (node.type === 'MemberExpression') {
      if (node.property.type === 'Identifier' && PAYLOAD.test(node.property.name)) return 'payload'
      node = unwrapExpression(node.object)
    } else break
  }
  if (node.type === 'Identifier' && REQUEST_NAME.test(node.name)) return 'caller'
  return values.isTyped(argument) ? 'payload' : 'other'
}

/** The keys of an object that's written there: { headers: req.headers } */
const propertyNames = (node: Node): string => node.type === 'ObjectExpression' ? node.properties.map(p => (p.type === 'ObjectProperty' && p.key.type === 'Identifier' ? p.key.name : '')).join(' ') : ''

/** Whether a call asks who's calling, by its name and what it's handed */
function saysChecked(node: Node, values: Values): Answer {
  const name = calledName(node)
  const { arguments: args } = node as { arguments: Node[] }
  if (INSISTS.test(name)) {
    if (!/^ensure/.test(name)) return 'yes'
    // ensureUser(email) makes one, and ensureAccessToken() gets the server's own
    const handed = args.map(a => kindOfArgument(a, values))
    // ensureAccess(req, id)
    if (handed.includes('caller')) return 'yes'
    return /(?:Token|ApiKey|Signature)$/.test(name) || handed.includes('payload') ? 'no' : 'yes'
  }
  const callee = unwrapExpression((node as { callee: Node }).callee)
  // With the one on record: user.comparePassword(password). validatePassword(password) looks at how long it is
  if (COMPARES_PASSWORD.test(name) && (args.length > 1 || callee.type === 'MemberExpression')) return 'yes'
  if (callee.type === 'MemberExpression' && callee.object.type === 'Identifier' && HASHER.test(callee.object.name) && /^(?:compare|verify)/.test(name)) return 'yes'
  // withAuth(handler)(req), (c, next) => jwt({ secret })(c, next)
  if (callee.type === 'CallExpression' && guards(callee) === 'checks') return 'yes'
  // httpAuth.credentials(req), auth.api.getSession({ headers: req.headers })
  if (callee.type === 'MemberExpression' && saysAuth(pathOf(callee.object)) && !/^(?:sign|log|register|create|set|delete|reset|handle|init|use)/i.test(name) &&
      args.some(a => kindOfArgument(a, values) === 'caller' || /\bheaders\b/.test(propertyNames(a)))) return 'yes'
  const looksUp = LOOKS_UP_CALLER.test(name)
  const looksAt = LOOKS_AT.test(name)
  if (!looksUp && !looksAt && !saysAuth(name)) return 'no'
  const kinds = args.map(argument => kindOfArgument(argument, values))
  const fromCaller = kinds.every(kind => kind === 'caller')
  // A cart has a session too
  if (looksUp) return !fromCaller ? 'no' : /SessionId$/.test(name) ? 'maybe' : 'yes'
  if (looksAt) {
    if (/(?:ApiKey|Signature)$/.test(name) || (fromCaller && (args.length === 0 || !/(?:Request|Role|Roles|Member|User)$/.test(name)))) return 'yes'
    return kinds.includes('payload') && !kinds.includes('caller') ? 'no' : 'maybe'
  }
  // await auth(), getServerAuthSession(). A getAuth() with nothing in it is firebase-admin's, which
  // manages accounts
  if (args.length === 0 && callee.type === 'Identifier' && /^(?:auth|(?:get|current|load|read|fetch|validate|use)\w+)$/.test(name) && name !== 'getAuth') return 'yes'
  // sessionProject(c), authContext(req): handed the request, it can only read from it who's calling
  if (!fromCaller || args.length === 0 || /^(?:create|set|start|save|make|new|init|destroy|delete|clear|end|remove)/.test(name)) return 'no'
  return /(?:Id|Key)$/.test(name) ? 'maybe' : 'yes'
}

// The caller's own key for a model, which pays for the call and says nothing of who they are
const OWN_KEY = /openai|anthropic|claude|gemini|google|groq|mistral|cohere|replicate|elevenlabs|stability|hugging|deepseek|openrouter|azure|provider|model/i

/** Whether an expression reads a secret the caller sends: headers.get('x-api-key'), req.query.secret, req.cookies.token */
function readsSecret(node: Node): boolean {
  // calledName() sees through an await and a cast, so what it names has to be unwrapped first
  node = unwrapExpression(node)
  if (node.type === 'MemberExpression') {
    const key = node.property.type === 'StringLiteral' ? node.property.value : !node.computed && node.property.type === 'Identifier' ? node.property.name : ''
    const from = unwrapExpression(node.object)
    if (!SECRET_NAME.test(key) || OWN_KEY.test(key) || from.type !== 'MemberExpression' || from.property.type !== 'Identifier') return false
    return /^(?:headers|query|cookies|signedCookies|body)$/.test(from.property.name) && /^(?:req|request|ctx|c|context|event)$/.test(from.object.type === 'Identifier' ? from.object.name : 'req')
  }
  const name = calledName(node)
  if (name !== 'get' && name !== 'header') return false
  const { callee, arguments: [key] } = node as { callee: Node; arguments: Node[] }
  return key?.type === 'StringLiteral' && SECRET_NAME.test(key.value) && !OWN_KEY.test(key.value) &&
    subtreeContains(callee, n => n.type === 'Identifier' && /^(?:headers|header|searchParams|cookies|cookieStore|req|request)$/.test(n.name))
}

/** One of the request's headers, or a name set to one: req.headers['x-init-data'], request.headers.get('x-signature') */
function isHeader(node: Node, values: Values, depth = 0): boolean {
  node = unwrapExpression(node)
  if (node.type === 'Identifier') return depth < 5 && values.setFrom(node).some(from => isHeader(from, values, depth + 1))
  if (node.type === 'MemberExpression') return /(?:^|\.)(?:req|request)\.headers(?:\.|$)/.test(`${pathOf(node.object)}.`)
  const { callee } = node as { callee?: Node }
  return /^(?:get|header)$/.test(calledName(node)) && callee !== undefined && /^(?:req|request)(?:\.headers)?\.(?:get|header)$/.test(pathOf(callee))
}

/** A password in a body is what someone sends to be kept as often as to be checked */
const isInBody = (node: Node): boolean => /\.body\.\w+$/.test(pathOf(node))

/** process.env.CRON_SECRET, `Bearer ${process.env.CRON_SECRET}`, env.ADMIN_TOKEN */
const isSecretEnv = (node: Node): boolean => subtreeContains(node, n => n.type === 'MemberExpression' && n.property.type === 'Identifier' &&
  SECRET_ENV.test(n.property.name) && /^[A-Z][A-Z\d_]*$/.test(n.property.name))

/**
 * Whether it's the request, or what holds who's calling in it: req, res.locals, c.var. Also by
 * another name, const authReq = req as AuthedRequest, and not const event = await req.json()
 */
function carriesCaller(node: Node, values: Values, depth = 0): boolean {
  node = unwrapExpression(node)
  let root = node
  while (root.type === 'MemberExpression') root = unwrapExpression(root.object)
  const set = values.bindingOf(root)?.values ?? []
  if (set.length === 0) return CARRIES_CALLER.test(pathOf(node))
  return set.length === 1 && depth < 5 && /^\w+(?:\.(?:state|locals|var|raw))?$/.test(pathOf(node)) && carriesCaller(set[0].node, values, depth + 1)
}

/** Reads who's calling off the request, which a check in front of the handler put there */
function usesCaller(node: Node, parent: Node | null, values: Values): boolean {
  if (node.type === 'MemberExpression' && node.property.type === 'Identifier' && !node.computed && isCallerName(node.property.name)) {
    // Not where it's set
    return !(parent?.type === 'AssignmentExpression' && parent.left === node) && carriesCaller(node.object, values)
  }
  // const { user } = req
  if (node.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern' && node.init) {
    return node.id.properties.some(p => p.type === 'ObjectProperty' && p.key.type === 'Identifier' && isCallerName(p.key.name)) && carriesCaller(node.init, values)
  }
  // Hono's c.get('user')
  if (node.type !== 'CallExpression' || calledName(node) !== 'get') return false
  const [key] = node.arguments
  const callee = unwrapExpression(node.callee)
  return key?.type === 'StringLiteral' && isCallerName(key.value) && callee.type === 'MemberExpression' && /^(?:c|ctx|context)$/.test(pathOf(callee.object))
}

/** Reads code for whether it asks who's calling. `depth` is how many functions it was followed through */
export interface Asks {
  (code: Node, depth?: number): Answer
  /**
   * Whether a function it calls checks who's calling, read in the code the project has of it. Not by
   * its name: ensureUser(authorId) makes one, and a requireUser() out of sight may do anything.
   */
  throughHelper(code: Node): boolean
}

/** Patterns a rule knows besides AUTH_PATTERNS. `followed`: in the functions a handler calls, too */
export interface MorePatterns {
  patterns: RegExp[]
  followed: boolean
}

const NO_MORE: MorePatterns = { patterns: [], followed: false }
const comparing = new WeakMap<Node, boolean>()
const asksByFile = new WeakMap<FileContext, Map<MorePatterns, Asks>>()

/** The same reader for every rule, once per file and list of patterns (`more`, as callerChecks has it) */
export function asksOf(file: FileContext, modules?: Modules, more: MorePatterns = NO_MORE): Asks {
  let readers = asksByFile.get(file)
  if (!readers) asksByFile.set(file, readers = new Map())
  let asks = readers.get(more)
  if (!asks) readers.set(more, asks = callerChecks(file, file.ast!.program, more, modules))
  return asks
}

/**
 * Whether code asks who's calling: itself, or through the functions it calls, in the file or in
 * another of the project's. Read from the code alone, so a comment that says to add auth() isn't one
 *
 * @param more what a rule knows besides AUTH_PATTERNS
 * @param modules the project's other files, for the helpers and the middleware they export
 */
function callerChecks(file: FileContext, program: Program, more: MorePatterns, modules?: Modules): Asks {
  let source: string | undefined
  const patterns = [...AUTH_PATTERNS, ...more.patterns]
  const followed = [...FOLLOWED_PATTERNS, ...(more.followed ? more.patterns : [])]
  // A handler by itself, and one another calls
  const byItself = new Map<Node, Answer>()
  const called = new Map<Node, Answer>()

  const asks = ((code, depth = 0) => {
    const known = depth === 0 ? byItself : called
    const before = known.get(code)
    if (before !== undefined) return before
    if (depth > MAX_CALLS) return 'no'
    known.set(code, 'no') // Until it's read: a function that calls itself adds nothing
    try {
      const answer = read(code, depth)
      known.set(code, answer)
      return answer
    } catch (error) {
      known.delete(code) // It isn't known, and the next to ask has to find out
      throw error
    }
  }) as Asks

  /** The function a call runs, where the project has it: in this file, or in another */
  const calledCode = (callee: Node): { node: Node; file?: FileContext } | undefined => {
    const values = readValues(program)
    callee = unwrapExpression(callee)
    const own = callee.type === 'Identifier' ? values.functionOf(callee) : undefined
    if (own) return { node: own }
    const imported = modules && values.importedAs(callee)
    const found = imported && modules.find(file.relativePath, imported.source, imported.name)
    return found && found.file.ast && isCode(found.node) ? found : undefined
  }
  const askCalled = (callee: Node, depth: number): Answer | undefined => {
    const code = calledCode(callee)
    return code && (code.file ? asksOf(code.file, modules, more) : asks)(code.node, depth + 1)
  }
  /** Whether what it calls compares something in constant time */
  const comparesInTime = (callee: Node): boolean => {
    const code = calledCode(callee)?.node
    if (!code) return false
    let compares = comparing.get(code)
    if (compares === undefined) comparing.set(code, compares = subtreeContains(code, n => calledName(n) === 'timingSafeEqual'))
    return compares
  }
  const wasSent = (node: Node): boolean => {
    const values = readValues(program)
    return isHeader(node, values) || values.comesFromRequest(node)
  }

  const read = (code: Node, depth: number): Answer => {
    source ??= blankNodes(file.content, file.ast?.comments ?? [])
    const text = source.slice(code.start ?? 0, code.end ?? 0)
    work(text.length / 20)
    const about = depth === 0 ? patterns : followed
    let skipped: Set<Node> | undefined
    if (about.some(p => p.test(text))) {
      const idle = idleMentions(code, text)
      const start = code.start ?? 0
      const rest = idle.length === 0 ? text : blankNodes(text, idle.map(n => ({ start: n.start! - start, end: n.end! - start })))
      // The header it came in proves nothing about a token that's only decoded
      const trusting = DECODES.test(rest) && !VERIFIES.test(rest)
      if (about.some(p => p.test(rest) && !(trusting && p.source.includes('authorization')))) return 'yes'
      if (trusting) return 'maybe'
      skipped = new Set(idle)
    }
    const values = readValues(program)
    let best: Answer = 'no'
    // It answers 401 somewhere, and looks at who's calling somewhere: in whatever order, an else or a
    // catch. What it looks at decides: a 401 for a body without an ID is no check
    let refuses = false
    let looks = false
    let readsRequest: boolean | undefined
    // Names set to a secret the caller sent: const token = searchParams.get('token'). One in a body is
    // as often a new password or a key to keep, so it takes more to count
    const shown = new Set<string>()
    const sent = new Set<string>()
    const isShown = (node: Node) => (readsSecret(node) && !isInBody(node)) || shown.has(pathOf(node))
    const isSent = (node: Node) => isInBody(node) || sent.has(pathOf(node))
    subtreeContains(code, (node, parent) => {
      if (usesCaller(node, parent, values)) best = 'yes'
      else if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init) {
        const value = unwrapExpression(node.init)
        const read = value.type === 'LogicalExpression' ? value.left : value
        if (readsSecret(read)) (isInBody(read) ? sent : shown).add(node.id.name)
      } else if (node.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern' && node.init) {
        // const { secret } = req.query, only to be compared
        const names = /\.(?:query|headers|cookies)$/.test(pathOf(node.init)) ? shown : sent
        for (const p of node.id.properties) {
          if (p.type === 'ObjectProperty' && p.key.type === 'Identifier' && p.value.type === 'Identifier' && SECRET_NAME.test(p.key.name)) names.add(p.value.name)
        }
      } else if (node.type === 'BinaryExpression' && /^[!=]==?$/.test(node.operator)) {
        // secret !== process.env.CRON_SECRET, token === stored.token. Not if (!token), token === '',
        // process.env.KEY === undefined, nor a password typed twice
        const sides = [unwrapExpression(node.left), unwrapExpression(node.right)]
        const nothing = (side: Node) => /^(?:Null|String|Numeric|Boolean)Literal$|^UnaryExpression$/.test(side.type) || (side.type === 'Identifier' && side.name === 'undefined')
        const against = (side: Node) => sides.find(other => other !== side)!
        if (!sides.some(nothing) && sides.some(side => isSecretEnv(side) || (isShown(side) && !isSent(against(side)) && !values.isTyped(against(side))))) best = 'yes'
      } else if (node.type === 'CallExpression') {
        const called = askCalled(node.callee, depth)
        // What it does, where the project has it, says more than a name that may be about what was sent
        const named = saysChecked(node, values)
        const name = calledName(node)
        // requireUser() whose code asks nothing this can see: it may hand it on, so it's a doubt
        const answer = called === undefined ? named : named !== 'yes' ? called : called !== 'no' ? 'yes' : /^ensure/.test(name) ? 'no' : 'maybe'
        best = surer(best, answer)
        const { arguments: args } = node
        // timingSafeEqual() is only there to compare a secret, whatever its names are: here, in a function
        // that reads what was sent, or in one that's handed it. Not on a token the server just made.
        // And isValidApiKey(key)
        if (name === 'timingSafeEqual' && (depth === 0 || (readsRequest ??= subtreeContains(code, wasSent)))) best = 'yes'
        if (best !== 'yes' && args.some(wasSent) && comparesInTime(node.callee)) best = 'yes'
        if (COMPARES.test(name) && (args.length > 1 || /key|token|secret|signature/i.test(name)) && args.some(isShown)) best = 'yes'
        // safeCompare(password, process.env.ADMIN_PASSWORD), and not validateInput(email, password)
        if (/compare|equal/i.test(name) && args.some(isSent) && args.some(a => !isSent(a) && !values.isTyped(a))) best = 'yes'
      } else if (node.type === 'IfStatement' || node.type === 'ConditionalExpression') {
        looks ||= identifies(node.test, values)
        if (node.type === 'IfStatement' && handsBackRefusal(node, values)) best = surer(best, 'maybe')
      } else if (node.type === 'LogicalExpression') {
        looks ||= identifies(node.left, values)
      } else if (node.type === 'TryStatement') {
        // try { unsign(req.cookies.sid, secret) } catch { return res.status(401).end() }
        looks ||= node.handler != null && subtreeContains(node.handler, says401) &&
          subtreeContains(node.block, n => n.type === 'CallExpression' && identifies(n, values))
      } else if (node.type === 'StringLiteral' || node.type === 'TemplateElement') {
        const said = node.type === 'StringLiteral' ? node.value : node.value.raw
        if (parent?.type !== 'BinaryExpression' && said.length < 80 && FORBIDDEN.test(said)) best = surer(best, 'maybe')
      }
      refuses ||= says401(node, parent)
      if (best === 'no' && readsSecret(node) && !isInBody(node)) best = 'maybe'
      return best === 'yes'
    }, skipped)
    return refuses && looks ? surer(best, 'likely') : best
  }
  asks.throughHelper = code => {
    source ??= blankNodes(file.content, file.ast?.comments ?? [])
    const idle = new Set(idleMentions(code, source.slice(code.start ?? 0, code.end ?? 0)))
    return subtreeContains(code, node => node.type === 'CallExpression' && askCalled(node.callee, 0) === 'yes', idle)
  }
  return asks
}

// What turns someone away, by a word of its name. Not a cache, a rate limit or a schema, which answer the same way
const REFUSES = /^(?:refus(?:e[ds]?|al)|den(?:y|ied)|guard(?:ed)?|gate|block(?:ed)?|reject(?:ed|ion)?|forbid(?:den)?|access|allow(?:ed)?|permit(?:ted)?)$/i

/**
 * const refused = refuse(request, id); if (refused) return refused: what a function made of the request
 * is the answer. Or a part of it: if (!gate.ok) return gate.response
 */
function handsBackRefusal({ test, consequent }: Extract<Node, { type: 'IfStatement' }>, values: Values): boolean {
  const last = consequent.type === 'BlockStatement' ? consequent.body[consequent.body.length - 1] : consequent
  if (last?.type !== 'ReturnStatement' || !last.argument) return false
  let name = unwrapExpression(last.argument)
  while (name.type === 'MemberExpression') name = unwrapExpression(name.object)
  if (name.type !== 'Identifier') return false
  const refusal = name.name
  const [from, ...more] = values.setFrom(name)
  const call = from && unwrapExpression(from)
  if (more.length > 0 || call?.type !== 'CallExpression' || !call.arguments.some(a => a.type === 'Identifier' && REQUEST_NAME.test(a.name))) return false
  return nameWords(`${refusal} ${calledName(call)}`).some(word => REFUSES.test(word)) &&
    subtreeContains(test, n => n.type === 'Identifier' && n.name === refusal)
}

/** Turns someone away as not signed in: a 401, or a text that says so */
const says401 = (node: Node, parent: Node | null): boolean => parent?.type !== 'BinaryExpression' &&
  ((node.type === 'NumericLiteral' && node.value === 401) || (node.type === 'StringLiteral' && UNAUTHORIZED.test(node.value)))

/**
 * Whether a value comes from something that says who's calling: a cookie, an Authorization header, a
 * session, what a function makes of the request. Not what was sent (a body's userId), a setting of
 * the server's, a header anyone can write, an error, or what an upstream answers
 *
 * @param handed it's an argument, where the request itself says it: whoami(req)
 */
function identifies(node: Node, values: Values, handed = false, depth = 0): boolean {
  node = unwrapExpression(node)
  if (depth > 40) return false
  let known = identified.get(values)
  if (!known) identified.set(values, known = { itself: new Map(), handed: new Map() })
  const answers = handed ? known.handed : known.itself
  const before = answers.get(node)
  if (before !== undefined) return before
  work()
  answers.set(node, false) // Until it's read: a name that leads back to itself says nothing
  try {
    const answer = readIdentifies(node, values, handed, depth)
    answers.set(node, answer)
    return answer
  } catch (error) {
    answers.delete(node)
    throw error
  }
}

// Each value once: names made of two names double the work at every step
const identified = new WeakMap<Values, Record<'itself' | 'handed', Map<Node, boolean>>>()

function readIdentifies(node: Node, values: Values, handed: boolean, depth: number): boolean {
  const inside = (nodes: (Node | null | undefined)[], asHanded = false) => nodes.some(n => !!n && identifies(n, values, asHanded, depth + 1))
  switch (node.type) {
    case 'Identifier': {
      const from = values.setFrom(node)
      if (from.length > 0) return inside(from)
      return (handed && REQUEST_NAME.test(node.name)) || (WHO.test(node.name) && !values.isTyped(node))
    }
    case 'MemberExpression': {
      const path = pathOf(node)
      if (/\b(?:cookies|signedCookies)\b/.test(path)) return true
      if (node.property.type === 'Identifier' && !node.computed && isCallerName(node.property.name) && carriesCaller(node.object, values)) return true
      const header = unwrapExpression(node.object)
      if (header.type === 'MemberExpression' && header.property.type === 'Identifier' && header.property.name === 'headers') {
        const key = node.property.type === 'StringLiteral' ? node.property.value : node.property.type === 'Identifier' ? node.property.name : ''
        return HEADER_OF_CALLER.test(key) && !OWN_KEY.test(key)
      }
      if (readsSecret(node)) return !isInBody(node)
      if (path.startsWith('process.env') || values.isTyped(node) || (node.property.type === 'Identifier' && PAYLOAD.test(node.property.name) && REQUEST_NAME.test(path.split('.')[0]))) return false
      return inside([node.object])
    }
    case 'CallExpression': case 'NewExpression': {
      const callee = unwrapExpression(node.callee)
      const name = callee.type === 'Identifier' ? callee.name : calledName(node)
      if (/^(?:cookies|getCookies?|parseCookies?|cookie)$/.test(name)) return true
      const on = callee.type === 'MemberExpression' ? callee.object : null
      const [key] = node.arguments
      if (on && /^(?:get|header)$/.test(name) && key?.type === 'StringLiteral' && /(?:^|\.)(?:headers|searchParams|req|request)$|^headers\(\)$/.test(pathOf(on) || `${calledName(on)}()`)) {
        return HEADER_OF_CALLER.test(key.value) && !OWN_KEY.test(key.value)
      }
      if (on && PAYLOAD.test(name) && REQUEST_NAME.test(pathOf(on).split('.')[0])) return false
      if (inside(node.arguments, true) || (on !== null && inside([on]))) return true
      // checkInitData(req.headers['x-telegram-init-data'], process.env.BOT_TOKEN): signed with it, whatever the header is called
      if (node.arguments.some(a => isSecretEnv(a) && !OWN_KEY.test(pathOf(a))) && node.arguments.some(a => isHeader(a, values))) return true
      return node.arguments.length === 0 && callee.type === 'Identifier' && LOOKS_UP_WHO.test(name)
    }
    case 'BinaryExpression': case 'LogicalExpression': return inside([node.left.type === 'PrivateName' ? null : node.left, node.right], handed)
    case 'UnaryExpression': return inside([node.argument])
    case 'ConditionalExpression': return inside([node.test, node.consequent, node.alternate], handed)
    case 'TemplateLiteral': return inside(node.expressions)
    case 'ArrayExpression': return inside(node.elements, handed)
    case 'ObjectExpression': return inside(node.properties.map(p => (p.type === 'ObjectProperty' ? p.value : p.type === 'SpreadElement' ? p.argument : null)), handed)
    default: return false
  }
}

/** A function, or one in a wrapper: cache(async () => …), asyncHandler((req, res, next) => …) */
export const isCode = (node: Node): boolean => /Function|^ObjectMethod$|^CallExpression$/.test(node.type)

// A handler wrapped in an auth helper counts as checked. A helper is an auth helper when
// its name has an auth or session word (auth(handler), withApiAuthRequired,
// withIronSessionApiRoute), or when it's a with* helper imported from a module whose path
// has one (dub's withWorkspace from '@/lib/auth'). "admin", "token" or "key" alone don't
// count: withSupabaseAdmin hands the handler a service-role client, withTokenLimit counts
// LLM tokens, withIdempotencyKey dedupes requests.
const WITH_CALLER = /^with(?:Current)?(?:User|Ownership|Owner|Roles?|Permissions?|Member(?:ship)?)$/

export function isAuthHelper(name: string, source: string | undefined): boolean {
  if (saysNoAuth(name)) return false
  return saysAuth(name) || WITH_CALLER.test(name) || (/^with[A-Z0-9_$]/.test(name) && source !== undefined && saysAuth(source))
}

// Middleware that's called what it does without the word auth: protect, isAdmin, checkJwt, adminOnly
const GUARD = /^(?:protect(?:ed)?(?:Route)?|guard|is(?:LoggedIn|SignedIn|Admin|Owner|User)|(?:admin|owner|user|member)s?Only|(?:check|verify|validate|decode|jwt|require|koa|express)?_?(?:jwt|token|apikey|api_key|login|bearer)(?:Auth|Check|Middleware|Guard|Required)?|(?:has|check|require|allow|restrict)_?\w*(?:roles?|permissions?|admin|to)|(?:bearer|basic)Auth)$/i
// It says auth or session and checks nothing: a session store, a limit on tries, the login routes
const NO_GUARD = /^(?:session|cookieSession|expressSession|sessionMiddleware|sessions)$|(?:limit(?:er)?|routes?|router|controller|options|config|plugin|cors)$/i
// Finds out who's calling and lets everyone through: Clerk's leaves the rest to getAuth()
const ATTACHES = /^(?:clerkMiddleware|passport|initialize|attachUser|loadUser|optionalAuth|session|cookieSession|expressSession|sessionMiddleware|authMiddlewareOptional)$/
// Does something else, whatever it's called: upload.single('file'), validate(schema), morgan('dev')
const SOMETHING_ELSE = /(?:limit(?:er|s)?|throttle|routes?|router|controller|options|config|plugin|cors|csrf|csp|parser?|json|urlencoded|raw|text|static|cookies?|upload\w*|multer|single|array|fields|any|logger|logging|morgan|validat\w*|celebrate|sanitiz\w*|schema|helmet|headers?|compress(?:ion)?|gzip|etag|cache\w*|timing|timeout|metrics|trac\w+|telemetry|requestId|locale|i18n|poweredBy|proxy\w*|error\w*|notFound|async\w*|wrap\w*|catch\w*|handle\w*)$/i

/** What middleware in front of a route does about who's calling, by its name. `unknown` where that says nothing */
export function guards(middleware: Node): 'checks' | 'attaches' | 'nothing' | 'unknown' {
  let node = unwrapExpression(middleware)
  // requireRole('admin'), passport.authenticate('jwt'), auth.required
  if (node.type === 'CallExpression') node = unwrapExpression(node.callee)
  const names: string[] = []
  while (node.type === 'MemberExpression') {
    if (node.property.type === 'Identifier') names.push(node.property.name)
    node = unwrapExpression(node.object)
    // jwt({ secret }).unless({ path: ['/login'] })
    if (node.type === 'CallExpression') node = unwrapExpression(node.callee)
  }
  if (node.type === 'Identifier') names.push(node.name)
  // The end of a name says what it is, and a name can be as long as the file
  names.forEach((name, i) => { names[i] = name.slice(-80) })
  // gate.handle, new Gate().use: the method says nothing, what it's a method of may
  if (unwrapExpression(middleware).type === 'MemberExpression' && /^(?:handle|use|run|execute|middleware)$/.test(names[0])) names.shift()
  const [name] = names
  if (!name) return 'unknown'
  if (ATTACHES.test(name)) return 'attaches'
  if (NO_GUARD.test(name)) return 'nothing'
  if (names.some(n => !saysNoAuth(n) && !NO_GUARD.test(n) && (saysAuth(n) || GUARD.test(n) || INSISTS.test(n) || (LOOKS_AT.test(n) && !/Request$/.test(n))))) return 'checks'
  if (nameWords(name).some(word => /^(?:jwt|authenticated)$/i.test(word))) return 'checks'
  return SOMETHING_ELSE.test(name) || SOMETHING_ELSE.test(names[names.length - 1]) ? 'nothing' : 'unknown'
}
