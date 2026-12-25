import type { Node, Program } from '@babel/types'
import { blankNodes, subtreeContains, unwrapExpression } from './ast.js'
import { nameWords, saysAuth, saysNoAuth } from './patterns.js'
import type { Modules } from './modules.js'
import { calledName, pathOf, readValues } from './values.js'
import { work } from './work.js'
import type { Values } from './values.js'
import type { FileContext } from '../types.js'

// Whether code asks who's calling, for the rules that read a route's handler.

// Patterns that indicate auth is being checked
export const AUTH_PATTERNS = [
  /getServerSession\s*\(/,
  /getSession\s*\(/,
  /\.auth\.getUser\s*\(/,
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

// Calls that check who's asking, which the patterns above don't know. By the whole name, in the
// handler's own code or in what it calls, so a mention elsewhere doesn't count
const WHOM = '(?:User|Admin|Owner(?:ship)?|Roles?|Permissions?|Member(?:ship)?|Access|LoggedIn|SignedIn|Auth|Authenticated|Authorized|Authorization|Session|ApiKey|Token|Signature)(?:OrThrow|OrRedirect|FromRequest)?'
// Stops who may not: requireUser(), assertAdmin(), ensureAuthenticated()
const INSISTS = new RegExp(`^(?:require|assert|ensure|must|enforce)\\w*${WHOM}$|^(?:authorize|authorise)\\w*$`)
// Looks at one thing or another: verifySession(req) at who's calling, validateRole(role) at what was
// sent. validateRequest() can be either
const LOOKS_AT = new RegExp(`^(?:check|verify|validate|guard|protect)\\w*(?:${WHOM}|Request)$`)
const LOOKS_UP_CALLER = /^(?:current(?:User|Session)|(?:get|fetch|load|read|use|decrypt|find)(?:Current|LoggedIn|Authenticated|Authed|Signed|SignedIn|Session|Server|App|Request|Active)?(?:User|Viewer|Me|Member|Session)(?:Id|Session)?(?:From(?:Request|Req|Server|Session|Cookies?|Headers?|Token))?(?:OrThrow|OrRedirect|OrFail|OrNull)?)$/
const REQUEST_NAME = /^(?:_?req|_?request|headers?|cookies?|cookieStore|ctx|context|c|event)$/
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
const CARRIES_CALLER = /^(?:(?:req|request|ctx|c|context|event|res)(?:\.(?:state|locals|var|raw))?|locals|Astro\.locals)$/
const UNAUTHORIZED = /^(?:un-?authori[sz]ed|unauthenticated|not (?:logged|signed) in|(?:log|sign) in (?:first|required)|(?:login|authentication) required)\b/i
const FORBIDDEN = /^forbidden\b|\baccess denied\b|\bnot (?:allowed|authori[sz]ed|permitted) to\b|\bpermission/i
// What an `if` in front of a 401 looks at that isn't who's calling
const NOT_WHO = /^(?:process|e|err|error|ex|exception|cause|reason|r|res|resp|response|result|status|code|statusCode|key|apiKey)$/
// How many functions deep, each calling the next, a check is followed
const MAX_CALLS = 40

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
    return /(?:Token|ApiKey|Signature)$/.test(name) || args.some(a => kindOfArgument(a, values) === 'payload') ? 'no' : 'yes'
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

/** A password in a body is what someone sends to be kept as often as to be checked */
const isInBody = (node: Node): boolean => /\.body\.\w+$/.test(pathOf(node))

/** process.env.CRON_SECRET, `Bearer ${process.env.CRON_SECRET}`, env.ADMIN_TOKEN */
const isSecretEnv = (node: Node): boolean => subtreeContains(node, n => n.type === 'MemberExpression' && n.property.type === 'Identifier' &&
  SECRET_ENV.test(n.property.name) && /^[A-Z][A-Z\d_]*$/.test(n.property.name))

/** Reads who's calling off the request, which a check in front of the handler put there */
function usesCaller(node: Node, parent: Node | null, values: Values): boolean {
  // const event = await req.json(): what was sent, whatever it's called
  const isSet = (from: Node) => {
    let root = unwrapExpression(from)
    while (root.type === 'MemberExpression') root = unwrapExpression(root.object)
    return (values.bindingOf(root)?.values.length ?? 0) > 0
  }
  if (node.type === 'MemberExpression' && node.property.type === 'Identifier' && !node.computed && CALLER.test(node.property.name)) {
    // Not where it's set
    return CARRIES_CALLER.test(pathOf(node.object)) && !isSet(node.object) && !(parent?.type === 'AssignmentExpression' && parent.left === node)
  }
  // const { user } = req
  if (node.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern' && node.init && CARRIES_CALLER.test(pathOf(node.init)) && !isSet(node.init)) {
    return node.id.properties.some(p => p.type === 'ObjectProperty' && p.key.type === 'Identifier' && CALLER.test(p.key.name))
  }
  // Hono's c.get('user')
  if (node.type !== 'CallExpression' || calledName(node) !== 'get') return false
  const [key] = node.arguments
  const callee = unwrapExpression(node.callee)
  return key?.type === 'StringLiteral' && CALLER.test(key.value) && callee.type === 'MemberExpression' && /^(?:c|ctx|context)$/.test(pathOf(callee.object))
}

/** Reads code for whether it asks who's calling. `depth` is how many functions it was followed through */
export type Asks = (code: Node, depth?: number) => Answer

const NO_MORE: RegExp[] = []
const asksByFile = new WeakMap<FileContext, Map<RegExp[], Asks>>()

/** The same reader for every rule, once per file and list of patterns (`more`, as callerChecks has it) */
export function asksOf(file: FileContext, modules?: Modules, more: RegExp[] = NO_MORE): Asks {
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
 * @param more patterns a rule knows besides AUTH_PATTERNS
 * @param modules the project's other files, for the helpers and the middleware they export
 */
function callerChecks(file: FileContext, program: Program, more: RegExp[], modules?: Modules): Asks {
  let source: string | undefined
  const patterns = [...AUTH_PATTERNS, ...more]
  const known = new Map<Node, Answer>()

  const asks: Asks = (code, depth = 0) => {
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
  }

  /** The function a call runs, where the project has it, and what that asks */
  const askCalled = (callee: Node, depth: number): Answer | undefined => {
    const values = readValues(program)
    callee = unwrapExpression(callee)
    const own = callee.type === 'Identifier' ? values.functionOf(callee) : undefined
    if (own) return asks(own, depth + 1)
    const imported = modules && values.importedAs(callee)
    const found = imported && modules.find(file.relativePath, imported.source, imported.name)
    return found && found.file.ast && isCode(found.node) ? asksOf(found.file, modules, more)(found.node, depth + 1) : undefined
  }

  const read = (code: Node, depth: number): Answer => {
    source ??= blankNodes(file.content, file.ast?.comments ?? [])
    const text = source.slice(code.start ?? 0, code.end ?? 0)
    work(text.length / 20)
    if (patterns.some(p => p.test(text))) return 'yes'
    const values = readValues(program)
    let best: Answer = 'no'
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
        // timingSafeEqual(secret, expected), isValidApiKey(key)
        if (COMPARES.test(name) && (args.length > 1 || /key|token|secret|signature/i.test(name)) && args.some(isShown)) best = 'yes'
        // safeCompare(password, process.env.ADMIN_PASSWORD), and not validateInput(email, password)
        if (/compare|equal/i.test(name) && args.some(isSent) && args.some(a => !isSent(a) && !values.isTyped(a))) best = 'yes'
      } else if ((node.type === 'IfStatement' || node.type === 'ConditionalExpression') && refuses(node)) {
        if (asksInTest(node.test, values)) best = surer(best, 'likely')
      } else if (node.type === 'StringLiteral' || node.type === 'TemplateElement') {
        const said = node.type === 'StringLiteral' ? node.value : node.value.raw
        if (parent?.type !== 'BinaryExpression' && said.length < 80 && FORBIDDEN.test(said)) best = surer(best, 'maybe')
      }
      if (best === 'no' && readsSecret(node) && !isInBody(node)) best = 'maybe'
      return best === 'yes'
    })
    return best
  }
  return asks
}

/** Whether an `if` turns someone away as not signed in: a 401, or a text that says so */
function refuses(node: Extract<Node, { type: 'IfStatement' | 'ConditionalExpression' }>): boolean {
  const says = (branch: Node | null | undefined) => !!branch && subtreeContains(branch, (n, parent) =>
    parent?.type !== 'BinaryExpression' && ((n.type === 'NumericLiteral' && n.value === 401) || (n.type === 'StringLiteral' && UNAUTHORIZED.test(n.value))))
  return says(node.consequent) || (node.type === 'ConditionalExpression' && says(node.alternate))
}

/**
 * Whether what an `if` looks at can be who's calling. Not what was sent (`if (!userId)` of a body),
 * a setting of the server's, a header anyone can write, an error or an upstream's status
 */
function asksInTest(test: Node, values: Values): boolean {
  return subtreeContains(test, (node, parent) => {
    if (node.type !== 'Identifier' || node.name === 'undefined') return false
    if (parent?.type === 'MemberExpression' && parent.property === node && !parent.computed) return false
    if (NOT_WHO.test(node.name) || values.isTyped(node)) return false
    const [set] = values.bindingOf(node)?.values ?? []
    if (!set) return !(parent?.type === 'MemberExpression' && values.isTyped(parent)) && !REQUEST_NAME.test(node.name)
    // const user = await db.user.findUnique({ where: { id: body.userId } }) is whoever they say
    const fromSent = subtreeContains(set.node, n => (n.type === 'Identifier' || n.type === 'MemberExpression') && values.isTyped(n))
    const fromCaller = subtreeContains(set.node, n => n.type === 'Identifier' && (REQUEST_NAME.test(n.name) || /cookie|session|auth|token|jwt/i.test(n.name)))
    const readsHeader = /^(?:get|header)$/.test(calledName(set.node)) || pathOf(set.node) !== ''
    return !readsHeader && !isServerSetting(set.node) && !(fromSent && !fromCaller)
  })
}

const isServerSetting = (node: Node): boolean => subtreeContains(node, n => n.type === 'MemberExpression' && pathOf(n).startsWith('process.env'))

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
  const [name] = names
  if (!name) return 'unknown'
  if (ATTACHES.test(name)) return 'attaches'
  if (NO_GUARD.test(name)) return 'nothing'
  if (names.some(n => !saysNoAuth(n) && !NO_GUARD.test(n) && (saysAuth(n) || GUARD.test(n) || INSISTS.test(n) || (LOOKS_AT.test(n) && !/Request$/.test(n))))) return 'checks'
  if (nameWords(name).some(word => /^(?:jwt|authenticated)$/i.test(word))) return 'checks'
  return SOMETHING_ELSE.test(name) || SOMETHING_ELSE.test(names[names.length - 1]) ? 'nothing' : 'unknown'
}
