import type { Node, Program } from '@babel/types'
import { blankNodes, subtreeContains, unwrapExpression } from './ast.js'
import { nameWords, saysAuth, saysNoAuth } from './patterns.js'
import { calledName } from './values.js'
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
  /cookies\(\).*auth/s,
]

// Calls that check who's asking, which the patterns above don't know. By the whole name, in the
// handler's own code or in what it calls in the file, so a mention elsewhere doesn't count.
// A check: requireUser(), verifySession(req), checkAuth(req), assertAdmin(), validateRequest()
const CHECKS_CALLER = /^(?:require|assert|ensure|must|check|verify|validate|enforce|guard|protect)\w*(?:User|Admin|Owner(?:ship)?|Roles?|Permissions?|Member(?:ship)?|Access|LoggedIn|SignedIn|Auth|Authenticated|Authorized|Authorization|Session|Request|ApiKey|Token|Signature)(?:OrThrow|OrRedirect|FromRequest)?$|^(?:authorize|authorise)\w*$/
// ...not of what was sent: validateRequest(schema, body), checkUserInput() and verifyUserEmail() check that
const LOOKS_UP_CALLER = /^(?:current(?:User|Session)|(?:get|fetch|load|read|use|decrypt|find)(?:Current|LoggedIn|Authenticated|Authed|Signed|SignedIn|Session|Server|App|Request|Active)?(?:User|Viewer|Me|Member|Session)(?:Id|Session)?(?:From(?:Request|Req|Server|Session|Cookies?|Headers?|Token))?(?:OrThrow|OrRedirect|OrFail|OrNull)?)$/
// What a look-up of the caller is handed, if anything: getUser(req), getSession(await cookies())
const REQUEST_NAME = /^(?:_?req|_?request|headers?|cookies?|cookieStore|ctx|context|c|event)$/
// A header or a query value that only a caller with the secret can send
const SECRET_NAME = /secret|api[-_]?key|token|signature|hmac|password/i

/** Whether a call asks who's calling: a check by its name, or a look-up of the caller */
export function checksCaller(node: Node): boolean {
  if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return false
  const name = calledName(node)
  const fromRequest = node.arguments.every((argument) => {
    let arg = unwrapExpression(argument)
    if (arg.type === 'CallExpression') arg = unwrapExpression(arg.callee)
    while (arg.type === 'MemberExpression') arg = arg.object
    return arg.type === 'Identifier' && REQUEST_NAME.test(arg.name)
  })
  if (LOOKS_UP_CALLER.test(name)) return fromRequest
  // sessionProject(c), authContext(req): handed the request, it can only read from it who's calling
  if (saysAuth(name) && fromRequest && node.arguments.length > 0 && !/^(?:create|set|start|save|make|new|init|destroy|delete|clear|end|remove)/.test(name)) return true
  if (CHECKS_CALLER.test(name)) return fromRequest || !/(?:Request|Token|User|Access)$/.test(name) || /^(?:require|assert|enforce)/.test(name)
  // headers.get('x-cron-secret'), searchParams.get('token')
  const [key] = node.arguments
  if (name !== 'get' && name !== 'header') return false
  if (key?.type !== 'StringLiteral' || !SECRET_NAME.test(key.value)) return false
  return subtreeContains(node.callee, n => n.type === 'Identifier' && /^(?:headers|header|searchParams|req|request)$/.test(n.name))
}

// Uses who's calling, which only a check before it can have set: req.user, c.get('user')
const USES_CALLER = /\breq(?:uest)?\.(?:user|auth|session|userId|currentUser|account)\b|\bc(?:tx)?\.(?:get|var)\b\W{0,3}(?:user|session|auth|jwtPayload|userId)|\bctx\.state\.(?:user|auth|session)|\bres\.locals\.(?:user|session|auth)/
// A header only a caller with the secret can send: req.headers['x-api-key']
const SECRET_HEADER = /\.headers\s*\[\s*['"`][\w-]*(?:secret|api-?key|token|signature)[\w-]*['"`]\s*\]/i
// Takes a password, to sign someone up, in or unlock something. That's how someone says who they are
const TAKES_PASSWORD = /\bbody\??\.password\b|\b(?:bcrypt|argon2|scrypt)\b|\b(?:hash|verify|compare|check)\w*Password\s*\(/

/**
 * Whether code asks who's calling: itself, or through the functions of the file it calls. Read
 * from the code alone, so a comment that says to add auth() isn't one
 *
 * @param more patterns a rule knows besides AUTH_PATTERNS
 */
export function callerChecks(file: FileContext, program: Program, more: RegExp[] = []): (code: Node) => boolean {
  const source = blankNodes(file.content, file.ast?.comments ?? [])
  const functions = new Map<string, Node>()
  for (const st of program.body) {
    const decl = st.type === 'ExportNamedDeclaration' || st.type === 'ExportDefaultDeclaration' ? st.declaration : st
    if (decl?.type === 'FunctionDeclaration' && decl.id) functions.set(decl.id.name, decl)
    if (decl?.type === 'VariableDeclaration') {
      for (const d of decl.declarations) if (d.id.type === 'Identifier' && d.init && /Function/.test(unwrapExpression(d.init).type)) functions.set(d.id.name, d.init)
    }
  }
  const known = new Map<Node, boolean>()
  const asks = (code: Node): boolean => {
    const before = known.get(code)
    if (before !== undefined) return before
    known.set(code, false) // Until it's read: a function that calls itself adds nothing
    const text = source.slice(code.start ?? 0, code.end ?? 0)
    const answer = AUTH_PATTERNS.some(p => p.test(text)) || more.some(p => p.test(text)) || USES_CALLER.test(text) || SECRET_HEADER.test(text) || TAKES_PASSWORD.test(text) || subtreeContains(code, (node) => {
      if (checksCaller(node)) return true
      if (node.type !== 'CallExpression' || node.callee.type !== 'Identifier') return false
      const called = functions.get(node.callee.name)
      return called !== undefined && asks(called)
    })
    known.set(code, answer)
    return answer
  }
  return asks
}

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
const GUARD = /^(?:protect(?:ed)?|guard|is(?:LoggedIn|SignedIn|Admin|Owner|User)|(?:admin|owner|user|member)s?Only|(?:check|verify|validate|decode|jwt|require)?_?(?:jwt|token|apikey|api_key|login|bearer)(?:Auth|Check|Middleware|Guard|Required)?|(?:has|check|require|allow|restrict)_?\w*(?:roles?|permissions?|admin|to)|(?:bearer|basic)Auth)$/i
// It says auth or session and checks nothing: a session store, a limit on tries, the login routes
const NO_GUARD = /^(?:session|cookieSession|expressSession|sessionMiddleware|sessions)$|(?:limit(?:er)?|routes?|router|controller|options|config|plugin|cors)$/i
// Finds out who's calling and lets everyone through: Clerk's leaves the rest to getAuth()
const ATTACHES = /^(?:clerkMiddleware|passport|initialize|attachUser|loadUser|optionalAuth|session|cookieSession|expressSession|sessionMiddleware|authMiddlewareOptional)$/

/** What middleware in front of a route does about who's calling, by its name */
export function guards(middleware: Node): 'checks' | 'attaches' | 'nothing' {
  let node = unwrapExpression(middleware)
  // requireRole('admin'), passport.authenticate('jwt'), auth.required
  if (node.type === 'CallExpression') node = unwrapExpression(node.callee)
  const names: string[] = []
  while (node.type === 'MemberExpression') {
    if (node.property.type === 'Identifier') names.push(node.property.name)
    node = unwrapExpression(node.object)
  }
  if (node.type === 'Identifier') names.push(node.name)
  const [name] = names
  if (!name) return 'nothing'
  if (ATTACHES.test(name)) return 'attaches'
  if (NO_GUARD.test(name)) return 'nothing'
  if (names.some(n => !saysNoAuth(n) && !NO_GUARD.test(n) && (saysAuth(n) || GUARD.test(n) || CHECKS_CALLER.test(n)))) return 'checks'
  return nameWords(name).some(word => /^(?:jwt|authenticated)$/i.test(word)) ? 'checks' : 'nothing'
}
