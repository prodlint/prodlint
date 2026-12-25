import type { Node } from '@babel/types'
import { subtreeContains, unwrapExpression, walkAST } from './ast.js'
import { asksOf, guards, isCode } from './auth-calls.js'
import type { Binding } from './scopes.js'
import { calledName, readValues } from './values.js'
import type { Asks } from './auth-calls.js'
import type { Exported, Modules } from './modules.js'
import { isTestFile } from './patterns.js'
import { packageFolderOf } from './package-scope.js'
import { limitEach, withLimit, work } from './work.js'
import type { FileContext, ProjectContext } from '../types.js'

// The routes a file adds to an Express, Hono, Fastify, Koa or similar app, wherever the file is:
// app.post('/users', requireUser, handler). Next.js routes are files, which isApiRoute() finds.

export interface ServerRoute {
  /** POST, or ALL for app.all() */
  method: string
  /** As this file has it, '/users/:id': a router can be mounted under more */
  path: string
  line: number
  /** Its function, or null when that's out of sight: router.post('/', users[name]) */
  handler: Node | null
  /** The other file its function is in: router.post('/', users.create) */
  elsewhere?: FileContext
  /** What the middleware in front of it does about who's calling: in this file, and where its router is mounted */
  guard: Guard
  /** The middleware between its path and its handler */
  middleware: Node[]
}

/** `attaches`: it finds out who's calling and stops no one, or what it does is out of sight */
export type Guard = 'checks' | 'attaches' | 'nothing'

const SERVER_PACKAGE = /^(?:express|express-promise-router|fastify|hono(?:\/.*)?|@hono\/zod-openapi|koa|koa-router|@koa\/router|polka|restify|elysia|itty-router|find-my-way)$/
// What makes an app or a router, and not express.json() or Fastify's plugins
const MAKES_APP = /^(?:express|router|hono|openapihono|fastify|elysia|koa|koarouter|polka|restify|createserver|autorouter|ittyrouter|promiserouter)$/i
// What a function that's handed the app calls it: module.exports = (app) => { app.get(…) }
const APP_NAME = /^(?:_?app|router|server|fastify|instance|api)$/
const METHOD = /^(?:get|head|post|put|patch|delete|del|all)$/
const HOOK = /^(?:onRequest|preHandler|preValidation|preParsing|beforeHandle|onBeforeHandle|middleware)$/
// A package that's about who's calling: express-jwt, @clerk/express, firebase-admin
const AUTH_PACKAGE = /(?:^|[-_/@])(?:auth\w*|jwt|oauth2?|oidc|openid\w*|passport\w*|clerk\w*|keycloak\w*|okta|cognito|supertokens|better-auth|workos|stytch|firebase-admin|lucia|bearer\w*)(?:$|[-_/])/i
// Only finds out who's calling: session({ secret }), passport.initialize(), clerkMiddleware()
const FINDS_OUT = /^(?:express-session|cookie-session|client-sessions|koa-session|koa-generic-session|passport|koa-passport|hono-sessions|@clerk\/(?:express|fastify|hono)|@hono\/clerk-auth)$/
const RANK = { nothing: 0, attaches: 1, checks: 2 } as const
// The longest path a check's prefix is looked for in, by its segments
const MAX_SEGMENTS = 30
// How many routers deep a router is mounted
const MAX_MOUNTS = 8
const MAX_STEPS = 5_000_000
const strongest = (a: Guard, b: Guard): Guard => (RANK[a] >= RANK[b] ? a : b)

const isFunction = (node: Node) =>
  node.type === 'ArrowFunctionExpression' || node.type === 'FunctionExpression' || node.type === 'FunctionDeclaration'

// A route that production turns away: if (process.env.NODE_ENV === 'production') return res.status(404).end()
export const DEVELOPMENT_ONLY = /\bNODE_ENV\s{0,5}===?\s{0,5}['"]production['"]/

/** Whether a package makes a server that readServerRoutes can read */
export const isServerPackage = (name: string): boolean => SERVER_PACKAGE.test(name)

const NAMES_SERVER = /\b(?:express|fastify|hono|koa|polka|restify|elysia|itty-router)\b/i
// Adds the files of a folder as routes, to an app that its command line makes
const AUTOLOADS = /^(?:@fastify\/autoload|fastify-autoload|express-file-routing|express-fs-routes|@hono\/vite-dev-server)$/

/** Whether a file has anything for readServerRoutes to read, by its text alone */
export function mayServe(content: string): boolean {
  return /\.(?:get|post|put|patch|delete|del|all|route|use|addHook|register)\s{0,20}(?:<[^>()]{0,300}>)?\s{0,20}\(/.test(content) &&
    (NAMES_SERVER.test(content) || /\b(?:app|router|server|instance)\b/i.test(content))
}

/** What a project's files put in front of each other's routes */
export interface Servers {
  modules: Modules
  /**
   * The check in front of a file's route where its router is mounted: app.use('/api', requireUser,
   * usersRouter). `nothing` when the file that mounts it shows there's none, undefined when no
   * file is seen to mount it
   */
  guardOver(relativePath: string, route: string): Guard | undefined
  /**
   * Whether a router no file is seen to mount may have a check in front of it: its package has one in
   * front of every route of its app, or has no app, and is a library whose user mounts it
   */
  mayGuard(relativePath: string): boolean
  /**
   * Whether a file took too much to read for what it puts in front of the others' routes. They're
   * judged as if it put nothing there, so auth-checks has to say so
   */
  failed(file: FileContext): boolean
}

export function readServers(sources: FileContext[], modules: Modules, project: Pick<ProjectContext, 'packageScopes'>): Servers {
  let mounts: Map<string, { from: string; guard: Mount['guard'] }[]> | undefined
  const guarded = new Set<string>()
  const apps = new Set<string>()
  const unread = new Set<string>()
  const failed = new Set<FileContext>()
  // const app = express(); registerRoutes(app); app.listen(5000) adds no route of its own
  const mayMount = (file: FileContext) => !!file.ast && (mayServe(file.content) || NAMES_SERVER.test(file.content)) && !isTestFile(file.relativePath)

  const readAll = () => {
    mounts = new Map()
    const limit = limitEach(MAX_STEPS, sources)
    for (const file of sources) {
      if (!mayMount(file)) continue
      try {
        // Not out of what the rule that asked first may do on its own file
        const read = withLimit(limit(), () => readServerRoutes(file, asksOf(file, modules), true, modules))
        if (read.guardsAll) guarded.add(packageFolderOf(project, file.relativePath))
        if (read.makesApp) apps.add(packageFolderOf(project, file.relativePath))
        if (read.mountsUnseen) guarded.add(packageFolderOf(project, file.relativePath))
        for (const { file: mounted, guard } of read.mounts) {
          if (mounted === file) continue
          const places = mounts.get(mounted.relativePath)
          if (places) places.push({ from: file.relativePath, guard })
          else mounts.set(mounted.relativePath, [{ from: file.relativePath, guard }])
        }
      } catch {
        // What it puts in front of the others isn't known, so nothing counts as if it did
        failed.add(file)
        unread.add(packageFolderOf(project, file.relativePath))
      }
    }
  }

  // `left` ends files that mount each other, and a router mounted in hundreds of places
  const guardOver = (path: string, route: string, left: { steps: number }, depth = 0): Guard | undefined => {
    if (!mounts) readAll()
    const places = mounts!.get(path)
    if (!places || depth > MAX_MOUNTS) return undefined
    let weakest: Guard = 'checks'
    for (const place of places) {
      if (--left.steps < 0) return 'nothing'
      const { guard, path: full } = place.guard(route)
      const all = guard === 'checks' ? guard : strongest(guard, guardOver(place.from, full, left, depth + 1) ?? 'nothing')
      // One place with no check in front leaves it open
      if (RANK[all] < RANK[weakest]) weakest = all
      if (weakest === 'nothing') break
    }
    return weakest
  }
  return {
    modules,
    guardOver: (path, route) => guardOver(path, route, { steps: 500 }),
    mayGuard(path) {
      if (!mounts) readAll()
      const folder = packageFolderOf(project, path)
      return !unread.has(folder) && (guarded.has(folder) || !apps.has(folder))
    },
    failed(file) {
      if (!mounts && mayMount(file)) readAll()
      return failed.has(file)
    },
  }
}

/** Another file's router, and what's in front of a route of it here, with the path the route has from here */
interface Mount {
  file: FileContext
  guard(route: string): { guard: Guard; path: string }
}

interface ServerFile {
  routes: ServerRoute[]
  /** The files whose routers this one mounts */
  mounts: Mount[]
  /** Whether it puts a check in front of every route of an app: app.use(requireUser) */
  guardsAll: boolean
  /** Whether it has a check in front of routers it doesn't name: router.use(require('./' + file)) */
  mountsUnseen: boolean
  /** Whether it makes the app itself, so that nothing outside of it can be in front of its routes */
  makesApp: boolean
}

/**
 * The server routes of a file, in the order they're added, and the other files' routers it mounts.
 *
 * @param asks what a function's own code asks
 * @param served whether the project has a server framework, for a file that's only handed the app
 * @param modules the project's other files, for the middleware and the handlers they export
 */
function readServerRoutes(file: FileContext, asks: Asks, served: boolean, modules?: Modules): ServerFile {
  const { program } = file.ast!
  const values = readValues(program)
  let importsServer = false
  let makesApp = false
  // this.router = express.Router(), or router = Router() of a class
  const fields = new Map<string, Node>()
  walkAST(program, (node) => {
    if (node.type === 'ImportDeclaration') {
      if (SERVER_PACKAGE.test(node.source.value)) importsServer = true
      if (AUTOLOADS.test(node.source.value)) makesApp = true
    }
    if (node.type === 'ClassProperty' && node.value && node.key.type === 'Identifier') fields.set(node.key.name, node.value)
    if (node.type === 'AssignmentExpression' && node.left.type === 'MemberExpression' && node.left.object.type === 'ThisExpression' && node.left.property.type === 'Identifier') fields.set(node.left.property.name, node.right)
  })

  /** The server package a name comes from, imported or required */
  const fromServer = (name: Node): boolean => {
    if (SERVER_PACKAGE.test(values.importOf(name) ?? '')) return true
    const value = values.bindingOf(name)?.values[0]?.node
    return value !== undefined && isRequire(value)
  }
  const isRequire = (node: Node): boolean => {
    node = unwrapExpression(node)
    if (node.type === 'MemberExpression') node = unwrapExpression(node.object)
    return node.type === 'CallExpression' && calledName(node) === 'require' && node.arguments[0]?.type === 'StringLiteral' && SERVER_PACKAGE.test(node.arguments[0].value)
  }

  /** The app an expression is, by the call that made it or the parameter it is, or null */
  const appOf = (node: Node, depth = 0): Binding | Node | null => {
    if (depth > 200) return null
    node = unwrapExpression(node)
    if (node.type === 'Identifier') {
      const binding = values.bindingOf(node)
      if (!binding) return null
      const [value] = binding.values
      if (value) return appOf(value.node, depth + 1)
      // A parameter
      return (importsServer || served) && APP_NAME.test(node.name) && !values.importOf(node) ? binding : null
    }
    if (node.type === 'MemberExpression' && node.object.type === 'ThisExpression' && node.property.type === 'Identifier') {
      const field = fields.get(node.property.name)
      return field ? appOf(field, depth + 1) : null
    }
    if (node.type !== 'CallExpression' && node.type !== 'NewExpression') return null
    const callee = unwrapExpression(node.callee)
    if (callee.type === 'Identifier' && MAKES_APP.test(callee.name) && fromServer(callee)) return node
    if (isRequire(callee)) return node
    if (callee.type !== 'MemberExpression' || callee.property.type !== 'Identifier') return null
    if (/^(?:Router|createServer)$/.test(callee.property.name) && callee.object.type === 'Identifier' && fromServer(callee.object)) return node
    if (/^(?:json|static|urlencoded|raw|text)$/.test(callee.property.name)) return null
    // new Hono().use(…).post(…)
    return node.type === 'CallExpression' ? appOf(callee.object, depth + 1) : null
  }

  /** The function an argument is, or wraps: asyncHandler(async (req, res) => …), in this file or another */
  const functionOf = (node: Node): { code: Node; elsewhere?: FileContext } | null => {
    node = unwrapExpression(node)
    if (isFunction(node)) return { code: node }
    // Once: the same wrapped handler can be a thousand routes'. None while it's read, which ends a name that leads back to itself
    const before = functionsKnown.get(node)
    if (before !== undefined) return before
    work()
    functionsKnown.set(node, null)
    const found = readFunction(node)
    functionsKnown.set(node, found)
    return found
  }
  const functionsKnown = new Map<Node, { code: Node; elsewhere?: FileContext } | null>()
  const readFunction = (node: Node): { code: Node; elsewhere?: FileContext } | null => {
    if (node.type === 'Identifier' || node.type === 'MemberExpression') {
      const found = lookUp(node)
      if (found) return isFunction(found.node) || found.node.type === 'ObjectMethod' ? { code: found.node, elsewhere: found.file } : found.node.type === 'CallExpression' ? wrapped(found) : null
      // users.create and new UserController().create of an object in the file
      if (node.type === 'MemberExpression') return node.property.type === 'Identifier' && node.property.name === 'bind' ? functionOf(node.object) : null
      const binding = values.bindingOf(node)
      if (!binding) return null
      const own = values.functionOf(node)
      return own ? { code: own } : binding.values[0] ? functionOf(binding.values[0].node) : null
    }
    if (node.type !== 'CallExpression') return null
    for (const argument of [...node.arguments].reverse()) {
      const found = functionOf(argument)
      if (found) return found
    }
    return null
  }
  const lookUp = (node: Node): Exported | undefined => {
    const imported = modules && values.importedAs(node)
    return imported && modules.find(file.relativePath, imported.source, imported.name)
  }
  // export const create = asyncHandler(async (req, res) => …)
  const wrapped = ({ file: elsewhere, node }: Exported): { code: Node; elsewhere: FileContext } | null => {
    const code = (node as { arguments: Node[] }).arguments.map(unwrapExpression).reverse().find(isFunction)
    return code ? { code, elsewhere } : null
  }

  /** What a function of this file or another does in front of a route, by its code. A 401 of its own is a check */
  const guardByCode = (code: Node, elsewhere?: FileContext): Guard => {
    let guard = codesKnown.get(code)
    if (!guard) codesKnown.set(code, guard = readGuardCode(code, elsewhere))
    return guard
  }
  const codesKnown = new Map<Node, Guard>()
  const readGuardCode = (code: Node, elsewhere?: FileContext): Guard => {
    // module.exports = (app) => { app.get(…) } adds routes, and may add checks to them
    const [first] = (code as unknown as { params?: Node[] }).params ?? []
    if (first?.type === 'Identifier' && APP_NAME.test(first.name)) return 'nothing'
    const answer = (elsewhere && modules ? asksOf(elsewhere, modules) : asks)(code)
    if (answer === 'yes' || answer === 'likely') return 'checks'
    // It turns people away, by something this can't tell
    return answer === 'maybe' || subtreeContains(code, n => n.type === 'NumericLiteral' && n.value === 401) ? 'attaches' : 'nothing'
  }

  // Each once: a list of lists of lists is as long as its lengths multiplied
  const guardsKnown = new Map<Node, Guard>()
  const guardOf = (node: Node, depth = 0): Guard => {
    node = unwrapExpression(node)
    if (depth > 10) return 'nothing'
    const before = guardsKnown.get(node)
    if (before) return before
    work()
    const guard = readGuard(node, depth)
    guardsKnown.set(node, guard)
    return guard
  }
  const readGuard = (node: Node, depth: number): Guard => {
    if (node.type === 'ArrayExpression') return node.elements.reduce<Guard>((all, e) => (e ? strongest(all, guardOf(e, depth + 1)) : all), 'nothing')
    if (node.type === 'SpreadElement') return guardOf(node.argument, depth + 1)
    if (isFunction(node)) return guardByCode(node)
    if (node.type === 'StringLiteral' || node.type === 'ObjectExpression') return 'nothing'
    const named = guards(node)
    // requireRole('admin') is what requireRole() makes, and require('./auth') is that file
    const callee = node.type === 'CallExpression' && calledName(node) !== 'require' ? unwrapExpression(node.callee) : node
    let found = lookUp(callee)
    const own = callee.type === 'Identifier' ? values.functionOf(callee) : undefined
    // A router of another file isn't a check, whatever it's called: app.use('/api/auth', auth)
    if (found && makesRouter(found)) return 'nothing'
    // Something this can't read, which leaves the name
    if (found && !isCode(found.node)) found = undefined
    if (found || own) {
      const guard = found ? guardByCode(found.node, found.file) : guardByCode(own!)
      if (guard !== 'nothing') return guard
      // Its code may hand it on to something this can't read. validateUser() looks at the body
      return named === 'checks' && !/^valid/i.test(calledName(node) || (callee.type === 'Identifier' ? callee.name : '')) ? 'attaches' : 'nothing'
    }
    // A store of sessions, or Clerk's middleware, turns no one away: the handler has to ask, and it's read
    if (named === 'attaches' && !(node.type === 'CallExpression' && node.arguments.some(a => isFunction(unwrapExpression(a)))) && FINDS_OUT.test(values.importedAs(callee.type === 'MemberExpression' ? callee.object : callee)?.source ?? '')) return 'nothing'
    if (named === 'checks' || named === 'attaches') return named
    // const guard = requireRole('admin')
    const value = node.type === 'Identifier' ? values.bindingOf(node)?.values[0]?.node : undefined
    if (value) return appOf(value) ? 'nothing' : guardOf(value, depth + 1)
    if (node.type === 'CallExpression') {
      // asyncHandler(async (req, res, next) => …), a check in a wrapper
      const inside = node.arguments.reduce<Guard>((all, a) => (isFunction(unwrapExpression(a)) || unwrapExpression(a).type === 'Identifier' ? strongest(all, guardOf(a, depth + 1)) : all), 'nothing')
      if (inside !== 'nothing') return inside
    }
    if (named === 'nothing') return 'nothing'
    // A package says what it's for. One of the project's files that can't be read may be a check
    const source = values.importedAs(callee)?.source
    if (source && !/^[.@~#]\/|^\.|^#/.test(source)) return AUTH_PACKAGE.test(source) ? 'checks' : 'nothing'
    return callee.type === 'Identifier' || callee.type === 'MemberExpression' ? 'attaches' : 'nothing'
  }
  // express.Router(), new Hono(), new Hono().get(…)
  const makesRouter = ({ node }: Exported): boolean => {
    for (let steps = 0; steps < 200; steps++) {
      node = unwrapExpression(node)
      if (node.type === 'NewExpression') return node.callee.type === 'Identifier' && MAKES_APP.test(node.callee.name)
      if (node.type !== 'CallExpression') return false
      if (MAKES_APP.test(calledName(node))) return true
      const callee = unwrapExpression(node.callee)
      if (callee.type !== 'MemberExpression') return false
      node = callee.object
    }
    return false
  }

  /** Fastify's and Elysia's options: { preHandler: [requireUser], schema }, written there or under a name */
  const optionsKnown = new Map<Node, Guard>()
  const guardOfOptions = (node: Node, depth = 0): Guard => {
    node = unwrapExpression(node)
    if (node.type === 'Identifier' && depth < 5) {
      const value = values.bindingOf(node)?.values[0]?.node
      return value ? guardOfOptions(value, depth + 1) : 'nothing'
    }
    if (node.type !== 'ObjectExpression') return 'nothing'
    const before = optionsKnown.get(node)
    if (before) return before
    work(node.properties.length)
    const guard = readOptions(node, depth)
    optionsKnown.set(node, guard)
    return guard
  }
  const readOptions = (node: Extract<Node, { type: 'ObjectExpression' }>, depth: number): Guard => {
    return node.properties.reduce<Guard>((all, p) => {
      if (p.type === 'SpreadElement') return strongest(all, guardOfOptions(p.argument, depth + 1))
      if (p.key.type !== 'Identifier' || !HOOK.test(p.key.name)) return all
      return strongest(all, p.type === 'ObjectMethod' ? guardByCode(p) : guardOf(p.value))
    }, 'nothing')
  }
  const isOptions = (node: Node): boolean => {
    node = unwrapExpression(node)
    return node.type === 'ObjectExpression' || (node.type === 'Identifier' && unwrapExpression(values.bindingOf(node)?.values[0]?.node ?? node).type === 'ObjectExpression')
  }

  const text = (node: Node | undefined): string | null =>
    node?.type === 'StringLiteral' ? node.value : node?.type === 'TemplateLiteral' ? node.quasis.map(q => q.value.cooked).join(':_').replace(/^:_(?=\/)/, '') : null

  const found: { at: number; app: Binding | Node; use?: { prefix: string; guard: Guard; mounted: FileContext[]; routers?: (Binding | Node)[]; unseen?: boolean }; route?: ServerRoute }[] = []

  /** The file a router or a plugin that's mounted is in: usersRouter, usersRouter.routes(), usersRoutes(deps) */
  const mountedFile = (node: Node): FileContext | undefined => {
    node = unwrapExpression(node)
    for (let steps = 0; steps < 10; steps++) {
      const imported = modules && values.importedAs(node)
      if (imported) {
        const module = modules.find(file.relativePath, imported.source, imported.name)?.file ?? modules.resolve(file.relativePath, imported.source)
        if (module) return mayServe(module.content) ? module : undefined
      }
      if (node.type === 'CallExpression') node = unwrapExpression(node.callee)
      else if (node.type === 'MemberExpression') node = unwrapExpression(node.object)
      else return undefined
    }
    return undefined
  }

  /** require('./' + file), and a name set to one or to an import() of one */
  const loadsUnseen = (node: Node): boolean => subtreeContains(node, (n) => {
    if (n.type === 'Identifier') return (values.bindingOf(n)?.values ?? []).some(({ node: value }) => value !== node && isUnseen(unwrapExpression(value)))
    return isUnseen(n)
  })
  const isUnseen = (n: Node): boolean => n.type === 'CallExpression' && (n.callee.type === 'Import' || calledName(n) === 'require') &&
    n.arguments[0]?.type !== 'StringLiteral'

  /** The app of this file that an argument is, or that its .routes() are of */
  const routerOf = (node: Node): Binding | Node | null => {
    node = unwrapExpression(node)
    const app = appOf(node)
    if (app || node.type !== 'CallExpression') return app
    const callee = unwrapExpression(node.callee)
    return callee.type === 'MemberExpression' ? appOf(callee.object) : null
  }

  // A router's checks are for its own routes, and it's mounted somewhere
  const isRouter = (app: Binding | Node): boolean =>
    'type' in app && /^(?:Router|router|KoaRouter|AutoRouter|IttyRouter)$/.test(app.type === 'NewExpression' && app.callee.type === 'Identifier' ? app.callee.name : calledName(app))

  walkAST(program, (node) => {
    if ((node.type === 'CallExpression' || node.type === 'NewExpression') && !makesApp && appOf(node) === node && !isRouter(node)) makesApp = true
    if (node.type !== 'CallExpression' || !node.loc) return
    const callee = unwrapExpression(node.callee)
    const args = node.arguments
    // usersRoutes(app), require('./routes/users')(app)
    if ((callee.type === 'Identifier' || callee.type === 'CallExpression') && args.length > 0) {
      const app = args[0].type === 'Identifier' ? appOf(args[0]) : null
      const mounted = app ? mountedFile(callee) : undefined
      if (app && mounted) found.push({ at: node.start ?? 0, app, use: { prefix: '', guard: 'nothing', mounted: [mounted] } })
      return
    }
    if (callee.type !== 'MemberExpression' || callee.property.type !== 'Identifier') return
    const name = callee.property.name
    // Where the method's name is, since a chain's calls all start in one place
    const at = callee.property.start ?? 0
    const line = callee.property.loc?.start.line ?? node.loc.start.line

    // Hono mounts with app.route('/users', users), Fastify with fastify.register(users)
    const mounts = name === 'register' || (name === 'route' && args.length === 2 && args[1].type !== 'ObjectExpression')
    if (name === 'use' || name === 'addHook' || mounts || HOOK.test(name)) {
      const app = appOf(callee.object)
      if (!app) return
      const path = name === 'addHook' ? null : text(args[0])
      const rest = args.filter(a => a.type !== 'StringLiteral' && a.type !== 'TemplateLiteral')
      const mounted = name === 'addHook' ? [] : rest.map(mountedFile).filter((f): f is FileContext => f !== undefined)
      // fastify.register(authPlugin): one that adds a hook may be a check for all of them
      const guard = name === 'register'
        ? (rest.some(a => guards(a) === 'checks') && !rest.some(a => { const f = lookUp(unwrapExpression(a)); return f && makesRouter(f) }) ? 'attaches' : 'nothing')
        : name === 'route' ? 'nothing' : rest.reduce<Guard>((all, a) => strongest(all, guardOf(a)), 'nothing')
      // app.use(router.routes()), app.route('/users', users) of this file
      const routers = rest.map(routerOf).filter((router): router is Binding | Node => router !== null && router !== app)
      found.push({ at, app, use: { prefix: path ?? '', guard, mounted, routers, unseen: rest.some(loadsUnseen) } })
      return
    }

    if (name === 'route' && args[0]?.type === 'ObjectExpression') {
      // fastify.route({ method: 'POST', url: '/users', preHandler, handler })
      const app = appOf(callee.object)
      if (!app) return
      const property = (key: RegExp) => {
        const p = (args[0] as Extract<Node, { type: 'ObjectExpression' }>).properties.find(p => p.type !== 'SpreadElement' && p.key.type === 'Identifier' && key.test(p.key.name))
        return p?.type === 'ObjectProperty' ? p.value : p?.type === 'ObjectMethod' ? p : undefined
      }
      const handler = property(/^handler$/)
      const code = handler ? (handler.type === 'ObjectMethod' ? { code: handler as Node, elsewhere: undefined } : functionOf(handler)) : null
      const route = { path: text(property(/^(?:url|path)$/)) ?? '', line, handler: code?.code ?? null, elsewhere: code?.elsewhere, guard: guardOfOptions(args[0]), middleware: [] }
      const methods = property(/^method$/)
      for (const method of methods?.type === 'ArrayExpression' ? methods.elements : [methods]) {
        const verb = text(method ?? undefined)
        if (verb) found.push({ at, app, route: { ...route, method: verb.toUpperCase() } })
      }
      return
    }

    if (!METHOD.test(name)) return
    // router.route('/users').all(requireUser).get(list).post(create), and router.post('/users', create)
    let on = unwrapExpression(callee.object)
    let before: Guard = 'nothing'
    for (let steps = 0; steps < 30 && on.type === 'CallExpression' && METHOD.test(calledName(on)) && text(on.arguments[0]) === null; steps++) {
      if (calledName(on) === 'all') before = on.arguments.reduce<Guard>((all, a) => strongest(all, guardOf(a)), before)
      on = unwrapExpression((unwrapExpression(on.callee) as { object: Node }).object)
    }
    const chained = on.type === 'CallExpression' && calledName(on) === 'route' ? on : null
    const path = chained ? text(chained.arguments[0]) : text(args[0])
    if (path === null || !/^(?:[/*:]|$)/.test(path)) return
    const handlers = chained ? args : args.slice(1)
    if (handlers.length === 0) return
    const app = appOf(chained ? (unwrapExpression(chained.callee) as { object: Node }).object : callee.object)
    if (!app) return

    const last = [...handlers].reverse().find(h => !isOptions(h)) ?? handlers[handlers.length - 1]
    const middleware = handlers.filter(handler => handler !== last)
    // app.all('/api/*', requireAuth) goes on to the routes after it, as app.use() does
    const alone = !isFunction(unwrapExpression(last)) || ((last as { params?: Node[] }).params?.length ?? 0) > 2
    const goesOn = name === 'all' && alone ? guardOf(last) : 'nothing'
    // In a chain it's read with the methods after it
    if (goesOn !== 'nothing' && chained) return
    if (goesOn !== 'nothing') {
      found.push({ at, app, use: { prefix: path, guard: goesOn, mounted: [] } })
      return
    }
    const own = guards(last) === 'checks' && last.type === 'CallExpression' ? 'checks' as Guard : 'nothing' as Guard
    const guard = middleware.reduce<Guard>((all, h) => strongest(all, isOptions(h) ? guardOfOptions(h) : guardOf(h)), strongest(own, before))
    const handler = functionOf(last)
    found.push({ at, app, route: { method: name === 'del' ? 'DELETE' : name.toUpperCase(), path, line, handler: handler?.code ?? null, elsewhere: handler?.elsewhere, guard, middleware } })
  })

  // A check covers what's added to the same app after it, under its path. For each path of an app,
  // where its first check is: a route looks its own path up part by part, however many checks there are
  const inFront = new Map<Binding | Node, Map<string, { checks: number; attaches: number }>>()
  const plain = (path: string) => path.replace(/:\w+/g, ':').replace(/\/?\*?$/, '')
  const over = (app: Binding | Node, path: string, at: number): Guard => {
    const checks = inFront.get(app)
    if (!checks) return 'nothing'
    let guard: Guard = 'nothing'
    const look = (prefix: string) => {
      work()
      const first = checks.get(prefix)
      if (first) guard = strongest(guard, first.checks < at ? 'checks' : first.attaches < at ? 'attaches' : 'nothing')
    }
    look('')
    const full = plain(path.slice(0, 1000))
    for (let i = 0, end = 0; i < MAX_SEGMENTS && end !== -1; i++) {
      end = full.indexOf('/', end + 1)
      look(end === -1 ? full : full.slice(0, end))
    }
    return guard
  }
  // Where each router of this file is mounted: app.use('/api', requireUser, router.routes())
  const mountedIn = new Map<Binding | Node, { app: Binding | Node; prefix: string; guard: Guard; at: number }[]>()
  const under = (prefix: string, path: string) => prefix.replace(/\/?\*?$/, '') + (path === '/' && prefix ? '' : path)
  const guardAt = (app: Binding | Node, path: string, at: number, left = { steps: 500 }, depth = 0): Guard => {
    const guard = over(app, path, at)
    const places = mountedIn.get(app)
    if (guard === 'checks' || !places || depth > MAX_MOUNTS) return guard
    let weakest: Guard = 'checks'
    for (const place of places) {
      // Past what's worth following, a router that's mounted everywhere counts as open
      if (--left.steps < 0) return guard
      const all = strongest(place.guard, guardAt(place.app, under(place.prefix, path), place.at, left, depth + 1))
      if (RANK[all] < RANK[weakest]) weakest = all
      // One place with no check in front of it leaves it open
      if (weakest === 'nothing') break
    }
    return strongest(guard, weakest)
  }

  const mounts: Mount[] = []
  let guardsAll = false
  let mountsUnseen = false
  found.sort((a, b) => a.at - b.at)
  for (const { app, use, at } of found) {
    if (!use) continue
    // A session store in front of them is no check
    if (use.unseen && strongest(use.guard, guardAt(app, use.prefix, at)) === 'checks') mountsUnseen = true
    for (const file of use.mounted) mounts.push({ file, guard: path => ({ guard: strongest(use.guard, guardAt(app, under(use.prefix, path), at)), path: under(use.prefix, path) }) })
    for (const router of use.routers ?? []) {
      const places = mountedIn.get(router)
      const place = { app, prefix: use.prefix, guard: use.guard, at }
      if (places) places.push(place)
      else mountedIn.set(router, [place])
    }
    if (use.guard === 'nothing') continue
    const prefix = plain(use.prefix)
    if (!inFront.has(app)) inFront.set(app, new Map())
    const checks = inFront.get(app)!
    const first = checks.get(prefix) ?? { checks: Infinity, attaches: Infinity }
    first[use.guard] = Math.min(first[use.guard], at)
    checks.set(prefix, first)
    if (use.guard === 'checks' && !isRouter(app) && (prefix === '' || /^\/(?:api|v\d+)(?:\/v\d+)?$/.test(prefix))) guardsAll = true
  }
  const routes = found.flatMap(({ app, route, at }) => (route ? [{ ...route, guard: route.guard === 'checks' ? route.guard : strongest(route.guard, guardAt(app, route.path, at)) }] : []))
  return { routes, mounts, guardsAll, mountsUnseen, makesApp }
}

/**
 * The routes of a file with the check in front of each, here and where its routers are mounted, and
 * whether one may be out of sight: a router no file is seen to mount, in a package that has a check
 */
export function serverRoutesOf(file: FileContext, project: ProjectContext): { routes: ServerRoute[]; maybeGuarded: boolean } {
  const before = routesByFile.get(file)
  if (before?.project === project) return before.read
  const read = readRoutesOf(file, project)
  routesByFile.set(file, { project, read })
  return read
}

/** Whether an Express, Hono, Fastify or Koa app's route is handled in a file, and not only added there */
export const handlesRoutes = (file: FileContext, project: ProjectContext, which: (route: ServerRoute) => boolean = () => true): boolean =>
  serverRoutesOf(file, project).routes.some(route => route.handler !== null && !route.elsewhere && which(route))

// Several rules ask
const routesByFile = new WeakMap<FileContext, { project: ProjectContext; read: ReturnType<typeof readRoutesOf> }>()

function readRoutesOf(file: FileContext, project: ProjectContext): { routes: ServerRoute[]; maybeGuarded: boolean } {
  if (!file.ast || !mayServe(file.content)) return { routes: [], maybeGuarded: false }
  const { servers } = project
  const { routes, makesApp } = readServerRoutes(file, asksOf(file, servers?.modules), project.servesRoutes === true, servers?.modules)
  let mounted = false
  const guarded = routes.map((route) => {
    const over = servers?.guardOver(file.relativePath, route.path)
    mounted ||= over !== undefined
    return over && over !== 'nothing' ? { ...route, guard: strongest(route.guard, over) } : route
  })
  return { routes: guarded, maybeGuarded: !mounted && !makesApp && servers?.mayGuard(file.relativePath) === true }
}
