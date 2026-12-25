import type { Node } from '@babel/types'
import { unwrapExpression, walkAST } from './ast.js'
import { guards } from './auth-calls.js'
import type { Binding } from './scopes.js'
import { calledName, readValues } from './values.js'

// The routes a file adds to an Express, Hono, Fastify, Koa or similar app, wherever the file is:
// app.post('/users', requireUser, handler). Next.js routes are files, which isApiRoute() finds.

export interface ServerRoute {
  /** POST, or ALL for app.all() */
  method: string
  /** As this file has it, '/users/:id': a router can be mounted under more */
  path: string
  line: number
  /** Its function, or null when that's in another file: router.post('/', users.create) */
  handler: Node | null
  /** What the middleware in front of it in this file does about who's calling */
  guard: Guard
}

type Guard = ReturnType<typeof guards>

const SERVER_PACKAGE = /^(?:express|express-promise-router|fastify|hono(?:\/.*)?|@hono\/zod-openapi|koa|koa-router|@koa\/router|polka|restify|elysia|itty-router|find-my-way)$/
// What makes an app or a router, and not express.json() or Fastify's plugins
const MAKES_APP = /^(?:express|router|hono|openapihono|fastify|elysia|koa|koarouter|polka|restify|createserver|autorouter|ittyrouter|promiserouter)$/i
// What a function that's handed the app calls it: module.exports = (app) => { app.get(…) }
const APP_NAME = /^(?:_?app|router|server|fastify|instance|api)$/
const METHOD = /^(?:get|head|post|put|patch|delete|del|all)$/
const HOOK = /^(?:onRequest|preHandler|preValidation|preParsing|beforeHandle|onBeforeHandle|middleware)$/
const RANK = { nothing: 0, attaches: 1, checks: 2 } as const
const strongest = (a: Guard, b: Guard): Guard => (RANK[a] >= RANK[b] ? a : b)

const isFunction = (node: Node) =>
  node.type === 'ArrowFunctionExpression' || node.type === 'FunctionExpression' || node.type === 'FunctionDeclaration'

/** Whether a package makes a server that readServerRoutes can read */
export const isServerPackage = (name: string): boolean => SERVER_PACKAGE.test(name)

/** Whether a file has anything for readServerRoutes to read, by its text alone */
export function mayServe(content: string): boolean {
  return /\.(?:get|post|put|patch|delete|del|all|route|use|addHook)\s*(?:<[^>()]*>)?\s*\(/.test(content) &&
    /\b(?:express|fastify|hono|koa|polka|restify|elysia|itty-router)\b|\b(?:app|router|server|instance)\b/i.test(content)
}

/**
 * The server routes of a file, in the order they're added, and whether it puts a check in front
 * of routes that may be another file's: app.use('/api', requireUser, usersRouter).
 *
 * @param asks whether a function's own code asks who's calling
 * @param served whether the project has a server framework, for a file that's only handed the app
 */
export function readServerRoutes(program: Node, asks: (code: Node) => boolean, served: boolean): { routes: ServerRoute[]; guardsOthers: boolean } {
  const values = readValues(program)
  const functions = new Map<Binding, Node>()
  let importsServer = false
  walkAST(program, (node) => {
    if (node.type === 'ImportDeclaration' && SERVER_PACKAGE.test(node.source.value)) importsServer = true
    if (node.type === 'FunctionDeclaration' && node.id) {
      const binding = values.bindingOf(node.id)
      if (binding) functions.set(binding, node)
    }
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

  /** The function an argument is, or wraps: asyncHandler(async (req, res) => …) */
  const functionOf = (node: Node, seen = new Set<Binding>()): Node | null => {
    node = unwrapExpression(node)
    if (isFunction(node)) return node
    if (node.type === 'Identifier') {
      const binding = values.bindingOf(node)
      if (!binding || seen.has(binding)) return null
      seen.add(binding)
      return functions.get(binding) ?? (binding.values[0] ? functionOf(binding.values[0].node, seen) : null)
    }
    if (node.type !== 'CallExpression') return null
    for (const argument of [...node.arguments].reverse()) {
      const found = functionOf(argument, seen)
      if (found) return found
    }
    return null
  }

  const guardOf = (node: Node): Guard => {
    node = unwrapExpression(node)
    if (node.type === 'ArrayExpression') return node.elements.reduce<Guard>((all, e) => (e ? strongest(all, guardOf(e)) : all), 'nothing')
    const named = isFunction(node) ? 'nothing' : guards(node)
    if (named === 'checks') return named
    const code = functionOf(node)
    return code && asks(code) ? 'checks' : named
  }

  /** Fastify's and Elysia's options: { preHandler: [requireUser], schema } */
  const guardOfOptions = (node: Node): Guard => {
    if (node.type !== 'ObjectExpression') return 'nothing'
    return node.properties.reduce<Guard>((all, p) =>
      p.type === 'ObjectProperty' && p.key.type === 'Identifier' && HOOK.test(p.key.name) ? strongest(all, guardOf(p.value)) : all, 'nothing')
  }

  const text = (node: Node | undefined): string | null =>
    node?.type === 'StringLiteral' ? node.value : node?.type === 'TemplateLiteral' ? node.quasis.map(q => q.value.cooked).join(':x') : null

  const found: { at: number; app: Binding | Node; use?: { prefix: string; guard: Guard }; route?: ServerRoute }[] = []
  let guardsOthers = false

  walkAST(program, (node) => {
    if (node.type !== 'CallExpression' || !node.loc) return
    const callee = unwrapExpression(node.callee)
    if (callee.type !== 'MemberExpression' || callee.property.type !== 'Identifier') return
    const name = callee.property.name
    const args = node.arguments
    // Where the method's name is, since a chain's calls all start in one place
    const at = callee.property.start ?? 0
    const line = callee.property.loc?.start.line ?? node.loc.start.line

    if (name === 'use' || name === 'addHook' || HOOK.test(name)) {
      const app = appOf(callee.object)
      if (!app) return
      const path = name === 'use' ? text(args[0]) : null
      const guard = args.reduce<Guard>((all, a) => (a.type === 'StringLiteral' ? all : strongest(all, guardOf(a))), 'nothing')
      found.push({ at, app, use: { prefix: path ?? '', guard } })
      if (guard === 'checks') guardsOthers = true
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
      const route = { path: text(property(/^(?:url|path)$/)) ?? '', line, handler: handler ? (handler.type === 'ObjectMethod' ? handler : functionOf(handler)) : null, guard: guardOfOptions(args[0]) }
      const methods = property(/^method$/)
      for (const method of methods?.type === 'ArrayExpression' ? methods.elements : [methods]) {
        const verb = text(method ?? undefined)
        if (verb) found.push({ at, app, route: { ...route, method: verb.toUpperCase() } })
      }
      return
    }

    if (!METHOD.test(name)) return
    // router.route('/users').get(list).post(create), and router.post('/users', create)
    let on = unwrapExpression(callee.object)
    while (on.type === 'CallExpression' && METHOD.test(calledName(on)) && text(on.arguments[0]) === null) {
      on = unwrapExpression((unwrapExpression(on.callee) as { object: Node }).object)
    }
    const chained = on.type === 'CallExpression' && calledName(on) === 'route' ? on : null
    const path = chained ? text(chained.arguments[0]) : text(args[0])
    if (path === null || !/^(?:[/*]|$)/.test(path)) return
    const handlers = chained ? args : args.slice(1)
    if (handlers.length === 0) return
    const app = appOf(chained ? (unwrapExpression(chained.callee) as { object: Node }).object : callee.object)
    if (!app) return

    const last = [...handlers].reverse().find(h => h.type !== 'ObjectExpression') ?? handlers[handlers.length - 1]
    let guard = guards(last) === 'checks' && last.type === 'CallExpression' ? 'checks' as Guard : 'nothing' as Guard
    for (const handler of handlers) if (handler !== last) guard = strongest(guard, handler.type === 'ObjectExpression' ? guardOfOptions(handler) : guardOf(handler))
    found.push({ at, app, route: { method: name === 'del' ? 'DELETE' : name.toUpperCase(), path, line, handler: functionOf(last), guard } })
  })

  // A check covers what's added to the same app after it, under its path
  const routes: ServerRoute[] = []
  found.sort((a, b) => a.at - b.at)
  const uses: { app: Binding | Node; prefix: string; guard: Guard }[] = []
  for (const { app, use, route } of found) {
    if (use) uses.push({ app, ...use })
    if (!route) continue
    for (const { app: other, prefix, guard } of uses) {
      const under = prefix.replace(/\/?\*?$/, '')
      if (other === app && guard !== 'nothing' && (under === '' || route.path === under || route.path.startsWith(under + '/'))) route.guard = strongest(route.guard, guard)
    }
    routes.push(route)
  }
  return { routes, guardsOthers }
}
