import type { Node, Program } from '@babel/types'
import { posix } from 'node:path'
import { unwrapExpression } from './ast.js'
import { work } from './work.js'
import type { FileContext } from '../types.js'

// What a function imported from another file of the project is, so that a rule can read what it does
// and not go by what it's called.

/** Something a file exports, and the file it's written in */
export interface Exported {
  file: FileContext
  node: Node
}

export interface Modules {
  /** The scanned file an import loads: '../middleware/auth', '@/lib/auth' */
  resolve(from: string, source: string): FileContext | undefined
  /** What `name` of that module is: 'default' for the default export or module.exports */
  find(from: string, source: string, name: string): Exported | undefined
}

const EXTENSION = /\.(?:[cm]?[jt]s|[jt]sx)$/
// How many files one export is followed through: a barrel of barrels
const MAX_HOPS = 5

interface Exports {
  names: Map<string, Node>
  /** export { a as b } from './a' */
  passed: Map<string, { source: string; name: string }>
  /** export * from './a' */
  all: string[]
}

export function readModules(sources: FileContext[]): Modules {
  // By path without its extension, and by folder for an index
  const files = new Map<string, FileContext>()
  for (const file of sources) {
    if (!file.ast) continue
    const path = file.relativePath.replace(EXTENSION, '')
    files.set(path, file)
    if (/(?:^|\/)index$/.test(path)) files.set(path.replace(/\/?index$/, ''), file)
  }

  const resolve = (from: string, source: string): FileContext | undefined => {
    const name = source.replace(EXTENSION, '')
    if (/^\.\.?(?:\/|$)/.test(name)) return files.get(posix.normalize(posix.join(posix.dirname(from), name)).replace(/\/$/, '').replace(/^\.$/, ''))
    // '@/lib/auth', '~/lib/auth', '#lib/auth', '@routes/users', and 'lib/auth' where a tsconfig sets
    // baseUrl: under a folder above this file, the nearest first
    const paths: string[] = []
    // '@/routes' names a file or a folder by itself. 'routes' and '#routes' could be a package's
    if (/^[@~#]\/./.test(name)) paths.push(name.slice(2))
    else if (name.includes('/')) {
      // '@middleware/auth' is middleware/auth first. '@app/lib/auth' may be lib/auth, but a single
      // name left over is too little to go by: routes/auth isn't it
      paths.push(name.replace(/^[@~#]/, ''))
      const rest = /^[@~#][\w-]*\/(.+)$/.exec(name)?.[1]
      if (rest?.includes('/')) paths.push(rest)
    }
    for (const path of paths) {
      for (let folder = posix.dirname(from), steps = 0; steps < 20; folder = posix.dirname(folder), steps++) {
        for (const under of ['', 'src', 'app']) {
          const found = files.get(posix.join(folder, under, path))
          if (found && found.relativePath !== from) return found
        }
        if (folder === '.') break
      }
    }
    return undefined
  }

  const read = new Map<FileContext, Exports>()
  const exportsOf = (file: FileContext): Exports => {
    let exports = read.get(file)
    if (!exports) read.set(file, exports = readExports(file.ast!.program))
    return exports
  }

  // `seen`: a barrel that passes on another, and that one it, is looked in once for a name
  const lookIn = (file: FileContext, name: string, hops: number, seen: Set<string>): Exported | undefined => {
    const place = `${name} ${file.relativePath}`
    if (hops > MAX_HOPS || seen.has(place)) return undefined
    seen.add(place)
    work()
    const exports = exportsOf(file)
    const node = exports.names.get(name)
    if (node) return { file, node }
    const passed = exports.passed.get(name)
    if (passed) return next(file, passed.source, passed.name, hops, seen)
    // users.create, of export default { create } and module.exports = { create }
    const whole = exports.names.get('default')
    if (name !== 'default' && whole?.type === 'ObjectExpression') {
      const property = propertyOf(whole, name)
      const value = property?.type === 'Identifier' ? exports.names.get(`:${property.name}`) ?? property : property
      if (value) return { file, node: value }
    }
    for (const source of exports.all) {
      const found = next(file, source, name, hops, seen)
      if (found) return found
    }
    return undefined
  }
  const next = (from: FileContext, source: string, name: string, hops: number, seen: Set<string>): Exported | undefined => {
    const file = resolve(from.relativePath, source)
    return file && lookIn(file, name, hops + 1, seen)
  }

  const found = new Map<FileContext, Map<string, Exported | undefined>>()
  return {
    resolve,
    find: (from, source, name) => {
      const file = resolve(from, source)
      if (!file) return undefined
      let names = found.get(file)
      if (!names) found.set(file, names = new Map())
      if (!names.has(name)) names.set(name, lookIn(file, name, 0, new Set()))
      return names.get(name)
    },
  }
}

/** The value of an object's property, or a method of it */
export function propertyOf(object: Node, name: string): Node | undefined {
  if (object.type !== 'ObjectExpression') return undefined
  const property = object.properties.find(p => p.type !== 'SpreadElement' && !p.computed &&
    ((p.key.type === 'Identifier' && p.key.name === name) || (p.key.type === 'StringLiteral' && p.key.value === name)))
  return property?.type === 'ObjectProperty' ? unwrapExpression(property.value) : property
}

/** What a file exports, by name. Its own declarations are there too, under ':name' */
function readExports(program: Program): Exports {
  const names = new Map<string, Node>()
  const passed: Exports['passed'] = new Map()
  const all: string[] = []
  const declare = (declaration: Node | null | undefined): string[] => {
    if (declaration?.type === 'FunctionDeclaration' || declaration?.type === 'ClassDeclaration') {
      if (!declaration.id) return []
      names.set(`:${declaration.id.name}`, declaration)
      return [declaration.id.name]
    }
    if (declaration?.type !== 'VariableDeclaration') return []
    return declaration.declarations.flatMap((d) => {
      if (d.id.type !== 'Identifier' || !d.init) return []
      names.set(`:${d.id.name}`, unwrapExpression(d.init))
      return [d.id.name]
    })
  }
  for (const st of program.body) declare(st.type === 'ExportNamedDeclaration' || st.type === 'ExportDefaultDeclaration' ? st.declaration : st)

  // A name the file declared, or the expression as it is
  const valueOf = (node: Node): Node => {
    node = unwrapExpression(node)
    return node.type === 'Identifier' ? names.get(`:${node.name}`) ?? node : node
  }
  for (const st of program.body) {
    if (st.type === 'ExportAllDeclaration') all.push(st.source.value)
    else if (st.type === 'ExportDefaultDeclaration') names.set('default', valueOf(st.declaration))
    else if (st.type === 'ExportNamedDeclaration') {
      for (const name of declare(st.declaration)) names.set(name, names.get(`:${name}`)!)
      for (const s of st.specifiers) {
        if (s.type !== 'ExportSpecifier') continue
        const name = s.exported.type === 'Identifier' ? s.exported.name : s.exported.value
        if (st.source) passed.set(name, { source: st.source.value, name: s.local.name })
        else names.set(name, valueOf(s.local))
      }
    } else if (st.type === 'ExpressionStatement' && st.expression.type === 'AssignmentExpression' && st.expression.left.type === 'MemberExpression') {
      // module.exports = …, module.exports.x = …, exports.x = …
      const { left, right } = st.expression
      const { object, property } = left
      if (property.type !== 'Identifier') continue
      const isModule = (node: Node) => node.type === 'MemberExpression' && node.object.type === 'Identifier' && node.object.name === 'module' &&
        node.property.type === 'Identifier' && node.property.name === 'exports'
      if (isModule(left)) names.set('default', valueOf(right))
      else if (isModule(object) || (object.type === 'Identifier' && object.name === 'exports')) names.set(property.name, valueOf(right))
    }
  }
  return { names, passed, all: [...new Set(all)] }
}
