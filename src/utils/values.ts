import type { Node } from '@babel/types'
import { isUserInputNode, subtreeContains, unwrapExpression, walkAST } from './ast.js'
import { bindNames } from './scopes.js'
import { work } from './work.js'
import type { Binding } from './scopes.js'

// What a value in the file can hold, as far as the file shows: a rule that matches text sees a
// `${}` and can't tell a constant or a number from what a visitor typed.

// Gives back text made of what it's called on and handed
const KEEPS_CONSTANT = /^(?:join|trim|trimStart|trimEnd|toLowerCase|toUpperCase|replace|replaceAll|repeat|concat|slice|substring|padStart|padEnd|split|toString|filter|reverse|sort|at)$/
const GIVES_NUMBER = /^(?:Number|parseInt|parseFloat|BigInt)$/
const NUMBER_METHOD = /^(?:getTime|now|indexOf|findIndex|toFixed|parseInt|parseFloat)$/
const ARITHMETIC = new Set(['-', '*', '/', '%', '**', '|', '&', '^', '<<', '>>', '>>>'])
const CONSTANT_NAME = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/
// Changes the array it's called on
const CHANGES = /^(?:push|unshift|splice|pop|shift|fill|copyWithin|sort|reverse)$/
const READS_ARGUMENT = /^(?:entries|keys|values|freeze|from|isArray|stringify)$/
// Puts something in an array, a Map or a Set
const ADDS = /^(?:push|unshift|splice|fill|copyWithin|set|add)$/
// Looks a value up in what's allowed: SORTS.includes(sort), COLUMNS.has(column), /^\w+$/.test(name)
const LOOKS_UP = /^(?:includes|has|hasOwn|hasOwnProperty|indexOf|test)$/
// A regex for the whole of a name: ^[a-z_]+$, ^\d{4}-\d{2}$. Not ^\S+@\S+$, which a quote passes
const ONLY_WORDS = /^\^(?:\[(?!\^)[\w\-.\\]+\]|\\[wd]|[\w-]|[+*?(){},|:])+\$$/
// How far to follow a name or a chain
const MAX_DEPTH = 40

export interface Values {
  /** The declaration a name refers to where it stands, if the file has it */
  bindingOf(name: Node): Binding | undefined
  /** The module a name is imported from, if it is */
  importOf(name: Node): string | undefined
  /** What an import or a require() gives: { source: './users', name: 'create' } for users.create */
  importedAs(node: Node): { source: string; name: string } | undefined
  /** Whether nothing outside the source decides it: a literal, or literals all through */
  isConstant(node: Node): boolean
  /** Whether it can only be a number, whatever it's given */
  isNumber(node: Node): boolean
  /** Whether it's request input, or a name set to it: const { sort } = req.query */
  isRequest(node: Node): boolean
  /** The same, and a property of a body or of a page's searchParams, as whoever sent it typed it */
  isTyped(node: Node): boolean
  /**
   * The same, more freely, for where a schema's check doesn't help: what a .parse() returns of it,
   * a property of a parsed body, a page's searchParams, a route's params, an uploaded file's name,
   * and a template or a + that has one of those in it
   */
  comesFromRequest(node: Node): boolean
  /** What a name is set to in the file, and what it's taken out of: const { user } = await load(id) */
  setFrom(name: Node): Node[]
  /** The function a name is, where the file has it: what `sanitizeInput` does, and not what it's called */
  functionOf(name: Node): Node | undefined
  /** What's put in the array a name or query.where holds, and whether that's all there can be in it */
  itemsOf(name: Node): { items: Node[]; whole: boolean } | undefined
  /** Whether the file looks this value up in a list of its own, or tries a regex on it that lets no quote through */
  isLookedUp(node: Node): boolean
  /** Whether a condition is such a look-up of something in `value`: SORTS.includes(sort) ? sort : 'id' */
  looksUp(test: Node, value?: Node): boolean
}

// One per file, however many rules ask
const valuesByFile = new WeakMap<Node, Values>()

const isCall = (node: Node) => node.type === 'CallExpression' || node.type === 'OptionalCallExpression'

/** The names a pattern declares, however deep: { rows: [user] = [], ...rest } */
function namesIn(pattern: Node): Node[] {
  const names: Node[] = []
  const left: (Node | null)[] = [pattern]
  for (let node = left.pop(); node !== undefined; node = left.pop()) {
    if (!node) continue
    work()
    if (node.type === 'Identifier') names.push(node)
    else if (node.type === 'ObjectPattern') left.push(...node.properties)
    else if (node.type === 'ArrayPattern') left.push(...node.elements)
    else if (node.type === 'ObjectProperty') left.push(node.value)
    else if (node.type === 'AssignmentPattern') left.push(node.left)
    else if (node.type === 'RestElement') left.push(node.argument)
  }
  return names
}

/** The last name of what a call calls: db.escape(x) → escape */
export function calledName(node: Node): string {
  node = unwrapExpression(node)
  if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return ''
  const callee = unwrapExpression(node.callee)
  if (callee.type === 'Identifier') return callee.name
  if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression') return ''
  return !callee.computed && callee.property.type === 'Identifier' ? callee.property.name : ''
}

export function readValues(program: Node): Values {
  let values = valuesByFile.get(program)
  if (!values) valuesByFile.set(program, values = valuesOf(program))
  return values
}

function valuesOf(program: Node): Values {
  const bound = bindNames(program)
  const imports = new Map<Binding, string>()
  const importedNames = new Map<Binding, { source: string; name: string }>()
  // Destructured from the request: const { sort } = req.query
  const fromRequest = new Set<Binding>()
  // What Next.js hands a page and a route: async function Page({ searchParams, params })
  const pageProps = new Set<Binding>()
  // What each name taken out of an object was taken from
  const takenFrom = new Map<Binding, Node>()
  // And from further in: `body` for the user of ({ body: { user } }, res), what a list or a nested
  // pattern is set to for const [user] = await load(id)
  const partOf = new Map<Binding, Node>()
  // What a callback is handed for each element of a list: map((_, i) => `$${i + 1}`)
  const indexes = new Set<Binding>()

  // Arrays and objects that something in the file could change: const parts = []; parts.push(input)
  const changed = new Set<Binding>()
  // What's pushed on each, or on a list in it (query.where), and the ones handed to code that could do anything with them
  const pushed = new Map<Binding, Map<string, Node[]>>()
  const handedOver = new Set<Binding>()
  const functions = new Map<Binding, Node>()
  // Each parameter of a function with a name, the calls that name it, and the functions that are
  // more than called: exported, or handed to something that may call them with anything
  const parameters = new Map<Binding, { of: Binding; index: number }>()
  const callsOf = new Map<Binding, Node[][]>()
  const passedOn = new Set<Binding>()
  const nameParameters = (of: Binding | undefined, fn: Node) => {
    if (!of || !/Function/.test(fn.type)) return;
    (fn as unknown as { params: Node[] }).params.forEach((param, index) => {
      const binding = param.type === 'Identifier' ? bound.get(param) : undefined
      if (binding) parameters.set(binding, { of, index })
    })
  }
  // The calls that look something up, with what they look up
  const lookUps: { list: Node; of: Node }[] = []

  // Whether something sets a name to a list or an object. Once a name: it can be set, and named, thousands of times
  const collections = new Map<Binding, boolean>()
  const isCollection = (binding: Binding): boolean => {
    let is = collections.get(binding)
    if (is === undefined) collections.set(binding, is = binding.values.some(value => /^(?:Array|Object|New)Expression$/.test(unwrapExpression(value.node).type)))
    return is
  }

  walkAST(program, (node, parent) => {
    if (node.type === 'Identifier' && parent) {
      const binding = bound.get(node)
      if (binding && parent.type === 'CallExpression' && parent.callee === node) {
        const calls = callsOf.get(binding)
        if (calls) calls.push(parent.arguments)
        else callsOf.set(binding, [parent.arguments])
      } else if (binding && !('id' in parent && parent.id === node)) passedOn.add(binding)
      if (binding && isCollection(binding) && !readsOnly(node, parent)) {
        changed.add(binding)
        if (!(parent.type === 'MemberExpression' && parent.object === node)) handedOver.add(binding)
      }
    } else if (node.type === 'AssignmentExpression' && node.left.type === 'MemberExpression') {
      const binding = bound.get(rootNode(node.left))
      if (binding) {
        changed.add(binding)
        handedOver.add(binding)
      }
    } else if (node.type === 'FunctionDeclaration' && node.id) {
      const binding = bound.get(node.id)
      if (binding) functions.set(binding, node)
      nameParameters(binding, node)
    } else if (node.type === 'ExportNamedDeclaration' || node.type === 'ExportDefaultDeclaration') {
      const { declaration } = node
      const names = declaration?.type === 'VariableDeclaration' ? declaration.declarations.map(d => d.id) : declaration?.type === 'FunctionDeclaration' ? [declaration.id] : []
      for (const id of names) {
        const binding = id ? bound.get(id) : undefined
        if (!binding) continue
        changed.add(binding)
        passedOn.add(binding)
      }
    }
    if (node.type === 'VariableDeclarator' && node.init) nameParameters(bound.get(node.id), unwrapExpression(node.init))
    if (isCall(node)) {
      const callee = unwrapExpression((node as { callee: Node }).callee)
      const name = calledName(node)
      if (callee.type === 'MemberExpression' && ADDS.test(name)) {
        // state.rows.push(x) changes state
        const on = unwrapExpression(callee.object)
        const binding = bound.get(rootNode(on))
        if (binding) changed.add(binding)
        const path = pathOf(on)
        if (binding && path && /^(?:push|unshift)$/.test(name)) {
          if (!pushed.has(binding)) pushed.set(binding, new Map())
          const items = pushed.get(binding)!.get(path)
          if (items) items.push(...(node as { arguments: Node[] }).arguments)
          else pushed.get(binding)!.set(path, [...(node as { arguments: Node[] }).arguments])
        } else if (binding) handedOver.add(binding)
      }
      if (callee.type === 'MemberExpression' && LOOKS_UP.test(name)) {
        for (const of of (node as { arguments: Node[] }).arguments) lookUps.push({ list: callee.object, of })
      }
    } else if (node.type === 'BinaryExpression' && node.operator === 'in') lookUps.push({ list: node.right, of: node.left })
    if ('params' in node && 'body' in node) {
      for (const param of node.params as Node[]) {
        if (param.type !== 'ObjectPattern') continue
        for (const p of param.properties) {
          if (p.type === 'ObjectProperty' && p.value.type === 'ObjectPattern') {
            for (const name of namesIn(p.value)) {
              const binding = bound.get(name)
              if (binding) partOf.set(binding, p.key)
            }
          }
          if (p.type !== 'ObjectProperty' || p.key.type !== 'Identifier' || !/^(?:searchParams|params)$/.test(p.key.name)) continue
          const binding = bound.get(p.value)
          if (binding) pageProps.add(binding)
        }
      }
    }
    if (node.type === 'VariableDeclarator' && node.init && node.id.type !== 'Identifier') {
      for (const name of namesIn(node.id)) {
        const binding = bound.get(name)
        if (binding) partOf.set(binding, node.init)
      }
    }
    if (node.type === 'ImportDeclaration') {
      for (const specifier of node.specifiers) {
        const binding = bound.get(specifier.local)
        if (!binding) continue
        imports.set(binding, node.source.value)
        const name = specifier.type === 'ImportNamespaceSpecifier' ? '*' : specifier.type === 'ImportDefaultSpecifier' ? 'default' :
          specifier.imported.type === 'Identifier' ? specifier.imported.name : specifier.imported.value
        importedNames.set(binding, { source: node.source.value, name })
      }
    } else if (node.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern' && node.init) {
      const request = isRequestObject(unwrapExpression(node.init))
      for (const property of node.id.properties) {
        const name = property.type === 'ObjectProperty' ? (property.value.type === 'AssignmentPattern' ? property.value.left : property.value) : property.argument
        const binding = bound.get(name)
        if (!binding) continue
        takenFrom.set(binding, node.init)
        // const { requireUser } = require('./auth')
        if (calledName(node.init) === 'require' && property.type === 'ObjectProperty' && property.key.type === 'Identifier') {
          const [source] = (unwrapExpression(node.init) as { arguments: Node[] }).arguments
          if (source?.type === 'StringLiteral') importedNames.set(binding, { source: source.value, name: property.key.name })
        }
        if (request) fromRequest.add(binding)
      }
    } else if (/^(?:map|flatMap)$/.test(calledName(node))) {
      const callback = (node as { arguments?: Node[] }).arguments?.[0]
      if ((callback?.type === 'ArrowFunctionExpression' || callback?.type === 'FunctionExpression') && callback.params[1]) {
        const binding = bound.get(callback.params[1])
        if (binding) indexes.add(binding)
      }
    }
  })

  const only = (name: Node): Node | undefined => {
    const binding = bound.get(name)
    return binding?.constant && binding.values.length === 1 ? binding.values[0].node : undefined
  }

  // What each name turned out to hold. Without this, constants made of constants (b = a + a,
  // c = b + b…) are read twice as often at every step. A name being read is false until it's known,
  // which ends one that leads back to itself
  const known = { constant: new Map<Binding, boolean>(), request: new Map<Binding, boolean>(), typed: new Map<Binding, boolean>(), comes: new Map<Binding, boolean>(), holds: new Map<Binding, boolean>(), holdsTyped: new Map<Binding, boolean>() }
  // The same for each expression: `x.map(() => `${x.map(…)}`)` asks two questions of each level
  const read = (answer: (node: Node, depth: number) => boolean) => {
    const answers = new Map<Node, boolean>()
    return (node: Node, depth: number): boolean => {
      if (depth > MAX_DEPTH) return false
      node = unwrapExpression(node)
      const before = answers.get(node)
      if (before !== undefined) return before
      work()
      const now = answer(node, depth)
      answers.set(node, now)
      return now
    }
  }
  const constant = read(isConstant)
  const numbers = new Map<Node, boolean>()
  const onlyNumbers = read(isOnlyNumbers)
  const plain = read((node, depth) => isRequest(node, depth, false))
  const typed = read((node, depth) => isRequest(node, depth, true))
  const comesFrom = read(comesFromRequest)
  const holdsRequest = read((node, depth) => holds(node, depth, false))
  const holdsTyped = read((node, depth) => holds(node, depth, true))
  let lookedUp: Map<Binding | string, Set<string>> | undefined
  const itemsKnown = new Map<Binding, { items: Node[]; whole: boolean }>()
  // Names being read as numbers. One that leads back to itself (count = count + 1) counts as one
  // while it's read, so the ones that turned out numbers on the way are only that if it is
  const settled = new Map<Binding, boolean>()
  const reading = new Set<Binding>()
  const assumed = new Set<Binding>()
  const once = (question: keyof typeof known, binding: Binding, answer: () => boolean): boolean => {
    const answers = known[question]
    const before = answers.get(binding)
    if (before !== undefined) return before
    answers.set(binding, false)
    try {
      const now = answer()
      answers.set(binding, now)
      return now
    } catch (error) {
      answers.delete(binding) // It isn't known, and the next to ask has to find out
      throw error
    }
  }

  const values: Values = {
    bindingOf: name => bound.get(name),
    importOf: (name) => {
      const binding = bound.get(name)
      return binding && imports.get(binding)
    },
    importedAs: node => importedAs(node, 0),
    isConstant: node => constant(node, 0),
    isNumber: node => number(node, 0),
    isRequest: node => plain(node, 0),
    isTyped: node => typed(node, 0),
    comesFromRequest: node => comesFrom(node, 0),
    setFrom(name) {
      const binding = bound.get(name)
      if (!binding) return []
      const from = takenFrom.get(binding) ?? partOf.get(binding)
      return [...binding.values.map(value => value.node), ...(from ? [from] : [])]
    },
    functionOf(name) {
      const binding = bound.get(name)
      if (!binding) return undefined
      const value = functions.get(binding) ?? (binding.values.length === 1 ? unwrapExpression(binding.values[0].node) : undefined)
      return value && /Function/.test(value.type) ? value : undefined
    },
    itemsOf(name) {
      const binding = bound.get(rootNode(name))
      // A parameter's own list may have more in it than what's pushed here
      if (name.type === 'MemberExpression') return { items: (binding && pushed.get(binding)?.get(pathOf(name))) ?? [], whole: false }
      if (!binding || binding.values.length === 0) return undefined
      const before = itemsKnown.get(binding)
      if (before) return before
      const items: Node[] = [...(pushed.get(binding)?.get(pathOf(name)) ?? [])]
      let whole = !handedOver.has(binding)
      for (const { node } of binding.values) {
        const list = unwrapExpression(node)
        if (list.type === 'ArrayExpression') items.push(...list.elements.filter((element): element is NonNullable<typeof element> => element !== null))
        else whole = false
      }
      const known = { items, whole }
      itemsKnown.set(binding, known)
      return known
    },
    isLookedUp(node) {
      if (!lookedUp) {
        lookedUp = new Map()
        for (const { list, of } of lookUps) {
          const path = pathOf(of)
          if (!path || !isList(list)) continue
          // By the declaration: another function's `status` is another one
          const whose = bound.get(rootNode(of)) ?? ''
          if (!lookedUp.has(whose)) lookedUp.set(whose, new Set())
          lookedUp.get(whose)!.add(path)
        }
      }
      return lookedUp.size > 0 && lookedUp.get(bound.get(rootNode(node)) ?? '')?.has(pathOf(node)) === true
    },
    looksUp(test, value) {
      test = unwrapExpression(test)
      // tab === 'mine' ? … : '' says nothing of the user's ID in it
      const isOf = (of: Node | undefined) => value === undefined || (of !== undefined && pathOf(of) !== '' && subtreeContains(value, n => pathOf(n) === pathOf(of)))
      if (test.type === 'LogicalExpression' && test.operator === '&&') return values.looksUp(test.left, value) || values.looksUp(test.right, value)
      if (test.type === 'BinaryExpression') {
        if (test.operator === 'in') return isList(test.right) && isOf(test.left)
        // sort === 'name' ? sort : 'id', and SORTS.indexOf(sort) !== -1
        const sides = [test.left, test.right].map(unwrapExpression)
        if (/^===?$/.test(test.operator) && sides.some(side => side.type === 'StringLiteral')) {
          // typeof sort === 'string' says nothing of which
          return !sides.some(side => side.type === 'UnaryExpression') && isOf(sides.find(side => side.type !== 'StringLiteral'))
        }
        return values.looksUp(test.left, value)
      }
      const callee = isCall(test) ? unwrapExpression((test as { callee: Node }).callee) : test
      return callee.type === 'MemberExpression' && LOOKS_UP.test(calledName(test)) && isList(callee.object) && isOf((test as { arguments: Node[] }).arguments[0])
    },
  }
  return values

  /** `depth` ends a name that's set to a property of itself: node = node.parent */
  function importedAs(node: Node, depth: number): { source: string; name: string } | undefined {
    if (depth > MAX_DEPTH) return undefined
    node = unwrapExpression(node)
    if (node.type === 'MemberExpression' && !node.computed && node.property.type === 'Identifier') {
      const whole = importedAs(node.object, depth + 1)
      return whole && /^(?:\*|default)$/.test(whole.name) ? { source: whole.source, name: node.property.name } : undefined
    }
    if (node.type === 'Identifier') {
      const binding = bound.get(node)
      const imported = binding && importedNames.get(binding)
      if (imported || !binding) return imported
      const [value] = binding.values
      return binding.values.length === 1 && isCallOrMember(value.node) ? importedAs(value.node, depth + 1) : undefined
    }
    if (calledName(node) !== 'require') return undefined
    const [source] = (node as { arguments: Node[] }).arguments
    return source?.type === 'StringLiteral' ? { source: source.value, name: 'default' } : undefined
  }

  /** A list the code has: a constant, a Set or a Map of one, a regex that lets no quote through, or a name in capitals */
  function isList(node: Node): boolean {
    node = unwrapExpression(node)
    const held = node.type === 'Identifier' ? only(node) : undefined
    const regex = held ? unwrapExpression(held) : node
    if (regex.type === 'RegExpLiteral') return ONLY_WORDS.test(regex.pattern)
    if (constant(node, 0) || (isConstantName(node) && !held)) return true
    if (node.type === 'Identifier') {
      const value = only(node)
      return value !== undefined && !changed.has(bound.get(node)!) && value.type === 'NewExpression' && isList(value)
    }
    return node.type === 'NewExpression' && node.arguments.length > 0 && node.arguments.every(a => constant(a, 0))
  }

  function isConstant(node: Node, depth: number): boolean {
    const all = (nodes: (Node | null)[]) => nodes.every(item => item !== null && constant(item, depth + 1))
    switch (node.type) {
      case 'StringLiteral': case 'NumericLiteral': case 'BooleanLiteral': case 'NullLiteral': case 'BigIntLiteral': case 'RegExpLiteral':
        return true
      case 'TemplateLiteral': return all(node.expressions)
      case 'BinaryExpression': return all([node.left, node.right])
      case 'LogicalExpression': return all([node.left, node.right])
      case 'ConditionalExpression': return all([node.consequent, node.alternate])
      case 'UnaryExpression': return constant(node.argument, depth + 1)
      case 'ArrayExpression': return all(node.elements)
      case 'ObjectExpression': return node.properties.every(p => p.type === 'ObjectProperty' && constant(p.value, depth + 1))
      // One of a constant object's values, whichever key picks it
      case 'MemberExpression': case 'OptionalMemberExpression': return constant(node.object, depth + 1)
      case 'Identifier': {
        const value = only(node)
        if (!value) return node.name === 'undefined'
        // Another file can change an exported array, and this one a list it adds to
        const binding = bound.get(node)!
        return once('constant', binding, () =>
          !(changed.has(binding) && /^(?:Array|Object)Expression$/.test(unwrapExpression(value).type)) && constant(value, depth + 1))
      }
      case 'CallExpression': case 'OptionalCallExpression': {
        const callee = unwrapExpression(node.callee)
        if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression') return false
        const name = calledName(node)
        // ids.map(() => '?') is as constant as what the callback gives, however long the list
        if (name === 'map' || name === 'flatMap') {
          const callback = unwrapExpression(node.arguments[0] ?? callee)
          return callback.type === 'ArrowFunctionExpression' && (constant(callback.body, depth + 1) || onlyNumbers(callback.body, depth + 1))
        }
        // Array(3).fill('?'), Array.from(ids, () => '?')
        if (name === 'fill') return node.arguments.length > 0 && constant(node.arguments[0], depth + 1)
        if (name === 'freeze') return node.arguments.length > 0 && constant(node.arguments[0], depth + 1)
        // text.replace(/{(\w+)}/g, (_, key) => data[key]): what the callback gives goes in
        if (/^replace/.test(name)) {
          const callback = unwrapExpression(node.arguments[1] ?? callee)
          if (callback.type === 'ArrowFunctionExpression' && !constant(callback.body, depth + 1)) return false
        }
        return KEEPS_CONSTANT.test(name) && constant(callee.object, depth + 1) && all(node.arguments.filter(a => a.type !== 'ArrowFunctionExpression'))
      }
      default: return false
    }
  }

  // A template that takes in nothing but constants and numbers: `$${i + 1}`
  function isOnlyNumbers(node: Node, depth: number): boolean {
    if (node.type === 'TemplateLiteral') return node.expressions.every(e => constant(e, depth + 1) || number(e, depth + 1))
    if (node.type === 'BinaryExpression' && node.operator === '+') return [node.left, node.right].every(e => constant(e, depth + 1) || number(e, depth + 1) || onlyNumbers(e, depth + 1))
    return false
  }

  function number(node: Node, depth: number): boolean {
    if (depth > MAX_DEPTH) return false
    node = unwrapExpression(node)
    const before = numbers.get(node)
    if (before !== undefined) return before
    const now = isNumber(node, depth)
    if (!now || reading.size === 0) numbers.set(node, now)
    return now
  }

  function isNumber(node: Node, depth: number): boolean {
    switch (node.type) {
      case 'NumericLiteral': return true
      case 'UnaryExpression': return node.operator === '+' || node.operator === '-' || node.operator === '~'
      case 'UpdateExpression': return true
      case 'BinaryExpression': return ARITHMETIC.has(node.operator) || (node.operator === '+' && number(node.left, depth + 1) && number(node.right, depth + 1))
      case 'ConditionalExpression': return number(node.consequent, depth + 1) && number(node.alternate, depth + 1)
      case 'LogicalExpression': return number(node.left, depth + 1) && number(node.right, depth + 1)
      case 'MemberExpression': case 'OptionalMemberExpression':
        return !node.computed && node.property.type === 'Identifier' && node.property.name === 'length'
      case 'Identifier': {
        const binding = bound.get(node)
        if (!binding) return false
        if (indexes.has(binding)) return true
        // `let offset = 0` isn't one once something sets it to opts.offset
        return numberName(binding, depth)
      }
      case 'CallExpression': case 'OptionalCallExpression': {
        const callee = unwrapExpression(node.callee)
        if (callee.type === 'Identifier') return GIVES_NUMBER.test(callee.name)
        if (callee.type !== 'MemberExpression') return false
        return (callee.object.type === 'Identifier' && callee.object.name === 'Math') || NUMBER_METHOD.test(calledName(node))
      }
      default: return false
    }
  }

  function numberName(binding: Binding, depth: number): boolean {
    const before = settled.get(binding)
    if (before !== undefined) return before
    if (reading.has(binding) || assumed.has(binding)) return true
    // What it's set to, or what each call in the file hands a parameter
    const from = binding.values.length > 0 ? binding.values.map(value => value.node) : handedTo(binding)
    if (!from) return false
    reading.add(binding)
    let all = false
    try {
      all = from.every(value => number(value, depth + 1))
    } finally {
      reading.delete(binding)
      if (!all && reading.size === 0) assumed.clear()
    }
    if (!all) settled.set(binding, false)
    else assumed.add(binding)
    if (reading.size === 0) {
      if (all) for (const name of assumed) settled.set(name, true)
      assumed.clear()
    }
    return all
  }

  /** What every call hands a function's parameter, where the file shows them all */
  function handedTo(parameter: Binding): Node[] | undefined {
    const place = parameters.get(parameter)
    if (!place || passedOn.has(place.of)) return undefined
    const calls = callsOf.get(place.of)
    if (!calls) return undefined
    // The first call that hands it nothing settles it, however many there are
    work(calls.length)
    const handed: Node[] = []
    for (const args of calls) {
      const argument = args[place.index]
      if (argument === undefined || argument.type === 'SpreadElement') return undefined
      handed.push(argument)
    }
    return handed
  }

  // Whether an object has the request's own values in it. `typing`: as they were typed, so not
  // what a schema's .parse() gives, which may only let a fixed list through
  function holds(node: Node, depth: number, typing: boolean): boolean {
    const inside = typing ? holdsTyped : holdsRequest
    if (isRequestObject(node) || (typing && isServerRequest(node))) return true
    // new URLSearchParams(location.search)
    if (node.type === 'NewExpression') return node.callee.type === 'Identifier' && node.callee.name === 'URLSearchParams' && node.arguments.length > 0
    if (node.type === 'Identifier') {
      const binding = bound.get(node)
      if (binding && pageProps.has(binding)) return true
      return binding !== undefined && once(typing ? 'holdsTyped' : 'holds', binding, () =>
        [...binding.values.map(value => value.node), ...(takenFrom.has(binding) ? [takenFrom.get(binding)!] : [])]
          .some(from => inside(from, depth + 1) || (typing ? typed : comesFrom)(from, depth + 1)))
    }
    if (isCall(node)) {
      // schema.parse(body), Object.fromEntries(formData)
      if (/^(?:parse|safeParse|parseAsync|safeParseAsync|validate|validateSync|fromEntries)$/.test(calledName(node))) {
        return !(typing && calledName(node) !== 'fromEntries' && rootOf(node) !== 'JSON') && (node as { arguments: Node[] }).arguments.some(a => inside(a, depth + 1))
      }
      return /^(?:formData|json|parseBody|param|query)$/.test(calledName(node)) && REQUEST_ROOT.test(rootOf(node))
    }
    if (node.type !== 'MemberExpression' && node.type !== 'OptionalMemberExpression') return false
    // props.searchParams, context.params
    if (node.property.type === 'Identifier' && /^(?:searchParams|params)$/.test(node.property.name) && node.object.type === 'Identifier' && /^(?:props|context|ctx)$/.test(node.object.name)) return true
    return inside(node.object, depth + 1)
  }

  function comesFromRequest(node: Node, depth: number): boolean {
    if (plain(node, depth)) return true
    switch (node.type) {
      case 'MemberExpression': case 'OptionalMemberExpression':
        return !(node.property.type === 'Identifier' && /^(?:length|size|type)$/.test(node.property.name)) && holdsRequest(node.object, depth + 1)
      case 'TemplateLiteral': return node.expressions.some(e => comesFrom(e, depth + 1))
      case 'BinaryExpression': return node.operator === '+' && (comesFrom(node.left, depth + 1) || comesFrom(node.right, depth + 1))
      case 'LogicalExpression': return comesFrom(node.left, depth + 1) || comesFrom(node.right, depth + 1)
      case 'Identifier': {
        const binding = bound.get(node)
        return binding !== undefined && once('comes', binding, () =>
          binding.values.some(value => comesFrom(value.node, depth + 1)) || (takenFrom.has(binding) && holdsRequest(takenFrom.get(binding)!, depth + 1)))
      }
      case 'CallExpression': case 'OptionalCallExpression': {
        const callee = unwrapExpression(node.callee)
        const name = calledName(node)
        if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression') return name === 'String' && node.arguments.length > 0 && comesFrom(node.arguments[0], depth + 1)
        // Hono's c.req.query('url') and c.req.param('id'); form.get('file')
        if (/^(?:query|param)$/.test(name) && REQUEST_ROOT.test(rootOf(node))) return true
        if (/^(?:get|getAll)$/.test(name)) return holdsRequest(callee.object, depth + 1)
        return KEEPS_CONSTANT.test(name) && !/^replace/.test(name) && comesFrom(callee.object, depth + 1)
      }
      default: return false
    }
  }

  // `typing`: with what the object it's taken from says, and not only its name
  function isRequest(node: Node, depth: number, typing: boolean): boolean {
    const request = typing ? typed : plain
    if (isUserInputNode(node)) return true
    if (node.type === 'LogicalExpression') {
      if (node.operator !== '&&') return request(node.left, depth + 1) || request(node.right, depth + 1)
      // isSort(req.query.sort) && req.query.sort
      const checked = isCall(node.left) && (node.left as { arguments: Node[] }).arguments.some(a => pathOf(a) !== '' && pathOf(a) === pathOf(node.right))
      return !checked && !values.looksUp(node.left, node.right) && request(node.right, depth + 1)
    }
    // req.query.sort ? req.query.sort : 'id'. Not one the condition looked up in a list
    if (node.type === 'ConditionalExpression') return !values.looksUp(node.test, node.consequent) && (request(node.consequent, depth + 1) || request(node.alternate, depth + 1))
    if (typing && (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression')) {
      // const body = await req.json(); body.sort
      return !(node.property.type === 'Identifier' && !node.computed && /^(?:length|size|type)$/.test(node.property.name)) && holdsTyped(node.object, depth + 1)
    }
    if (node.type === 'Identifier') {
      const binding = bound.get(node)
      if (!binding) return false
      return fromRequest.has(binding) || once(typing ? 'typed' : 'request', binding, () =>
        binding.values.some(value => request(value.node, depth + 1)) || (typing && takenFrom.has(binding) && holdsTyped(takenFrom.get(binding)!, depth + 1)))
    }
    if (!isCall(node)) return false
    const name = calledName(node)
    const { callee, arguments: args } = node as { callee: Node; arguments: Node[] }
    const on = unwrapExpression(callee)
    if (on.type !== 'MemberExpression' && on.type !== 'OptionalMemberExpression') return name === 'String' && args.length > 0 && request(args[0], depth + 1)
    // Hono's c.req.query('sort'), and params.get('sort')
    if (typing && /^(?:query|param)$/.test(name) && args.length > 0 && /^(?:c|ctx|context)$/.test(rootOf(node)) && on.object.type === 'MemberExpression') return true
    if (typing && /^(?:get|getAll)$/.test(name)) return holdsTyped(on.object, depth + 1)
    return KEEPS_CONSTANT.test(name) && !/^replace/.test(name) && request(on.object, depth + 1)
  }
}

const isCallOrMember = (node: Node) => /^(?:CallExpression|MemberExpression)$/.test(unwrapExpression(node).type)

/** What a chain of properties starts from: state.rows.first → state */
function rootNode(node: Node): Node {
  node = unwrapExpression(node)
  while (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') node = unwrapExpression(node.object)
  return node
}

/** A name with its properties, req.query.sort, or '' for anything else */
export function pathOf(node: Node): string {
  node = unwrapExpression(node)
  const names: string[] = []
  for (; node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression'; node = unwrapExpression(node.object)) {
    if (node.computed || node.property.type !== 'Identifier' || names.length > 10) return ''
    names.push(node.property.name)
  }
  return node.type === 'Identifier' ? [node.name, ...names.reverse()].join('.') : ''
}

/** process.env and import.meta.env, which whoever deploys the app sets */
function isEnvironment(node: Node): boolean {
  if (node.type !== 'MemberExpression' || node.property.type !== 'Identifier' || node.property.name !== 'env') return false
  return node.object.type === 'MetaProperty' || (node.object.type === 'Identifier' && node.object.name === 'process')
}

/** Whether a mention of an array or an object leaves it as it is */
function readsOnly(node: Node, parent: Node): boolean {
  switch (parent.type) {
    case 'VariableDeclarator': return parent.id === node
    case 'MemberExpression': case 'OptionalMemberExpression':
      if (parent.object !== node) return true
      return parent.computed || (parent.property.type === 'Identifier' && !CHANGES.test(parent.property.name))
    case 'CallExpression': return READS_ARGUMENT.test(calledName(parent))
    case 'ForOfStatement': case 'SpreadElement': case 'TemplateLiteral': case 'TSTypeQuery': return true
    case 'ObjectProperty': return parent.key === node && !parent.computed && !parent.shorthand
    default: return false
  }
}

/** req.query, req.body, req.params, await req.json() */
function isRequestObject(node: Node): boolean {
  if (node.type === 'MemberExpression') {
    return node.object.type === 'Identifier' && /^req(?:uest)?$/.test(node.object.name) &&
      node.property.type === 'Identifier' && /^(?:query|body|params)$/.test(node.property.name)
  }
  if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression') return false
  const { object } = node.callee
  return object.type === 'Identifier' && /^req(?:uest)?$/.test(object.name) && calledName(node) === 'json'
}

/** What Koa and a Lambda function call them: ctx.query, ctx.request.body, event.queryStringParameters */
function isServerRequest(node: Node): boolean {
  return /^(?:ctx|context)\.(?:request\.)?(?:query|body|params)$|^event\.(?:queryStringParameters|pathParameters|body)$/.test(pathOf(node))
}

const REQUEST_ROOT = /^(?:req|request|c|ctx|context|event)$/

/** The name a chain starts from: c.req.query('x') → c */
function rootOf(node: Node): string {
  for (;;) {
    node = unwrapExpression(node)
    if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') node = node.callee
    else if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') node = node.object
    else return node.type === 'Identifier' ? node.name : ''
  }
}

/**
 * A name written the way a configured constant is: TABLE_NAME, COLUMNS.users, process.env.SCHEMA.
 * Not a property of something else that's in capitals: row.ID holds what the row does
 */
export function isConstantName(node: Node): boolean {
  node = unwrapExpression(node)
  if (node.type === 'MemberExpression') return isConstantName(node.object) || isEnvironment(node.object)
  return node.type === 'Identifier' && node.name.length > 1 && CONSTANT_NAME.test(node.name)
}
