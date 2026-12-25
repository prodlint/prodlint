import type { Node } from '@babel/types'
import { isUserInputNode, unwrapExpression, walkAST } from './ast.js'
import { bindNames } from './scopes.js'
import type { Binding } from './scopes.js'

// What a value in the file can hold, as far as the file shows: a rule that matches text sees a
// `${}` and can't tell a constant or a number from what a visitor typed.

// Gives back text made of what it's called on and handed
const KEEPS_CONSTANT = /^(?:join|trim|trimStart|trimEnd|toLowerCase|toUpperCase|replace|replaceAll|repeat|concat|slice|substring|padStart|padEnd|split|toString|filter|reverse|sort|at)$/
const GIVES_NUMBER = /^(?:Number|parseInt|parseFloat|BigInt)$/
const NUMBER_METHOD = /^(?:getTime|valueOf|now|indexOf|findIndex|toFixed|parseInt|parseFloat)$/
const ARITHMETIC = new Set(['-', '*', '/', '%', '**', '|', '&', '^', '<<', '>>', '>>>'])
const CONSTANT_NAME = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/
// Reads an array or an object without changing it. Anything else done with one may: push(), a call
// it's handed to, another name for it
const ONLY_READS = /^(?:length|join|map|flatMap|forEach|filter|find|findIndex|includes|indexOf|some|every|slice|concat|at|entries|keys|values|reduce|toString)$/
const READS_ARGUMENT = /^(?:entries|keys|values|freeze|from|isArray|stringify)$/
// How far to follow a name or a chain
const MAX_DEPTH = 40

export interface Values {
  /** The declaration a name refers to where it stands, if the file has it */
  bindingOf(name: Node): Binding | undefined
  /** The module a name is imported from, if it is */
  importOf(name: Node): string | undefined
  /** Whether nothing outside the source decides it: a literal, or literals all through */
  isConstant(node: Node): boolean
  /** Whether it can only be a number, whatever it's given */
  isNumber(node: Node): boolean
  /** Whether it's request input, or a name set to it: const { sort } = req.query */
  isRequest(node: Node): boolean
  /**
   * The same, more freely, for where a schema's check doesn't help: what a .parse() returns of it,
   * a property of a parsed body, a page's searchParams, a route's params, an uploaded file's name,
   * and a template or a + that has one of those in it
   */
  comesFromRequest(node: Node): boolean
}

// One per file, however many rules ask
const valuesByFile = new WeakMap<Node, Values>()

const isCall = (node: Node) => node.type === 'CallExpression' || node.type === 'OptionalCallExpression'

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
  // Destructured from the request: const { sort } = req.query
  const fromRequest = new Set<Binding>()
  // What Next.js hands a page and a route: async function Page({ searchParams, params })
  const pageProps = new Set<Binding>()
  // What each name taken out of an object was taken from
  const takenFrom = new Map<Binding, Node>()
  // What a callback is handed for each element of a list: map((_, i) => `$${i + 1}`)
  const indexes = new Set<Binding>()

  // Arrays and objects that something in the file could change: const parts = []; parts.push(input)
  const changed = new Set<Binding>()

  walkAST(program, (node, parent) => {
    if (node.type === 'Identifier' && parent) {
      const binding = bound.get(node)
      if (binding?.constant && /^(?:Array|Object)Expression$/.test(unwrapExpression(binding.values[0]?.node ?? node).type) && !readsOnly(node, parent)) changed.add(binding)
    } else if (node.type === 'AssignmentExpression' && node.left.type === 'MemberExpression') {
      let root: Node = node.left
      while (root.type === 'MemberExpression') root = unwrapExpression(root.object)
      const binding = bound.get(root)
      if (binding) changed.add(binding)
    } else if (node.type === 'ExportNamedDeclaration' && node.declaration?.type === 'VariableDeclaration') {
      for (const { id } of node.declaration.declarations) {
        const binding = bound.get(id)
        if (binding) changed.add(binding)
      }
    }
    if ('params' in node && 'body' in node) {
      for (const param of node.params as Node[]) {
        if (param.type !== 'ObjectPattern') continue
        for (const p of param.properties) {
          if (p.type !== 'ObjectProperty' || p.key.type !== 'Identifier' || !/^(?:searchParams|params)$/.test(p.key.name)) continue
          const binding = bound.get(p.value)
          if (binding) pageProps.add(binding)
        }
      }
    }
    if (node.type === 'ImportDeclaration') {
      for (const { local } of node.specifiers) {
        const binding = bound.get(local)
        if (binding) imports.set(binding, node.source.value)
      }
    } else if (node.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern' && node.init) {
      const request = isRequestObject(unwrapExpression(node.init))
      for (const property of node.id.properties) {
        const name = property.type === 'ObjectProperty' ? (property.value.type === 'AssignmentPattern' ? property.value.left : property.value) : property.argument
        const binding = bound.get(name)
        if (!binding) continue
        takenFrom.set(binding, node.init)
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
  const known = { constant: new Map<Binding, boolean>(), number: new Map<Binding, boolean>(), request: new Map<Binding, boolean>(), comes: new Map<Binding, boolean>(), holds: new Map<Binding, boolean>() }
  const once = (question: keyof typeof known, binding: Binding, answer: () => boolean): boolean => {
    const answers = known[question]
    const before = answers.get(binding)
    if (before !== undefined) return before
    answers.set(binding, false)
    const now = answer()
    answers.set(binding, now)
    return now
  }

  const values: Values = {
    bindingOf: name => bound.get(name),
    importOf: (name) => {
      const binding = bound.get(name)
      return binding && imports.get(binding)
    },
    isConstant: node => constant(node, 0),
    isNumber: node => number(node, 0),
    isRequest: node => request(node, 0),
    comesFromRequest: node => comesFrom(node, 0),
  }
  return values

  function constant(node: Node, depth: number): boolean {
    if (depth > MAX_DEPTH) return false
    node = unwrapExpression(node)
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
        return KEEPS_CONSTANT.test(name) && constant(callee.object, depth + 1) && all(node.arguments.filter(a => a.type !== 'ArrowFunctionExpression'))
      }
      default: return false
    }
  }

  // A template that takes in nothing but constants and numbers: `$${i + 1}`
  function onlyNumbers(node: Node, depth: number): boolean {
    node = unwrapExpression(node)
    if (node.type === 'TemplateLiteral') return node.expressions.every(e => constant(e, depth + 1) || number(e, depth + 1))
    if (node.type === 'BinaryExpression' && node.operator === '+') return [node.left, node.right].every(e => constant(e, depth + 1) || number(e, depth + 1) || onlyNumbers(e, depth + 1))
    return false
  }

  function number(node: Node, depth: number): boolean {
    if (depth > MAX_DEPTH) return false
    node = unwrapExpression(node)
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
        const [first] = binding.values
        // let count = 0 counts something, whatever it's set to later
        return first !== undefined && !first.append &&
          (binding.constant ? once('number', binding, () => number(first.node, depth + 1)) : first.node.type === 'NumericLiteral')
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

  // Whether an object has the request's own values in it
  function holdsRequest(node: Node, depth: number): boolean {
    if (depth > MAX_DEPTH) return false
    node = unwrapExpression(node)
    if (isRequestObject(node)) return true
    if (node.type === 'Identifier') {
      const binding = bound.get(node)
      if (binding && pageProps.has(binding)) return true
      return binding !== undefined && once('holds', binding, () =>
        [...binding.values.map(value => value.node), ...(takenFrom.has(binding) ? [takenFrom.get(binding)!] : [])]
          .some(from => holdsRequest(from, depth + 1) || comesFrom(from, depth + 1)))
    }
    if (isCall(node)) {
      // schema.parse(body), Object.fromEntries(formData)
      if (/^(?:parse|safeParse|parseAsync|safeParseAsync|validate|validateSync|fromEntries)$/.test(calledName(node))) {
        return (node as { arguments: Node[] }).arguments.some(a => holdsRequest(a, depth + 1))
      }
      return /^(?:formData|json|parseBody|param|query)$/.test(calledName(node)) && REQUEST_ROOT.test(rootOf(node))
    }
    if (node.type !== 'MemberExpression' && node.type !== 'OptionalMemberExpression') return false
    // props.searchParams, context.params
    if (node.property.type === 'Identifier' && /^(?:searchParams|params)$/.test(node.property.name) && node.object.type === 'Identifier' && /^(?:props|context|ctx)$/.test(node.object.name)) return true
    return holdsRequest(node.object, depth + 1)
  }

  function comesFrom(node: Node, depth: number): boolean {
    if (depth > MAX_DEPTH) return false
    node = unwrapExpression(node)
    if (request(node, depth)) return true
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

  function request(node: Node, depth: number): boolean {
    if (depth > MAX_DEPTH) return false
    node = unwrapExpression(node)
    if (isUserInputNode(node)) return true
    if (node.type === 'LogicalExpression') return request(node.left, depth + 1) || request(node.right, depth + 1)
    if (node.type === 'Identifier') {
      const binding = bound.get(node)
      if (!binding) return false
      return fromRequest.has(binding) || once('request', binding, () => binding.values.some(value => request(value.node, depth + 1)))
    }
    return isCall(node) && KEEPS_CONSTANT.test(calledName(node)) && !/^replace/.test(calledName(node)) &&
      request((unwrapExpression((node as { callee: Node }).callee) as { object?: Node }).object ?? node, depth + 1)
  }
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
      return parent.computed || (parent.property.type === 'Identifier' && (ONLY_READS.test(parent.property.name) || !/^(?:push|unshift|splice|pop|shift|fill|copyWithin|sort|reverse)$/.test(parent.property.name)))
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
