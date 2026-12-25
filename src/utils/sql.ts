import type { Node } from '@babel/types'
import { isTaggedTemplateSql, subtreeContains, unwrapExpression, walkAST } from './ast.js'
import { calledName, isConstantName, readValues } from './values.js'
import type { Values } from './values.js'
import type { Binding } from './scopes.js'

/**
 * What a string of SQL takes in. `value`: something where a value goes, or the request's own
 * text anywhere, which is an injection. `name`: a table, a column or a piece of SQL, which no
 * parameter can carry. `nothing`: constants, numbers, escaped values and placeholders
 */
export type TakesIn = 'value' | 'name' | 'nothing'

const RANK = { nothing: 0, name: 1, value: 2 } as const
const worst = (a: TakesIn, b: TakesIn): TakesIn => (RANK[a] >= RANK[b] ? a : b)

const STATEMENT = /^\s*\(?\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b/
// The start of a statement further on in a string that's put together with +
const STATEMENT_INSIDE = /\b(?:SELECT\s|INSERT\s+INTO\s|UPDATE\s+\S+\s+SET\s|DELETE\s+FROM\s|DROP\s+(?:TABLE|INDEX|VIEW|SCHEMA|DATABASE)\s)/
const RUNS_QUERY = /^(?:query|execute|raw)$/
// A tag that only puts its text together, so what's in the `${}` lands in it as written
const PLAIN_TAG = /^(?:raw|dedent|outdent|stripIndents?|oneLine|html|css)$|unsafe$/i

// escapeId(name), quoteIdent(table), sqlString(value), mysql.escape(x), pgFormat.literal(x)
const ESCAPES = /escape|quote|sanitize|ident(?:ifier)?$|literal$|^sql(?:ite)?(?:Value|String|Text|Number|Literal|Param)$/i
// A value that's been through one of those, by its name: escaped, quotedName
const ESCAPED_NAME = /^(?:escaped|quoted)(?![a-z])|(?:Escaped|Quoted)$/
const PLACEHOLDERS = /placeholders?$|^(?:param|bind)(?:Marks|List|Slots)$|^questionMarks$/i

// Where a value goes, by the SQL right before it. A quote is looked at apart from this
const BEFORE_VALUE = /(?:[=<>]|\b(?:LIKE|ILIKE|REGEXP|MATCH|LIMIT|OFFSET|BETWEEN|THEN|ELSE)|\bBETWEEN\s+\S{1,40}\s+AND|\b(?:IN|ANY|ALL|AGAINST)\s*\((?:[^()]*,)?|\bVALUES\s*\((?:[^()]|\([^()]*\))*)\s*\(?\s*$/i
// As far back as that looks
const LOOK_BACK = 300

interface At {
  /** The SQL so far, its end at least, with a NUL for what it took in */
  text: string
  /** Inside a string: '…' */
  quoted: boolean
}

function append(at: At, sql: string): At {
  let quoted = at.quoted
  for (const c of sql) if (c === "'") quoted = !quoted
  return { text: (at.text + sql).slice(-LOOK_BACK), quoted }
}

/** name.replace(/'/g, "''"): a quote can't end the string it's put in */
function doublesQuotes(node: Node): boolean {
  if (!/^replace(?:All)?$/.test(calledName(node))) return false
  const [from, to] = (node as { arguments: Node[] }).arguments
  return (from?.type === 'RegExpLiteral' ? from.pattern : from?.type === 'StringLiteral' ? from.value : '').includes("'") &&
    to?.type === 'StringLiteral' && /''|\\/.test(to.value)
}

/**
 * A list where each element is escaped, or is the placeholder of a value that's passed apart:
 * ids.map(id => escape(id)).join(','), ids.map(sqlString).join(','), columns.map(c => '@' + c).join(',')
 */
function escapesEach(node: Node): boolean {
  if (calledName(node) !== 'join') return false
  const list = unwrapExpression(((node as { callee: Node }).callee as { object?: Node }).object ?? node)
  if (list.type === 'Identifier') return PLACEHOLDERS.test(list.name)
  if (calledName(list) !== 'map') return false
  const callback = unwrapExpression((list as { arguments: Node[] }).arguments[0] ?? list)
  if (callback.type === 'Identifier') return ESCAPES.test(callback.name)
  if (callback.type !== 'ArrowFunctionExpression') return false
  return ESCAPES.test(calledName(callback.body)) || /^[@:$]$/.test(startOf(callback.body))
}

// What each name of a file turned out to be, so one that many others are built from is read once
const harmlessNames = new WeakMap<Values, Map<Binding, boolean>>()

function isHarmless(node: Node, values: Values, depth = 0): boolean {
  node = unwrapExpression(node)
  if (values.isConstant(node) || values.isNumber(node) || isConstantName(node)) return true
  if (ESCAPES.test(calledName(node)) || doublesQuotes(node) || escapesEach(node)) return true
  if (node.type === 'Identifier') {
    if (PLACEHOLDERS.test(node.name) || ESCAPED_NAME.test(node.name)) return true
    const binding = values.bindingOf(node)
    if (depth > 40 || !binding?.constant || binding.values.length !== 1) return false
    let names = harmlessNames.get(values)
    if (!names) harmlessNames.set(values, names = new Map())
    const before = names.get(binding)
    if (before !== undefined) return before
    names.set(binding, false) // Until it's known: one that leads back to itself isn't
    const harmless = isHarmless(binding.values[0].node, values, depth + 1)
    names.set(binding, harmless)
    return harmless
  }
  if (node.type === 'TemplateLiteral') return node.expressions.every(e => isHarmless(e, values, depth + 1))
  if (node.type === 'BinaryExpression') return isHarmless(node.left, values, depth + 1) && isHarmless(node.right, values, depth + 1)
  if (node.type === 'ConditionalExpression') return isHarmless(node.consequent, values, depth + 1) && isHarmless(node.alternate, values, depth + 1)
  return false
}

/** Reads a piece of a string where it stands: what it takes in, and the SQL after it */
function read(node: Node, at: At, values: Values): { takes: TakesIn; at: At } {
  node = unwrapExpression(node)
  if (node.type === 'StringLiteral') return { takes: 'nothing', at: append(at, node.value) }
  if (node.type === 'TemplateLiteral') {
    let takes: TakesIn = 'nothing'
    node.quasis.forEach((quasi, i) => {
      at = append(at, quasi.value.cooked ?? quasi.value.raw)
      const expression = node.expressions[i]
      if (!expression) return
      const inner = read(expression, at, values)
      takes = worst(takes, inner.takes)
      at = inner.at
    })
    return { takes, at }
  }
  if (node.type === 'BinaryExpression' && node.operator === '+' && !values.isNumber(node)) {
    // A long query is a chain of hundreds: down its left side in a loop, not by calling itself
    const parts: Node[] = []
    let left: Node = node
    while (left.type === 'BinaryExpression' && left.operator === '+') {
      parts.push(left.right)
      left = unwrapExpression(left.left)
    }
    let takes: TakesIn = 'nothing'
    for (const part of [left, ...parts.reverse()]) {
      const inner = read(part, at, values)
      takes = worst(takes, inner.takes)
      at = inner.at
    }
    return { takes, at }
  }
  if (node.type === 'ConditionalExpression') {
    const [yes, no] = [read(node.consequent, at, values), read(node.alternate, at, values)]
    return { takes: worst(yes.takes, no.takes), at: yes.at }
  }
  const after = append(at, '\0')
  if (values.isRequest(node)) return { takes: 'value', at: after }
  if (isHarmless(node, values)) return { takes: 'nothing', at: after }
  // Between double quotes it's a name, unless it's where a value goes: MySQL reads those as a string
  return { takes: at.quoted || BEFORE_VALUE.test(at.text.replace(/["`]$/, '')) ? 'value' : 'name', at: after }
}

/** Every part of the text that a string shows, for a look at whether it's SQL */
function startOf(node: Node): string {
  node = unwrapExpression(node)
  while (node.type === 'BinaryExpression') node = unwrapExpression(node.left)
  return node.type === 'StringLiteral' ? node.value : node.type === 'TemplateLiteral' ? node.quasis[0].value.raw : ''
}

/**
 * Reads the SQL strings of a file. Returns what those on a line take in: the templates that start
 * there, and the strings put together with + that reach over it. `nothing` for a line that has
 * neither, which only looked like one: a regex, a + inside the SQL (`n = n + 1`), a sentence with
 * DELETE in it
 */
export function readSqlStrings(program: Node): (line: number) => TakesIn {
  const templates = new Map<number, Node[]>()
  const sums: { from: number; to: number; node: Node }[] = []
  walkAST(program, (node, parent) => {
    if (!node.loc) return
    if (node.type === 'TemplateLiteral') {
      // A tag is handed the values apart from the text: sql`…`, and postgres.js's tx`…`
      if (parent?.type === 'TaggedTemplateExpression' && (isTaggedTemplateSql(parent) || !PLAIN_TAG.test(tagName(parent.tag)))) return
      const run = parent !== null && RUNS_QUERY.test(calledName(parent))
      if (!run && !STATEMENT.test(node.quasis[0].value.raw)) return
      const line = node.loc.start.line
      templates.set(line, [...(templates.get(line) ?? []), node])
    } else if (node.type === 'BinaryExpression' && node.operator === '+') {
      if (parent?.type === 'BinaryExpression' && parent.operator === '+') return
      sums.push({ from: node.loc.start.line, to: node.loc.end.line, node })
    }
  })

  let values: Values | undefined
  const START: At = { text: '', quoted: false }
  return (line) => {
    values ??= readValues(program)
    let takes: TakesIn = 'nothing'
    for (const node of templates.get(line) ?? []) takes = worst(takes, read(node, START, values).takes)
    for (const { from, to, node } of sums) {
      if (from > line || to < line) continue
      if (!STATEMENT.test(startOf(node)) && !subtreeContains(node, n => STATEMENT_INSIDE.test(n.type === 'StringLiteral' ? n.value : n.type === 'TemplateElement' ? n.value.raw : ''))) continue
      takes = worst(takes, read(node, START, values).takes)
    }
    return takes
  }
}

function tagName(tag: Node): string {
  tag = unwrapExpression(tag)
  if (tag.type === 'MemberExpression') return tag.property.type === 'Identifier' ? tag.property.name : ''
  return tag.type === 'Identifier' ? tag.name : calledName(tag)
}
