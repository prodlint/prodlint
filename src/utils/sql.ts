import type { Node } from '@babel/types'
import { isTaggedTemplateSql, unwrapExpression, walkAST } from './ast.js'
import { calledName, isConstantName, readValues } from './values.js'
import type { Values } from './values.js'
import { work } from './work.js'

/**
 * What a string of SQL takes in. `value`: something where a value goes, or the request's own
 * text anywhere, which is an injection. `name`: a table, a column or a piece of SQL, which no
 * parameter can carry. `nothing`: constants, numbers, escaped values and placeholders
 */
export type TakesIn = 'value' | 'name' | 'nothing'

const RANK = { nothing: 0, name: 1, value: 2 } as const
const worst = (a: TakesIn, b: TakesIn): TakesIn => (RANK[a] >= RANK[b] ? a : b)

const STATEMENT_WORD = /^\(?\s{0,100}(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b/
const STATEMENT = { test: (text: string): boolean => STATEMENT_WORD.test(text.trimStart()) }
// The start of a statement further on in a string that's put together with +
const STATEMENT_INSIDE = /\b(?:SELECT\s|INSERT\s+INTO\s|UPDATE\s+\S+\s+SET\s|DELETE\s+FROM\s|DROP\s+(?:TABLE|INDEX|VIEW|SCHEMA|DATABASE)\s|WHERE\s|VALUES\s*\(|ORDER\s+BY\s)/
const RUNS_QUERY = /^(?:query|execute|raw)$/
// A tag that only puts its text together, so what's in the `${}` lands in it as written
const PLAIN_TAG = /^(?:raw|dedent|outdent|stripIndents?|oneLine|html|css)$|unsafe$/i

// Escapes for SQL and says so: escapeId(name), quoteIdent(table), sqlString(value), mysql.escape(x).
// Not sanitizeInput() or escapeHtml(), which clean something for somewhere else, or nothing at all
const ESCAPES_SQL = /^(?:escape|(?:pg|mysql|sql|sqlite|db)?_?escape_?(?:Id|Identifiers?|Literal|Str|String|Sql|SQL|SqlString|Value|Name|Column|Table|Param|Quotes?|SingleQuotes?)|(?:sql|SQL|pg|mysql|sqlite)_?(?:Escape|Quote|Str|String|Value|Literal|Text|Number|Ident|Identifier)|quote_?(?:Ident|Identifiers?|Id|Literal|Name|Table|TableName|Column|ColumnName|String|Sql|SQL|Value)|to_?(?:Sql|SQL)_?(?:String|Value|Literal))$/
// format.literal(x) and format.ident(x) of pg-format. Not sequelize.literal(x), which is the opposite
const FORMATTER = /^(?:pg)?_?format$/i
// A value that's been through one of those, by its name alone, and a list of question marks
const ESCAPED_NAME = /^escaped(?![a-z])|Escaped$/
// Only outside of quotes: '${quotedText}' has a second pair, so the name means something else
const OUTSIDE_QUOTES = /^quoted(?![a-z])|Quoted$|[pP]laceholders?$|^(?:param|bind)(?:Marks|List|Slots)$|^questionMarks$/
// Made here and not by who's asking: an id, a date
const GENERATED = /^(?:toISOString|randomUUID|uuid|uuidv\d|nanoid|createId|cuid)$/
// What gives back the text it's called on
const KEEPS_TEXT = /^(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase|toString|concat|slice|substring)$/

// Where a value goes, by the SQL right before it. A quote is looked at apart from this
const BEFORE_VALUE = /(?:[=<>]|\|\||\b(?:LIKE|ILIKE|REGEXP|MATCH|LIMIT|OFFSET|BETWEEN|THEN|ELSE|INTERVAL)|\bBETWEEN \S{1,40} AND|\w [-+]) ?\(? ?$/i
const TAKES_LIST = /\b(?:IN|ANY|ALL|AGAINST) ?$/i
// As far back as that looks
const LOOK_BACK = 300
// How much of a file one string is followed through, by the names it's put together from
const MAX_STEPS = 2000
const MAX_DEPTH = 100

interface At {
  /** The SQL so far, its end at least, with a NUL for what it took in */
  text: string
  /** The quote it's inside of, if any */
  quote: "'" | '"' | null
  /** What was before that quote: MySQL and SQLite read "…" as a string, but a name there is a name */
  before: string
}

// What a long string leaves behind, which is the same wherever it's put but for the quote it starts in
// By the string itself, whose hash is kept: one made of the quote and the string is hashed at every use
const longTexts = { "'": new Map<string, At>(), '"': new Map<string, At>(), none: new Map<string, At>() }

function append(at: At, sql: string): At {
  if (sql.length < 1000) return appended(at, sql)
  const texts = longTexts[at.quote ?? 'none']
  let after = texts.get(sql)
  if (!after) {
    if (texts.size > 100) texts.clear()
    texts.set(sql, after = appended({ ...at, before: '\0' }, sql))
    work(sql.length / 20)
  }
  return after.before === '\0' ? { ...after, before: at.before } : after
}

function appended(at: At, sql: string): At {
  let { quote, before } = at
  let from = -1
  for (let i = 0; i < sql.length; i++) {
    const c = sql[i]
    if (c === quote) quote = null
    else if (quote === null && (c === "'" || c === '"')) {
      quote = c
      from = i
    }
  }
  if (from !== -1) before = (at.text + sql.slice(Math.max(0, from - LOOK_BACK), from)).slice(-LOOK_BACK)
  return { text: (at.text + sql.slice(-LOOK_BACK)).slice(-LOOK_BACK), quote, before }
}

/** Whether what comes next is a value, and not a table, a column or a piece of SQL */
function takesValue(at: At): boolean {
  if (at.quote === "'") return true
  // One space for each run of them, which leaves the patterns little to try
  const text = (at.quote === '"' ? at.before : at.text.replace(/`$/, '')).replace(/\s+/g, ' ')
  if (BEFORE_VALUE.test(text.slice(-80))) return true
  // Out through the parentheses it's in: IN (1, …, IN ((1, …, VALUES (1), (LOWER(…
  let end = text.length
  let depth = 0
  for (let i = text.length - 1; i >= 0; i--) {
    if (text[i] === ')') depth++
    else if (text[i] === '(' && --depth < 0) {
      // A subquery's own names: IN (SELECT id FROM …
      if (/^\( ?SELECT\b/i.test(text.slice(i, end))) return false
      const before = text.slice(Math.max(0, i - 40), i)
      if (TAKES_LIST.test(before) || /\bVALUES ?$/i.test(before) || (/, ?$/.test(before) && afterTuple(text.slice(0, i)))) return true
      // The columns of ON CONFLICT (…, and of a table: INSERT INTO t (…
      if (/\b(?:CONFLICT|KEY|INDEX|UNIQUE|REFERENCES|PARTITION BY|USING) ?$/i.test(before) || /\b(?:INTO|TABLE|ON) \S+ ?$/i.test(before)) return false
      depth = 0
      end = i + 1
    }
  }
  return false
}

/** Whether a text ends in a tuple of VALUES and a comma: VALUES (1, 2), (3, 4), */
function afterTuple(text: string): boolean {
  let rest = text.replace(/, ?$/, '').trimEnd()
  while (rest.endsWith(')')) {
    let depth = 0
    let open = rest.length - 1
    for (; open >= 0; open--) {
      depth += rest[open] === ')' ? 1 : rest[open] === '(' ? -1 : 0
      if (depth === 0) break
    }
    rest = rest.slice(0, Math.max(0, open)).trimEnd()
    if (/\bVALUES$/i.test(rest)) return true
    if (!rest.endsWith(',')) return false
    rest = rest.slice(0, -1).trimEnd()
  }
  return false
}

/**
 * Whether a call gives text that can't end the string it's put in. name.replace(/'/g, "''") can't
 * inside of quotes, and does nothing outside of them; without the g only the first is doubled.
 * name.replace(/\W/g, '') leaves nothing that could anywhere
 */
function cleansQuotes(node: Node, quote: At['quote']): boolean {
  const name = calledName(node)
  if (!/^replace(?:All)?$/.test(name)) return false
  const [from, to] = (node as { arguments: Node[] }).arguments
  const written = (text: Node | undefined) =>
    text?.type === 'StringLiteral' ? text.value : text?.type === 'TemplateLiteral' && text.expressions.length === 0 ? text.quasis[0].value.cooked : null
  const put = written(to)
  if (put === null || put === undefined) return false
  if (from?.type !== 'RegExpLiteral') return quote !== null && name === 'replaceAll' && written(from) === quote && put === quote + quote
  if (!from.flags.includes('g')) return false
  if (quote !== null && from.pattern.includes(quote) && /^\(?['"]\)?$|^\[[^\]^][^\]]*\]$/.test(from.pattern)) return put === quote + quote || /^\$[&1]\$[&1]$/.test(put)
  // Everything but letters, digits and the like
  return /^(?:\\W|\[\^(?:\\[wd]|\w-\w|\\?[\w.-])+\])\+?$/.test(from.pattern) && /^[\w-]*$/.test(put)
}

/** Reads one string of SQL, through the names it's put together from */
class Reader {
  private steps = 0
  // The names being read: `w = w + ' AND b = ' + x` takes in what it had, and x
  private readonly reading = new Set<object>()
  constructor(private readonly values: Values) {}

  /** Reads a piece where it stands: what it takes in, and the SQL after it */
  read(node: Node, at: At, depth = 0): { takes: TakesIn; at: At } {
    const { values } = this
    node = unwrapExpression(node)
    work()
    if (node.type === 'StringLiteral') return { takes: 'nothing', at: append(at, node.value) }
    if (++this.steps > MAX_STEPS || depth > MAX_DEPTH) return this.unknown(node, at)
    if (node.type === 'TemplateLiteral') {
      let takes: TakesIn = 'nothing'
      node.quasis.forEach((quasi, i) => {
        at = append(at, quasi.value.cooked ?? quasi.value.raw)
        const expression = node.expressions[i]
        if (!expression) return
        const inner = this.read(expression, at, depth + 1)
        takes = worst(takes, inner.takes)
        at = inner.at
      })
      return { takes, at }
    }
    if (values.isNumber(node)) return { takes: 'nothing', at: append(at, '\0') }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      // A long query is a chain of hundreds: down its left side in a loop, not by calling itself
      const parts: Node[] = []
      let left: Node = node
      while (left.type === 'BinaryExpression' && left.operator === '+') {
        parts.push(left.right)
        left = unwrapExpression(left.left)
      }
      let takes: TakesIn = 'nothing'
      for (const part of [left, ...parts.reverse()]) {
        const inner = this.read(part, at, depth + 1)
        takes = worst(takes, inner.takes)
        at = inner.at
      }
      return { takes, at }
    }
    if (node.type === 'ConditionalExpression') {
      const [yes, no] = [this.read(node.consequent, at, depth + 1), this.read(node.alternate, at, depth + 1)]
      // SORTS.includes(sort) ? sort : 'id': looked up, if in a way this can't follow
      const takes = yes.takes === 'value' && values.looksUp(node.test, node.consequent) ? 'name' : yes.takes
      return { takes: worst(takes, no.takes), at: yes.at }
    }
    if (node.type === 'LogicalExpression') {
      const right = this.read(node.right, at, depth + 1)
      return node.operator === '&&' ? right : { takes: worst(this.read(node.left, at, depth + 1).takes, right.takes), at: right.at }
    }
    if (node.type === 'Identifier') return this.readName(node, at, depth)
    if (values.isConstant(node)) return { takes: 'nothing', at: append(at, '\0') }
    if (isConstantName(node) && !values.isTyped(node)) return { takes: 'nothing', at: append(at, '\0') }
    if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') return this.readCall(node, at, depth)
    return this.unknown(node, at)
  }

  /** Something the file doesn't show: an injection where a value goes, or where it's the request's own text */
  private unknown(node: Node, at: At): { takes: TakesIn; at: At } {
    const after = append(at, '\0')
    if (!this.values.isLookedUp(node)) return { takes: this.values.isTyped(node) || takesValue(at) ? 'value' : 'name', at: after }
    // Looked up in a list somewhere in the file, and maybe before this
    return { takes: 'name', at: after }
  }

  private readName(node: Extract<Node, { type: 'Identifier' }>, at: At, depth: number): { takes: TakesIn; at: At } {
    const { values } = this
    const binding = values.bindingOf(node)
    if (binding && this.reading.has(binding)) return { takes: 'nothing', at: append(at, '\0') }
    const set = binding?.values ?? []
    if (set.length === 0) {
      if (isConstantName(node)) return { takes: 'nothing', at: append(at, '\0') }
      // A parameter that's called quotedName: whoever hands it over says so, and that's all
      const { takes, at: after } = this.unknown(node, at)
      const said = ESCAPED_NAME.test(node.name) || (at.quote === null && OUTSIDE_QUOTES.test(node.name))
      return { takes: said && !values.isTyped(node) ? 'name' : takes, at: after }
    }
    if (values.isLookedUp(node)) return { takes: 'name', at: append(at, '\0') }
    // The one string it holds, as if it were written here
    if (set.length === 1 && unwrapExpression(set[0].node).type !== 'ArrayExpression') {
      const only = this.read(set[0].node, at, depth + 1)
      // const TABLE = config.table
      return only.takes !== 'nothing' && isConstantName(node) && !values.isTyped(node) ? { ...only, takes: 'nothing' } : only
    }
    // let where = ''; where += ` AND name = '${name}'`: each piece, on its own
    let takes: TakesIn = 'nothing'
    this.reading.add(binding!)
    for (const { node: value, append: added } of set) {
      // Out of steps, what's left isn't known to be harmless
      if (this.steps > MAX_STEPS) takes = worst(takes, this.unknown(node, at).takes)
      if (takes === 'value' || this.steps > MAX_STEPS) break
      takes = worst(takes, this.read(value, added ? { ...at, text: '' } : at, depth + 1).takes)
    }
    this.reading.delete(binding!)
    return { takes, at: append(at, '\0') }
  }

  private readCall(node: Extract<Node, { type: 'CallExpression' | 'OptionalCallExpression' }>, at: At, depth: number): { takes: TakesIn; at: At } {
    const { values } = this
    const name = calledName(node)
    const callee = unwrapExpression(node.callee)
    const nothing = { takes: 'nothing' as const, at: append(at, '\0') }
    if (cleansQuotes(node, at.quote) || GENERATED.test(name)) return nothing
    if (callee.type === 'Identifier') {
      const own = values.functionOf(callee)
      // What it does, where the file has it
      if (own) {
        if (this.cleans(own)) return nothing
        // buildWhere(filters) puts them in quotes itself, and marks(ids) gives a ? for each
        const gives = this.readReturns(own, at, depth)
        return gives === 'value' || gives === 'nothing' ? { takes: gives, at: nothing.at } : this.unknown(node, at)
      }
      if (name === 'String' && node.arguments.length === 1) return this.read(node.arguments[0], at, depth + 1)
      return ESCAPES_SQL.test(name) ? nothing : this.unknown(node, at)
    }
    if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression') return this.unknown(node, at)
    if (ESCAPES_SQL.test(name)) return nothing
    if (/^(?:literal|ident)$/.test(name) && callee.object.type === 'Identifier' && FORMATTER.test(callee.object.name)) return nothing
    if (KEEPS_TEXT.test(name)) return { ...this.read(callee.object, at, depth + 1), at: nothing.at }
    if (name !== 'join') return this.unknown(node, at)
    const items = this.readItems(callee.object, at, depth + 1)
    // ids.join(','): not a list the file shows
    return items ? { takes: items, at: nothing.at } : this.unknown(node, at)
  }

  /** What each string of a list takes in, joined where it stands, or null for a list out of sight */
  private readItems(list: Node, at: At, depth: number): TakesIn | null {
    list = unwrapExpression(list)
    if (++this.steps > MAX_STEPS || depth > MAX_DEPTH) return null
    const all = (items: Node[]): TakesIn => items.reduce<TakesIn>((takes, item) => {
      if (takes === 'value') return takes
      if (++this.steps > MAX_STEPS) return worst(takes, takesValue(at) ? 'value' : 'name')
      work()
      if (item.type === 'SpreadElement') return worst(takes, this.readItems(item.argument, at, depth + 1) ?? this.unknown(item.argument, at).takes)
      return worst(takes, this.read(item, at, depth + 1).takes)
    }, 'nothing')
    if (list.type === 'ArrayExpression') return all(list.elements.filter((e): e is NonNullable<typeof e> => e !== null))
    if (list.type === 'Identifier') {
      const known = this.values.itemsOf(list)
      if (known?.whole) return all(known.items)
      // One that something else may add to: addFilters(where, filter)
      if (known && (known.items.length > 0 || this.values.bindingOf(list)?.values.some(value => unwrapExpression(value.node).type === 'ArrayExpression'))) return worst('name', all(known.items))
      const set = this.values.bindingOf(list)?.values ?? []
      if (set.length === 1) return this.readItems(set[0].node, at, depth + 1)
      return OUTSIDE_QUOTES.test(list.name) ? 'name' : null
    }
    // q.where.join(' AND ')
    if (list.type === 'MemberExpression') {
      const known = this.values.itemsOf(list)
      if (known && known.items.length > 0) return worst('name', all(known.items))
    }
    if (list.type === 'ConditionalExpression') return worst(this.readItems(list.consequent, at, depth + 1) ?? 'name', this.readItems(list.alternate, at, depth + 1) ?? 'name')
    if (this.values.isConstant(list)) return 'nothing'
    if (list.type !== 'CallExpression' && list.type !== 'OptionalCallExpression') return null
    const callee = unwrapExpression(list.callee)
    if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression') return null
    const name = calledName(list)
    if (/^(?:filter|slice|sort|reverse|flat)$/.test(name)) return this.readItems(callee.object, at, depth + 1)
    if (name !== 'map' && name !== 'flatMap') return null
    const callback = unwrapExpression(list.arguments[0] ?? callee)
    if (callback.type === 'Identifier') {
      const own = this.values.functionOf(callback)
      if (own ? this.cleans(own) : ESCAPES_SQL.test(callback.name) || /^(?:Number|parseInt|parseFloat)$/.test(callback.name)) return 'nothing'
      return own ? this.readReturns(own, at, depth) : null
    }
    return /Function/.test(callback.type) ? this.readReturns(callback, at, depth) : null
  }

  /** What a function gives back takes in */
  private readReturns(fn: Node, at: At, depth: number): TakesIn {
    const { body } = fn as { body: Node }
    if (body.type !== 'BlockStatement') return this.readPiece(body, at, depth)
    let takes: TakesIn | undefined
    walkAST(body, (node) => {
      if (node.type === 'ReturnStatement' && node.argument) takes = worst(takes ?? 'nothing', this.readPiece(node.argument, at, depth))
    })
    return takes ?? 'name'
  }

  /** columns.map(c => '@' + c) and c => `:${c}` name the placeholder of a value that's passed apart */
  private readPiece(node: Node, at: At, depth: number): TakesIn {
    if (/^[@:$]$/.test(startOf(node, this.values))) return at.quote === null ? 'nothing' : 'value'
    return this.read(node, at, depth + 1).takes
  }

  /** Whether a function of the file escapes for SQL, or lets through only what a regex or a list allows */
  private cleans(fn: Node): boolean {
    let looksUp = false
    let refuses = false
    let escapes = false
    walkAST(fn, (node) => {
      if (node.type === 'CallExpression') {
        if (cleansQuotes(node, "'") || cleansQuotes(node, '"') || ESCAPES_SQL.test(calledName(node))) escapes = true
        if (/^(?:test|includes|has)$/.test(calledName(node)) && this.values.looksUp(node)) looksUp = true
      }
      if (node.type === 'ThrowStatement') refuses = true
    })
    return escapes || (looksUp && refuses) || (fn as { body: Node }).body.type !== 'BlockStatement' && this.values.isNumber((fn as { body: Node }).body)
  }
}

/** The start of the text that a string shows, for a look at whether it's SQL */
function startOf(node: Node, values: Values): string {
  for (let steps = 0; steps < MAX_STEPS; steps++) {
    node = unwrapExpression(node)
    if (node.type === 'BinaryExpression') node = node.left
    else if (node.type === 'StringLiteral') return node.value
    else if (node.type === 'TemplateLiteral') {
      const text = node.quasis[0].value.raw
      if (text !== '' || node.expressions.length === 0) return text
      node = node.expressions[0]
    } else if (node.type === 'Identifier') {
      // `${BASE} WHERE id = ${id}`
      const [value] = values.bindingOf(node)?.values ?? []
      if (!value) return ''
      node = value.node
    } else return ''
  }
  return ''
}

/**
 * Reads the SQL strings of a file. Returns what those on a line take in: the templates that start
 * there, and the strings put together with + that reach over it. `nothing` for a line that has
 * neither, which only looked like one: a regex, a + inside the SQL (`n = n + 1`), a sentence with
 * DELETE in it
 */
export function readSqlStrings(program: Node): (line: number) => TakesIn {
  const templates: { line: number; run: boolean; node: Node }[] = []
  const sums: { from: number; to: number; node: Node }[] = []
  walkAST(program, (node, parent) => {
    if (!node.loc) return
    if (node.type === 'TemplateLiteral') {
      // A tag is handed the values apart from the text: sql`…`, and postgres.js's tx`…`
      if (parent?.type === 'TaggedTemplateExpression' && (isTaggedTemplateSql(parent) || !PLAIN_TAG.test(tagName(parent.tag)))) return
      templates.push({ line: node.loc.start.line, run: parent !== null && RUNS_QUERY.test(calledName(parent)), node })
    } else if (node.type === 'BinaryExpression' && node.operator === '+') {
      if (parent?.type === 'BinaryExpression' && parent.operator === '+') return
      sums.push({ from: node.loc.start.line, to: node.loc.end.line, node })
    }
  })

  // Every string once, however many lines ask about it
  let lines: Map<number, TakesIn> | undefined
  const readAll = () => {
    const values = readValues(program)
    const read = (node: Node) => new Reader(values).read(node, { text: '', quote: null, before: '' }).takes
    const found = new Map<number, TakesIn>()
    const add = (line: number, takes: TakesIn) => found.set(line, worst(found.get(line) ?? 'nothing', takes))
    for (const { line, run, node } of templates) if (run || STATEMENT.test(startOf(node, values))) add(line, read(node))
    for (const { from, to, node } of sums) {
      if (!STATEMENT.test(startOf(node, values)) && !saysStatement(node)) continue
      const takes = read(node)
      if (takes !== 'nothing') for (let line = from; line <= to; line++) add(line, takes)
    }
    return found
  }
  return line => (lines ??= readAll()).get(line) ?? 'nothing'
}

/** Whether one of the strings a `+` puts together has a statement in it */
function saysStatement(sum: Node): boolean {
  const left = [sum]
  while (left.length > 0) {
    const node = unwrapExpression(left.pop()!)
    if (node.type === 'BinaryExpression') left.push(node.left, node.right)
    else if (node.type === 'StringLiteral' ? STATEMENT_INSIDE.test(node.value) : node.type === 'TemplateLiteral' && node.quasis.some(q => STATEMENT_INSIDE.test(q.value.raw))) return true
  }
  return false
}

function tagName(tag: Node): string {
  tag = unwrapExpression(tag)
  if (tag.type === 'MemberExpression') return tag.property.type === 'Identifier' ? tag.property.name : ''
  return tag.type === 'Identifier' ? tag.name : calledName(tag)
}
