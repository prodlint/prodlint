import { work } from './work.js'
import { parse } from '@babel/parser'
import type { ParseResult } from '@babel/parser'
import type {
  File,
  Node,
  ForStatement,
  ForInStatement,
  ForOfStatement,
  WhileStatement,
  DoWhileStatement,
  CallExpression,
  TaggedTemplateExpression,
  ImportDeclaration,
  StringLiteral,
  MemberExpression,
  TemplateLiteral,
} from '@babel/types'

export type { ParseResult }

/**
 * Parse a JS/TS/JSX/TSX file into a Babel AST.
 * Returns null on parse failure (graceful fallback to regex).
 */
export function parseFile(content: string, fileName: string): ParseResult<File> | null {
  const plugins: any[] = ['decorators']

  if (/\.(?:tsx?|[mc]ts)$/.test(fileName)) {
    plugins.push('typescript')
  }
  if (/\.[jt]sx$/.test(fileName)) {
    plugins.push('jsx')
  }
  // .js/.mjs/.cjs files may also use JSX (common in React projects)
  if (/\.(js|mjs|cjs)$/.test(fileName)) {
    plugins.push('jsx')
  }

  try {
    const ast = parse(content, {
      sourceType: 'module',
      allowImportExportEverywhere: true,
      allowReturnOutsideFunction: true,
      errorRecovery: true,
      plugins,
    })
    // a?.b and a?.() are what a.b and a() are to every rule. As types of their own, each place that
    // doesn't list them is blind to code that only guards against null
    if (content.includes('?.')) {
      walkAST(ast.program, (node) => {
        if (node.type === 'OptionalMemberExpression') (node as Node).type = 'MemberExpression'
        else if (node.type === 'OptionalCallExpression') (node as Node).type = 'CallExpression'
      })
    }
    return ast
  } catch {
    return null
  }
}

/**
 * Strip what wraps an expression without changing what it is:
 * x as T, x satisfies T, x!, <T>x, (x), await x
 */
export function unwrapExpression(node: Node): Node {
  while (
    node.type === 'TSAsExpression' || node.type === 'TSSatisfiesExpression' || node.type === 'TSNonNullExpression' ||
    node.type === 'TSTypeAssertion' || node.type === 'ParenthesizedExpression' || node.type === 'AwaitExpression'
  ) {
    node = node.type === 'AwaitExpression' ? node.argument : node.expression
  }
  return node
}

/**
 * Simple recursive AST visitor (depth-first).
 * Calls visitor(node, parent) for every node.
 */
export function walkAST(
  node: Node | null | undefined,
  visitor: (node: Node, parent: Node | null) => void,
  parent: Node | null = null,
): void {
  if (!node || typeof node !== 'object') return

  // A list of what's left, not a call for each level: a query put together from thousands of
  // strings is a tree that deep, and running out of stack would end the scan
  const left: (Node | null)[] = [node, parent]
  while (left.length > 0) {
    const above = left.pop() as Node | null
    const current = left.pop() as Node
    work()
    visitor(current, above)
    pushChildren(left, current)
  }
}

/** Adds a node's children to a list that's read from its end, each with its parent after it: the first is read first */
function pushChildren(left: (Node | null)[], node: Node): void {
  const from = left.length
  for (const key of Object.keys(node)) {
    if (key === 'start' || key === 'end' || key === 'loc' || key === 'type') continue
    const val = (node as any)[key]
    if (Array.isArray(val)) {
      for (const item of val) if (item && typeof item === 'object' && item.type) left.push(node, item)
    } else if (val && typeof val === 'object' && val.type) {
      left.push(node, val)
    }
  }
  // Pushed as parent, child and turned around: child, parent, with the last child first
  for (let a = from, b = left.length - 1; a < b; a++, b--) [left[a], left[b]] = [left[b], left[a]]
}

// Prisma's raw queries. As a tag, each sends what the template interpolates as parameters
const PRISMA_RAW_TAG = /^\$(?:queryRaw|executeRaw)$/

/**
 * Check if a node is a tagged template expression with a known safe SQL tag.
 */
export function isTaggedTemplateSql(node: TaggedTemplateExpression): boolean {
  const tag = node.tag

  // sql`...`, or $queryRaw`...` taken off its client
  if (tag.type === 'Identifier' && (tag.name === 'sql' || PRISMA_RAW_TAG.test(tag.name))) return true

  // Prisma.sql`...`, db.sql`...`, db.query`...`, and prisma.$queryRaw`...` or tx.$executeRaw`...`
  // on any receiver. A type argument, prisma.$queryRaw<Row[]>`...`, is on the node, not on the tag
  if (tag.type === 'MemberExpression') {
    const prop = tag.property
    if (prop.type === 'Identifier' && (prop.name === 'sql' || prop.name === 'query' || prop.name === 'raw' || PRISMA_RAW_TAG.test(prop.name))) {
      return true
    }
  }

  return false
}

interface LoopRange {
  loopLine: number   // 0-indexed
  bodyStart: number  // 0-indexed
  bodyEnd: number    // 0-indexed
}

/**
 * Find loop body ranges using AST (accurate, no brace counting).
 * Returns for/while/do-while/forEach/map body locations (0-indexed lines).
 */
export function findLoopsAST(ast: ParseResult<File>): LoopRange[] {
  const loops: LoopRange[] = []

  walkAST(ast.program, (node) => {
    // for / for-in / for-of / while / do-while
    if (
      node.type === 'ForStatement' ||
      node.type === 'ForInStatement' ||
      node.type === 'ForOfStatement' ||
      node.type === 'WhileStatement' ||
      node.type === 'DoWhileStatement'
    ) {
      const loop = node as ForStatement | ForInStatement | ForOfStatement | WhileStatement | DoWhileStatement
      const body = loop.body
      if (body.loc && node.loc) {
        loops.push({
          loopLine: node.loc.start.line - 1,
          bodyStart: body.loc.start.line - 1,
          bodyEnd: body.loc.end.line - 1,
        })
      }
    }

    // .forEach() / .map() calls
    if (node.type === 'CallExpression') {
      const call = node as CallExpression
      if (
        call.callee.type === 'MemberExpression' &&
        call.callee.property.type === 'Identifier' &&
        (call.callee.property.name === 'forEach' || call.callee.property.name === 'map')
      ) {
        const callback = call.arguments[0]
        if (callback && callback.loc && node.loc) {
          loops.push({
            loopLine: node.loc.start.line - 1,
            bodyStart: callback.loc.start.line - 1,
            bodyEnd: callback.loc.end.line - 1,
          })
        }
      }
    }
  })

  return loops
}

export interface ImportSource {
  source: string
  line: number
  /** `import type`, which is gone once it's compiled */
  typeOnly?: boolean
}

/**
 * Extract all import/require sources from AST with line numbers.
 */
export function getImportSources(ast: ParseResult<File>): ImportSource[] {
  const sources: ImportSource[] = []

  walkAST(ast.program, (node) => {
    // import ... from 'x'
    if (node.type === 'ImportDeclaration') {
      const decl = node as ImportDeclaration
      const typeOnly = decl.importKind === 'type' ||
        (decl.specifiers.length > 0 && decl.specifiers.every(s => s.type === 'ImportSpecifier' && s.importKind === 'type'))
      sources.push({ source: decl.source.value, line: decl.loc?.start.line ?? 1, ...(typeOnly && { typeOnly }) })
    }

    // const x = require('y') or dynamic import('x')
    if (node.type === 'CallExpression') {
      const call = node as CallExpression
      if (
        call.callee.type === 'Identifier' &&
        call.callee.name === 'require' &&
        call.arguments.length === 1 &&
        call.arguments[0].type === 'StringLiteral'
      ) {
        sources.push({ source: (call.arguments[0] as StringLiteral).value, line: node.loc?.start.line ?? 1 })
      }
      // dynamic import('x') — Babel parses as CallExpression with callee.type === 'Import'
      if (
        (call.callee as any).type === 'Import' &&
        call.arguments.length >= 1 &&
        call.arguments[0].type === 'StringLiteral'
      ) {
        sources.push({ source: (call.arguments[0] as StringLiteral).value, line: node.loc?.start.line ?? 1 })
      }
    }
  })

  return sources
}

/**
 * Check if a node represents user input (request params, search params, form data).
 * Matches: req.query.x, req.body.x, req.params.x, searchParams.get(),
 *          formData.get(), request.nextUrl.searchParams.get()
 */
export function isUserInputNode(node: Node): boolean {
  // req.query.x, req.body.x, req.params.x, request.query.x, etc.
  if (node.type === 'MemberExpression') {
    const mem = node as MemberExpression
    if (mem.object.type === 'MemberExpression') {
      const inner = mem.object as MemberExpression
      if (inner.object.type === 'Identifier') {
        const objName = inner.object.name
        if (objName === 'req' || objName === 'request') {
          if (inner.property.type === 'Identifier') {
            const prop = inner.property.name
            if (prop === 'query' || prop === 'body' || prop === 'params') return true
          }
        }
      }
    }
  }

  // searchParams.get(), formData.get()
  if (node.type === 'CallExpression') {
    const call = node as CallExpression
    if (call.callee.type === 'MemberExpression') {
      const callee = call.callee as MemberExpression
      if (callee.property.type === 'Identifier' && callee.property.name === 'get') {
        // searchParams.get()
        if (callee.object.type === 'Identifier') {
          const name = callee.object.name
          if (name === 'searchParams' || name === 'formData') return true
        }
        // request.nextUrl.searchParams.get()
        if (callee.object.type === 'MemberExpression') {
          const inner = callee.object as MemberExpression
          if (inner.property.type === 'Identifier' && inner.property.name === 'searchParams') {
            return true
          }
        }
      }
    }
  }

  return false
}

/**
 * Check if a node is a static string (StringLiteral or TemplateLiteral with 0 expressions).
 */
export function isStaticString(node: Node): boolean {
  if (node.type === 'StringLiteral') return true
  if (node.type === 'TemplateLiteral') {
    return (node as TemplateLiteral).expressions.length === 0
  }
  return false
}

/**
 * Find useEffect callback body line ranges (0-indexed).
 * Returns array of {start, end} for each useEffect's callback body.
 */
export function findUseEffectRanges(ast: ParseResult<File>): Array<{ start: number; end: number }> {
  const ranges: Array<{ start: number; end: number }> = []

  walkAST(ast.program, (node) => {
    if (node.type !== 'CallExpression') return
    const call = node as CallExpression
    if (call.callee.type !== 'Identifier' || call.callee.name !== 'useEffect') return
    const callback = call.arguments[0]
    if (!callback || !callback.loc) return
    ranges.push({
      start: callback.loc.start.line - 1,
      end: callback.loc.end.line - 1,
    })
  })

  return ranges
}

/**
 * Check if any node in a subtree matches a predicate, not going into the nodes in `skip`.
 */
export function subtreeContains(
  node: Node,
  predicate: (n: Node, parent: Node | null) => boolean,
  skip?: Set<Node>,
  parent: Node | null = null,
): boolean {
  const left: (Node | null)[] = [node, parent]
  while (left.length > 0) {
    const above = left.pop() as Node | null
    const current = left.pop() as Node
    if (skip?.has(current)) continue
    work()
    if (predicate(current, above)) return true
    pushChildren(left, current)
  }
  return false
}

// The source with these nodes' code blanked out, keeping offsets
export function blankNodes(content: string, nodes: { start?: number | null; end?: number | null }[]): string {
  work(content.length / 100)
  const ranges = nodes.filter(n => typeof n.start === 'number' && typeof n.end === 'number').sort((a, b) => a.start! - b.start!)
  let code = ''
  let at = 0
  for (const { start, end } of ranges) {
    if (end! <= at) continue
    const from = Math.max(start!, at)
    code += content.slice(at, from) + ' '.repeat(end! - from)
    at = end!
  }
  return code + content.slice(at)
}
