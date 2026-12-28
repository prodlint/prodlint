import type { Node } from '@babel/types'
import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isClientComponent, isCommentLine, isTestFile } from '../utils/patterns.js'
import { findUseEffectRanges, walkAST } from '../utils/ast.js'
import { bindNames } from '../utils/scopes.js'
import { work } from '../utils/work.js'

// A server component runs on the server alone, where none of these exist
const BROWSER_ONLY_PATTERNS = [
  { pattern: /\bwindow\./, msg: 'window in a server component — it only exists in the browser, so this throws' },
  { pattern: /\bdocument\./, msg: 'document in a server component — it only exists in the browser, so this throws' },
  { pattern: /\blocalStorage\b/, msg: 'localStorage in a server component — it only exists in the browser, so this throws' },
  { pattern: /\bsessionStorage\b/, msg: 'sessionStorage in a server component — it only exists in the browser, so this throws' },
  { pattern: /\bnavigator\./, msg: 'navigator in a server component — it only exists in the browser' },
]

const CHANGING = /\bMath\s*\.\s*random\b|\bDate\b/

// Which fields a node has depends on its type; what's read here is checked first
interface AnyNode { type: string; [field: string]: any }

/** `Math.random()`, `Date.now()` or `new Date()`, or null: what gives another value each time. */
function changingCall(node: AnyNode): string | null {
  if (node.type === 'NewExpression') return node.callee.type === 'Identifier' && node.callee.name === 'Date' && node.arguments.length === 0 ? 'new Date()' : null
  if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression' || node.callee.computed) return null
  const name = `${node.callee.object.name}.${node.callee.property.name}`
  return name === 'Math.random' || name === 'Date.now' ? `${name}()` : null
}

const isFunction = (node: AnyNode) => /^(?:Arrow)?Function(?:Expression|Declaration)$/.test(node.type)

// Functions that run while the component renders, unlike a handler or an effect
const RUNS_AT_ONCE = /^(?:useState|useMemo|map|flatMap|from)$/

const calleeName = (call: AnyNode): string => call.callee.type === 'MemberExpression' ? call.callee.property.name : call.callee.name

/**
 * The calls in a client component whose value ends up in its HTML. The server renders the component
 * too, with a value of its own, and hydration fails on the difference. What isn't seen to be
 * rendered isn't reported: a handler, an effect, a ref, a key, a comparison, or a prop of another
 * component, which may do anything with it.
 */
function renderedChanges(program: Node): { node: AnyNode; call: string }[] {
  const parents = new Map<AnyNode, AnyNode>()
  const calls: { node: AnyNode; call: string }[] = []
  const names: AnyNode[] = []
  walkAST(program, (node, parent) => {
    if (parent) parents.set(node, parent)
    const call = changingCall(node)
    if (call) calls.push({ node, call })
    if (node.type === 'Identifier') names.push(node)
  })
  if (calls.length === 0) return []
  const bindings = bindNames(program) as Map<AnyNode, object>

  /** Where a value goes: `html`, into the names it's kept in, or nowhere that matters. */
  const goesTo = (from: AnyNode): 'html' | AnyNode | null => {
    for (let node = from, above = parents.get(node); above; node = above, above = parents.get(node)) {
      work()
      if (above.type === 'JSXAttribute') {
        const element = parents.get(above)
        const host = /^[a-z]/.test(element?.name?.name ?? '')
        if (!host || above.name.name === 'key' || element!.attributes.some((a: AnyNode) => a.name?.name === 'suppressHydrationWarning')) return null
        return inComponent(above) ? 'html' : null
      }
      if (above.type === 'JSXExpressionContainer' && parents.get(above)?.type === 'JSXElement') {
        const opening = parents.get(above)!.openingElement
        if (opening.attributes.some((a: AnyNode) => a.name?.name === 'suppressHydrationWarning')) return null
        return inComponent(above) ? 'html' : null
      }
      if (above.type === 'VariableDeclarator' && above.init === node) {
        const kept = above.id.type === 'ArrayPattern' ? above.id.elements[0] : above.id
        return kept?.type === 'Identifier' && inComponent(above) ? kept : null
      }
      if (above.type === 'BinaryExpression' && /^(?:[<>]=?|[!=]==?)$/.test(above.operator)) return null
      if (above.type === 'ConditionalExpression' && above.test === node) return null
      // The year changes once a year
      if (above.type === 'MemberExpression' && above.object === node && above.property.name === 'getFullYear') return null
      if (above.type === 'CallExpression' && above.callee !== node && calleeName(above) === 'useRef') return null
      if (isFunction(above) && !runsAtOnce(above)) return null
    }
    return null
  }

  const runsAtOnce = (fn: AnyNode): boolean => {
    const call = parents.get(fn)
    return call?.type === 'CallExpression' && (call.callee === fn || RUNS_AT_ONCE.test(calleeName(call) ?? ''))
  }

  /** Whether a place is in the body of a component, and not in a function that runs later. */
  const inComponent = (from: AnyNode): boolean => {
    for (let node = parents.get(from); node; node = parents.get(node)) {
      work()
      if (!isFunction(node) || runsAtOnce(node)) continue
      let holder = parents.get(node)
      while (holder?.type === 'CallExpression') holder = parents.get(holder) // memo(), forwardRef()
      const name = node.id?.name ?? (holder?.type === 'VariableDeclarator' ? holder.id.name : undefined)
      return name === undefined ? holder?.type === 'ExportDefaultDeclaration' : /^[A-Z]/.test(name)
    }
    return false
  }

  // The calls by the variable that keeps their value, so that each mention of a name is read once
  const kept = new Map<object, number[]>()
  const rendered = new Set<number>()
  calls.forEach(({ node }, i) => {
    const target = goesTo(node)
    if (target === 'html') rendered.add(i)
    const binding = target !== null && target !== 'html' && bindings.get(target)
    if (binding) kept.set(binding, [...(kept.get(binding) ?? []), i])
  })
  for (const name of kept.size > 0 ? names : []) {
    const binding = bindings.get(name)
    const waiting = binding && kept.get(binding)
    if (!waiting || goesTo(name) !== 'html') continue
    for (const i of waiting) rendered.add(i)
    kept.delete(binding)
  }
  return calls.filter((_, i) => rendered.has(i))
}

export const hydrationMismatchRule: Rule = {
  id: 'hydration-mismatch',
  name: 'Hydration Mismatch Risk',
  description: 'Detects values that differ between the server and the browser, and browser APIs in server components',
  category: 'reliability',
  severity: 'warning',
  fileExtensions: ['tsx', 'jsx', 'ts', 'js'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []

    if (isClientComponent(file.content)) return clientFindings(file)

    // Must be in app/ directory to be a server component
    if (!/(?:^|\/)(?:src\/)?app\//.test(file.relativePath)) return []

    // Skip route.ts (API routes)
    if (/route\.[jt]sx?$/.test(file.relativePath)) return []

    // Skip server-only directories inside app/ (utilities, not components)
    if (/(?:^|\/)(?:src\/)?app\/(?:lib|utils|helpers|server|actions)\//.test(file.relativePath)) return []

    // Skip pure .ts/.js files with no JSX (server utilities, not components)
    if (/\.[jt]s$/.test(file.relativePath) && !/<[A-Z]/.test(file.content)) return []

    const findings: Finding[] = []

    // Build useEffect line ranges (AST-based if available)
    let useEffectRanges: Array<{ start: number; end: number }> = []
    if (file.ast) {
      try {
        useEffectRanges = findUseEffectRanges(file.ast)
      } catch {
        // Fall through to regex-based tracking
      }
    }

    const hasAstRanges = useEffectRanges.length > 0 || (file.ast != null)
    let insideUseEffect = false

    for (let i = 0; i < file.lines.length; i++) {
      if (isCommentLine(file.lines, i, file.commentMap)) continue
      const line = file.lines[i]
      if (/\btypeof\s+(?:window|document|localStorage|sessionStorage|navigator)\b/.test(line)) continue

      // Check if line is inside a useEffect callback
      if (hasAstRanges) {
        // AST path: use precise ranges
        const inEffect = useEffectRanges.some(r => i >= r.start && i <= r.end)
        if (inEffect) continue
      } else {
        // Regex fallback: rough tracking
        if (/\buseEffect\s*\(/.test(line)) {
          insideUseEffect = true
        }
        if (insideUseEffect) {
          if (/^\s*\}\s*,\s*\[/.test(line) || /^\s*\}\s*\)\s*;?\s*$/.test(line)) {
            insideUseEffect = false
          }
          continue
        }
      }

      for (const { pattern, msg } of BROWSER_ONLY_PATTERNS) {
        const match = pattern.exec(line)
        if (match) {
          findings.push({
            ruleId: 'hydration-mismatch',
            file: file.relativePath,
            line: i + 1,
            column: match.index + 1,
            message: msg,
            severity: 'warning',
            category: 'reliability',
            fix: 'Move this into a client component (a file with "use client") and read it there in useEffect',
          })
          break
        }
      }
    }

    return findings
  },
}

function clientFindings(file: FileContext): Finding[] {
  if (!file.ast || !CHANGING.test(file.content)) return []
  return renderedChanges(file.ast.program).map(({ node, call }) => ({
    ruleId: 'hydration-mismatch',
    file: file.relativePath,
    line: node.loc!.start.line,
    column: node.loc!.start.column + 1,
    message: `${call} in what a client component renders — the server and the browser get different values, so hydration fails`,
    severity: 'warning' as const,
    category: 'reliability' as const,
    fix: call === 'Math.random()'
      ? 'Use useId() for an id. For anything else, set it in useEffect after the first render'
      : 'Set it in useEffect after the first render, or pass it in from a server component',
  }))
}
