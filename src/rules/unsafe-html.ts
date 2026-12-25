import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isCommentLine } from '../utils/patterns.js'
import { walkAST, subtreeContains, unwrapExpression } from '../utils/ast.js'
import { calledName, isConstantName, readValues } from '../utils/values.js'
import type { Values } from '../utils/values.js'
import type { Node, CallExpression, MemberExpression } from '@babel/types'
import type { Severity } from '../types.js'

// Sanitizer calls: DOMPurify.sanitize() (any receiver, e.g. purify or DOMPurify(window)),
// sanitize-html's sanitizeHtml(), and js-xss's xss() / filterXSS()
const SANITIZER_NAME = /^(?:sanitize\w*|xss|filterXSS)$/i
const SANITIZER_CALL_TEXT = /^\s*(?:await\s+)?(?:[\w$.]*\.sanitize|sanitize\w*|xss|filterXSS)\s*\(/i

/** Is `node` a sanitizer call, possibly awaited or cast: `DOMPurify.sanitize(html) as string` */
function isSanitizerCall(node: Node): boolean {
  if (node.type === 'AwaitExpression') return isSanitizerCall(node.argument)
  if (node.type === 'TSAsExpression' || node.type === 'TSSatisfiesExpression' || node.type === 'TSNonNullExpression') {
    return isSanitizerCall(node.expression)
  }
  if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return false
  const callee = node.callee
  if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
    return callee.property.type === 'Identifier' && callee.property.name === 'sanitize'
  }
  return callee.type === 'Identifier' && SANITIZER_NAME.test(callee.name)
}

/** Does `node` contain a JSON.stringify call (the JSON-LD pattern)? */
function containsJsonStringify(node: Node): boolean {
  return subtreeContains(node, (n: Node) => {
    if (n.type !== 'CallExpression') return false
    const call = n as CallExpression
    if (call.callee.type === 'MemberExpression') {
      const mem = call.callee as MemberExpression
      return mem.object.type === 'Identifier' && mem.object.name === 'JSON' &&
             mem.property.type === 'Identifier' && mem.property.name === 'stringify'
    }
    return false
  })
}

/**
 * Is the HTML in `value` sanitized: a sanitizer call, or a variable initialized from one
 * (`const clean = DOMPurify.sanitize(html)`). `value` is an innerHTML right-hand side or
 * a dangerouslySetInnerHTML value, whose `__html` is what gets checked.
 */
function isSanitized(value: Node, sanitizedNames: Set<string>): boolean {
  if (value.type === 'JSXExpressionContainer') return isSanitized(value.expression as Node, sanitizedNames)
  if (value.type === 'ObjectExpression') {
    const html = value.properties.find(p => p.type === 'ObjectProperty' &&
      ((p.key.type === 'Identifier' && p.key.name === '__html') || (p.key.type === 'StringLiteral' && p.key.value === '__html')))
    return html?.type === 'ObjectProperty' && isSanitized(html.value as Node, sanitizedNames)
  }
  if (value.type === 'Identifier') return sanitizedNames.has(value.name)
  return isSanitizerCall(value)
}

// Turns text into HTML that shows it: escapeHtml(name), encodeURIComponent(id)
const ESCAPES = /escape|sanitize|encode|DOMPurify/i
// An import that's a file's address, or its text: import logo from './logo.svg'
const ASSET = /\.(?:svg|png|jpe?g|gif|webp|avif|ico|css|html?)(?:\?.*)?$|^\//
// What a library draws, and not what someone wrote: a QR code, a diagram, highlighted code
const DRAWN = /svg|qr_?code|^qr$|mermaid|katex|highlight|shiki|renderToString|renderToStaticMarkup/i

/** The `__html` of a dangerouslySetInnerHTML value, or the value itself */
function htmlOf(value: Node): Node {
  value = unwrapExpression(value.type === 'JSXExpressionContainer' ? value.expression : value)
  if (value.type !== 'ObjectExpression') return value
  const html = value.properties.find(p => p.type === 'ObjectProperty' &&
    ((p.key.type === 'Identifier' && p.key.name === '__html') || (p.key.type === 'StringLiteral' && p.key.value === '__html')))
  return html?.type === 'ObjectProperty' ? html.value : value
}

/** Whether nothing in a piece of HTML comes from outside the source, or it's a number or escaped */
function isHarmlessHtml(node: Node, values: Values): boolean {
  node = unwrapExpression(node)
  if (values.isConstant(node) || values.isNumber(node) || isConstantName(node) || ESCAPES.test(calledName(node))) return true
  if (node.type === 'Identifier') return ASSET.test(values.importOf(node) ?? '')
  if (node.type === 'TemplateLiteral') return node.expressions.every(e => isHarmlessHtml(e, values))
  if (node.type === 'BinaryExpression') return node.operator === '+' && isHarmlessHtml(node.left, values) && isHarmlessHtml(node.right, values)
  if (node.type === 'ConditionalExpression') return isHarmlessHtml(node.consequent, values) && isHarmlessHtml(node.alternate, values)
  if (node.type === 'LogicalExpression') return isHarmlessHtml(node.right, values) && (node.operator === '&&' || isHarmlessHtml(node.left, values))
  return false
}

/**
 * How bad unsanitized HTML is, or null when it's fixed text. In a <style> it's CSS, which runs
 * nothing: a theme's colors, as in shadcn's chart. In a <script> it's a snippet with an ID in it,
 * and what a library draws isn't what a visitor wrote: both are worth a look, not a failed build
 */
function rateHtml(value: Node, tag: string | undefined, values: Values): Severity | null {
  const html = unwrapExpression(htmlOf(value))
  if (isHarmlessHtml(html, values)) return null
  if (values.isRequest(html)) return 'critical'
  if (tag === 'style') return 'info'
  const name = html.type === 'Identifier' ? html.name : calledName(html)
  return tag === 'script' || DRAWN.test(name) ? 'warning' : 'critical'
}

export const unsafeHtmlRule: Rule = {
  id: 'unsafe-html',
  name: 'Unsafe HTML Rendering',
  description: 'Detects dangerouslySetInnerHTML and other XSS vectors in JSX/DOM code',
  category: 'security',
  severity: 'critical',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    const findings: Finding[] = []

    // AST path
    if (file.ast) {
      try {
        // Variables holding sanitized HTML: const clean = DOMPurify.sanitize(html)
        const sanitizedNames = new Set<string>()
        walkAST(file.ast.program, (node: Node) => {
          if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init &&
              subtreeContains(node.init, isSanitizerCall)) {
            sanitizedNames.add(node.id.name)
          }
        })

        // Read at the first one found
        let known: Values | undefined
        const rate = (value: Node, tag?: string) => rateHtml(value, tag, known ??= readValues(file.ast!.program))
        // The props of a compiled element: jsx('style', { dangerouslySetInnerHTML: … })
        const tags = new Map<Node, string>()

        walkAST(file.ast.program, (node: Node, parent: Node | null) => {
          if (node.type === 'CallExpression' && node.arguments[0]?.type === 'StringLiteral' && node.arguments[1]?.type === 'ObjectExpression') {
            tags.set(node.arguments[1], node.arguments[0].value)
          }

          // dangerouslySetInnerHTML in JSX
          if (node.type === 'JSXAttribute') {
            const attr = node as any
            if (attr.name?.type === 'JSXIdentifier' && attr.name.name === 'dangerouslySetInnerHTML' && attr.loc) {
              // JSON.stringify in value → safe (JSON-LD pattern); sanitized → its own fix
              if (attr.value && (containsJsonStringify(attr.value) || isSanitized(attr.value, sanitizedNames))) return
              const tag = parent?.type === 'JSXOpeningElement' && parent.name.type === 'JSXIdentifier' ? parent.name.name.toLowerCase() : undefined
              const severity = attr.value ? rate(attr.value, tag) : 'critical'
              if (!severity) return

              const line = attr.loc.start.line
              findings.push({
                ruleId: 'unsafe-html',
                file: file.relativePath,
                line,
                column: file.lines[line - 1].indexOf('dangerouslySetInnerHTML') + 1,
                message: 'dangerouslySetInnerHTML is an XSS risk — sanitize with DOMPurify or similar',
                severity,
                category: 'security',
                fix: 'Sanitize HTML with DOMPurify before rendering: DOMPurify.sanitize(html)',
              })
            }
          }

          // dangerouslySetInnerHTML in object literal (e.g. const props = { dangerouslySetInnerHTML: ... })
          if (node.type === 'ObjectProperty') {
            const prop = node as any
            if (
              prop.key?.type === 'Identifier' && prop.key.name === 'dangerouslySetInnerHTML' &&
              prop.loc
            ) {
              if (prop.value && (containsJsonStringify(prop.value) || isSanitized(prop.value, sanitizedNames))) return
              const severity = rate(prop.value, parent ? tags.get(parent) : undefined)
              if (!severity) return

              const line = prop.loc.start.line
              findings.push({
                ruleId: 'unsafe-html',
                file: file.relativePath,
                line,
                column: file.lines[line - 1].indexOf('dangerouslySetInnerHTML') + 1,
                message: 'dangerouslySetInnerHTML is an XSS risk — sanitize with DOMPurify or similar',
                severity,
                category: 'security',
                fix: 'Sanitize HTML with DOMPurify before rendering: DOMPurify.sanitize(html)',
              })
            }
          }

          // .innerHTML = assignment
          if (node.type === 'AssignmentExpression') {
            const assign = node as any
            if (
              assign.left?.type === 'MemberExpression' &&
              assign.left.property?.type === 'Identifier' &&
              assign.left.property.name === 'innerHTML' &&
              assign.loc
            ) {
              if (isSanitized(assign.right, sanitizedNames)) return
              const severity = rate(assign.right)
              if (!severity) return

              const line = assign.loc.start.line
              findings.push({
                ruleId: 'unsafe-html',
                file: file.relativePath,
                line,
                column: file.lines[line - 1].indexOf('.innerHTML') + 1,
                message: 'Direct innerHTML assignment is an XSS risk',
                severity,
                category: 'security',
                fix: 'Sanitize HTML with DOMPurify before rendering: DOMPurify.sanitize(html)',
              })
            }
          }
        })
        return findings
      } catch {
        // AST walk failed, fall through to regex
      }
    }

    // Regex fallback
    for (let i = 0; i < file.lines.length; i++) {
      if (isCommentLine(file.lines, i, file.commentMap)) continue

      const line = file.lines[i]

      if (/dangerouslySetInnerHTML\s*=/.test(line) || /dangerouslySetInnerHTML\s*:/.test(line)) {
        const context: string[] = [line]
        for (let j = 1; j <= 2 && i + j < file.lines.length; j++) {
          const nextLine = file.lines[i + j]
          if (/^\s*<[^/]|^\s*(const|let|var|return|export|import)\s/.test(nextLine)) break
          context.push(nextLine)
        }
        const expr = context.join(' ')
        if (/__html\s*:\s*JSON\.stringify/.test(expr)) continue
        const html = /__html\s*:/.exec(expr)
        if (html && SANITIZER_CALL_TEXT.test(expr.slice(html.index + html[0].length))) continue

        findings.push({
          ruleId: 'unsafe-html',
          file: file.relativePath,
          line: i + 1,
          column: line.indexOf('dangerouslySetInnerHTML') + 1,
          message: 'dangerouslySetInnerHTML is an XSS risk — sanitize with DOMPurify or similar',
          severity: 'critical',
          category: 'security',
          fix: 'Sanitize HTML with DOMPurify before rendering: DOMPurify.sanitize(html)',
        })
      }

      const innerHtml = /\w\.innerHTML\s*=/.exec(line)
      if (innerHtml && !SANITIZER_CALL_TEXT.test(line.slice(innerHtml.index + innerHtml[0].length))) {
        findings.push({
          ruleId: 'unsafe-html',
          file: file.relativePath,
          line: i + 1,
          column: line.indexOf('.innerHTML') + 1,
          message: 'Direct innerHTML assignment is an XSS risk',
          severity: 'critical',
          category: 'security',
          fix: 'Sanitize HTML with DOMPurify before rendering: DOMPurify.sanitize(html)',
        })
      }
    }

    return findings
  },
}
