import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isCommentLine, isTestFile } from '../utils/patterns.js'
import { getImportSources, walkAST, subtreeContains, unwrapExpression } from '../utils/ast.js'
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

// Turns text into HTML that shows it: escapeHtml(name), encodeURIComponent(id), he.encode(text). Not
// unescape(), which does the opposite
const ESCAPES = /^(?:_?esc(?:ape)?(?:d|_?(?:html|xml|text|attr(?:ibute)?s?|markup|chars|string|entities))*|(?:html|xml|text)_?(?:escape|encode|entities)\w*|encode(?:URI(?:Component)?|_?(?:html|xml|entities)\w*)?|sanitize\w*|xss|filterXSS)$/i
// An import that's a file's address, or its text: import logo from './logo.svg'
const ASSET = /\.(?:svg|png|jpe?g|gif|webp|avif|ico|css|html?)(?:\?.*)?$|^\//
// What a library draws, and not what someone wrote: a QR code, a diagram, highlighted code. By the
// name of what it gives and by the library, which the file has to import: `svgContent` can be a prop
const DRAWN = /svg|qr_?code|^qr$|mermaid|katex|highlight|shiki|barcode|chart|diagram|renderToString|renderToStaticMarkup/i
// By the package's whole name: @/lib/prisma isn't prismjs
const DRAWS = /^(?:shiki|@shikijs\/.*|mermaid|katex|(?:rehype|remark)-katex|@?qr-?code[\w-]*|qrcode\.react|highlight\.js|lowlight|prismjs|prism-react-renderer|refractor|jsbarcode|bwip-js|viz\.js|@viz-js\/.*|@?graphviz[\w-]*|mathjax[\w-]*|@multiavatar\/.*|@dicebear\/.*|jdenticon|react-dom\/server)(?:\/.*)?$/i
const CODE_NAME = /^(?:html|code|highlighted\w*)$/
const MARKDOWN = /^(?:marked|markdown-it|showdown|snarkdown|micromark|remark(?:-.*)?|rehype-raw|turndown|he|html-react-parser)$/
const TRANSLATES = /^(?:\$?t|_t|tr|translate|i18n|gettext|__)$/
// What goes in an analytics or a chat snippet: an ID, a key, a domain
const SNIPPET_VALUE = /(?:^|[a-z\d_])(?:id|ids|key|token|nonce|domain|host|src|url|version|locale|lang|theme|config|env|currency|layer|name)$|^(?:id|key|token|nonce|domain|host|src|url|config|theme|storageKey|defaultTheme|attribute)$/i

/** The `__html` of a dangerouslySetInnerHTML value, or the value itself */
function htmlOf(value: Node): Node {
  value = unwrapExpression(value.type === 'JSXExpressionContainer' ? value.expression : value)
  if (value.type !== 'ObjectExpression') return value
  const html = value.properties.find(p => p.type === 'ObjectProperty' &&
    ((p.key.type === 'Identifier' && p.key.name === '__html') || (p.key.type === 'StringLiteral' && p.key.value === '__html')))
  return html?.type === 'ObjectProperty' ? html.value : value
}

/** Whether a function of the file escapes HTML: it writes &lt;, sets textContent, or calls what does */
const escapesHtml = (fn: Node): boolean => subtreeContains(fn, n =>
  (n.type === 'StringLiteral' && /&(?:lt|#0*60|#x0*3c);/i.test(n.value)) || (n.type === 'Identifier' && n.name === 'textContent') || isSanitizerCall(n))

/** Whether a call escapes: by what the function does where the file has it, else by its name */
function isEscaped(node: Node, values: Values): boolean {
  if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return false
  const own = values.functionOf(unwrapExpression(node.callee))
  return own ? escapesHtml(own) : ESCAPES.test(calledName(node))
}

/** Whether nothing in a piece of HTML comes from outside the source, or it's a number or escaped */
function isHarmlessHtml(node: Node, values: Values): boolean {
  node = unwrapExpression(node)
  if (values.isConstant(node) || values.isNumber(node) || (isConstantName(node) && !values.isTyped(node)) || isEscaped(node, values)) return true
  if (node.type === 'Identifier') return ASSET.test(values.importOf(node) ?? '')
  if (node.type === 'TemplateLiteral') return node.expressions.every(e => isHarmlessHtml(e, values))
  if (node.type === 'BinaryExpression') return node.operator === '+' && isHarmlessHtml(node.left, values) && isHarmlessHtml(node.right, values)
  if (node.type === 'ConditionalExpression') return isHarmlessHtml(node.consequent, values) && isHarmlessHtml(node.alternate, values)
  if (node.type === 'LogicalExpression') return isHarmlessHtml(node.right, values) && (node.operator === '&&' || isHarmlessHtml(node.left, values))
  return false
}

/**
 * Whether a script shows something put into it that isn't what a snippet takes: `"${user.name}"`, and
 * not gtag('config', '${measurementId}'). What a call gives is out of sight, and so is a script
 * that's all somewhere else
 */
function putsDataIn(script: Node, values: Values, depth = 0): boolean {
  script = unwrapExpression(script)
  if (depth > 5 || isHarmlessHtml(script, values)) return false
  if (script.type === 'Identifier') {
    // const themeScript = `(${setTheme.toString()})()`
    const set = values.bindingOf(script)?.values ?? []
    if (depth === 0) return set.length === 1 && putsDataIn(set[0].node, values, depth + 1)
    return !SNIPPET_VALUE.test(script.name)
  }
  const parts = script.type === 'TemplateLiteral' ? script.expressions : script.type === 'BinaryExpression' ? [script.left, script.right] : null
  if (parts) return parts.some(part => putsDataIn(part, values, depth + 1))
  return depth > 0 && script.type === 'MemberExpression' && script.property.type === 'Identifier' &&
    (/^name$/i.test(script.property.name) || !SNIPPET_VALUE.test(script.property.name))
}

/**
 * Whether a library the file imports drew it: await codeToHtml(code), hljs.highlight(code).value,
 * highlighter.codeToHtml(code) of a highlighter it made, or a useMemo() of one of those
 */
function isDrawn(html: Node, values: Values, depth = 0): boolean {
  html = unwrapExpression(html)
  if (depth > 5) return false
  if (html.type === 'Identifier') return values.setFrom(html).some(from => isDrawn(from, values, depth + 1))
  if (html.type === 'MemberExpression') return isDrawn(html.object, values, depth + 1)
  if (html.type !== 'CallExpression') return false
  if (DRAWS.test(values.importedAs(html.callee)?.source ?? '')) return true
  const callee = unwrapExpression(html.callee)
  if (callee.type === 'MemberExpression' && isDrawn(callee.object, values, depth + 1)) return true
  const [callback] = html.arguments
  return calledName(html) === 'useMemo' && callback?.type === 'ArrowFunctionExpression' && callback.body.type !== 'BlockStatement' && isDrawn(callback.body, values, depth + 1)
}

/**
 * How bad unsanitized HTML is, or null when it's fixed text. CSS that the code puts together for a
 * <style> is a theme's colors, as in shadcn's chart; CSS from somewhere else can close the tag. In a
 * <script> an ID is a snippet's, and what a library draws isn't what a visitor wrote: both are worth
 * a look, not a failed build
 */
function rateHtml(value: Node, tag: string | undefined, values: Values, draws: boolean): Severity | null {
  const html = unwrapExpression(htmlOf(value))
  if (isHarmlessHtml(html, values)) return null
  if (values.isTyped(html)) return 'critical'
  if (tag === 'style') return html.type === 'Identifier' || html.type === 'MemberExpression' ? 'warning' : 'info'
  if (tag === 'script') return putsDataIn(html, values) ? 'critical' : 'warning'
  const name = html.type === 'Identifier' ? html.name : html.type === 'MemberExpression' && html.property.type === 'Identifier' ? html.property.name : calledName(html)
  // t('login.title'): the project's own translations
  if (html.type === 'CallExpression' && TRANSLATES.test(calledName(html)) && html.arguments[0]?.type === 'StringLiteral' && html.arguments.length === 1) return 'warning'
  // drawMermaid(source) of another file may do what a library's would. highlightMatch() of this one shows
  const elsewhere = html.type === 'CallExpression' && !values.functionOf(unwrapExpression(html.callee))
  // const html = await codeToHtml(code): shiki's, whatever it's put in
  if (isDrawn(html, values) || (draws && CODE_NAME.test(name))) return 'warning'
  return DRAWN.test(name) && (draws || elsewhere || /^qr|qr_?code/i.test(name)) ? 'warning' : 'critical'
}

export const unsafeHtmlRule: Rule = {
  id: 'unsafe-html',
  name: 'Unsafe HTML Rendering',
  description: 'Detects dangerouslySetInnerHTML and other XSS vectors in JSX/DOM code',
  category: 'security',
  severity: 'critical',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    // A test shows its HTML to no one
    if (isTestFile(file.relativePath)) return []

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

        // Next to a markdown library, `html` can be what that made of someone's text
        const sources = getImportSources(file.ast).map(({ source }) => source)
        const draws = sources.some(source => DRAWS.test(source)) && !sources.some(source => MARKDOWN.test(source))
        // Read at the first one found
        let known: Values | undefined
        const rate = (value: Node, tag?: string) => rateHtml(value, tag, known ??= readValues(file.ast!.program), draws)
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
