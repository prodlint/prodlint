import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isCommentLine, isTestFile } from '../utils/patterns.js'
import { blankNodes, walkAST, isStaticString, isUserInputNode, unwrapExpression } from '../utils/ast.js'
import { readValues } from '../utils/values.js'
import type { Values } from '../utils/values.js'
import type { Node, CallExpression, MemberExpression } from '@babel/types'

// Direct user input → warning (was critical — regex can't reliably distinguish)
const DIRECT_INPUT_PATTERNS: RegExp[] = [
  // redirect(searchParams.get(...)) or redirect(searchParams.get('x')!)
  /redirect\s*\(\s*(?:searchParams|query|params)\s*\.get\s*\(/,
  // redirect(req.query.x) or redirect(request.nextUrl.searchParams.get(...))
  /redirect\s*\(\s*req(?:uest)?\.(?:query|nextUrl\.searchParams\.get)\s*[.(]/,
  // NextResponse.redirect(new URL(userInput))
  /NextResponse\.redirect\s*\(\s*new\s+URL\s*\(\s*(?:searchParams|query|params)\s*\.get\s*\(/,
]

// Variable names that could be user input → warning (may be validated upstream)
const WARNING_PATTERNS: RegExp[] = [
  /redirect\s*\(\s*(?:url|returnUrl|returnTo|redirectUrl|redirectTo|next|callbackUrl|destination|redirect|goto|to|target|uri|href)\s*[,)]/,
]

const SUSPICIOUS_VAR_NAMES = new Set([
  'url', 'returnUrl', 'returnTo', 'redirectUrl', 'redirectTo',
  'next', 'callbackUrl', 'destination', 'redirect', 'goto',
  'to', 'target', 'uri', 'href',
])

// Looks at where it goes first: next.startsWith('/'), isSafeRedirect(next), new URL(next).origin
const CHECKS_TARGET = /\.startsWith\s*\(\s*['"`]\/|\.(?:origin|host|hostname)\s*[!=]==?|\b\w{0,40}?(?:[aA]llow(?:ed|list)|[sS]afe|[sS]anitize|[vV]alid(?:ate)?|[tT]rusted)\w{0,40}?(?:Url|URL|Redirect|Path|Next|Target|Origin|Destination|Return)\w*|\b(?:ALLOWED|SAFE|TRUSTED)_\w+/
// What a server answers a redirect with, or a browser is sent off by
const RESPONSE = /^(?:NextResponse|Response|res|response|reply|c|ctx)$/

/**
 * Whether the request says where a redirect goes: all of the target, or what comes first in it,
 * or what's right after the origin, where "@evil.com" makes the origin a username:
 * `${origin}${next}`. After a / it only picks a page
 */
function requestPicksTarget(target: Node, values: Values): boolean {
  target = unwrapExpression(target)
  if (target.type === 'NewExpression' && target.callee.type === 'Identifier' && target.callee.name === 'URL' && target.arguments.length > 0) {
    return requestPicksTarget(target.arguments[0], values)
  }
  if (target.type !== 'TemplateLiteral') return target.type !== 'BinaryExpression' && values.comesFromRequest(target)
  const [first, second] = target.expressions
  if (!first || target.quasis[0].value.raw !== '') return false
  return values.comesFromRequest(first) || (second !== undefined && target.quasis[1].value.raw === '' && values.comesFromRequest(second))
}

export const openRedirectRule: Rule = {
  id: 'open-redirect',
  name: 'Open Redirect',
  description: 'Detects user-controlled input passed directly to redirect functions',
  category: 'security',
  severity: 'warning',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    const findings: Finding[] = []

    // AST path
    if (file.ast) {
      try {
        let values: Values | undefined
        let checked: boolean | undefined
        const source = () => blankNodes(file.content, file.ast?.comments ?? [])
        // Request input under any name, unless the file looks at where it goes
        const fromRequest = (target: Node) =>
          requestPicksTarget(target, values ??= readValues(file.ast!.program)) && !(checked ??= CHECKS_TARGET.test(source())) && !isTestFile(file.relativePath)

        walkAST(file.ast.program, (node: Node) => {
          // window.location.href = searchParams.get('next')
          if (node.type === 'AssignmentExpression' && node.loc && /^(?:window\.|document\.)?location(?:\.href)?$/.test(nameOf(node.left)) && fromRequest(node.right)) {
            findings.push({
              ruleId: 'open-redirect',
              file: file.relativePath,
              line: node.loc.start.line,
              column: node.loc.start.column + 1,
              message: 'User input in redirect — validate against an allowlist to prevent open redirect',
              severity: 'warning',
              category: 'security',
              fix: 'Validate the redirect URL against an allowlist of trusted domains',
            })
            return
          }
          if (node.type !== 'CallExpression') return
          const call = node as CallExpression
          if (!call.loc) return

          // Match redirect() or NextResponse.redirect()
          let isRedirect = false
          if (call.callee.type === 'Identifier' && call.callee.name === 'redirect') {
            isRedirect = true
          }
          if (call.callee.type === 'MemberExpression') {
            const mem = call.callee as MemberExpression
            if (
              mem.object.type === 'Identifier' && RESPONSE.test(mem.object.name) &&
              mem.property.type === 'Identifier' && mem.property.name === 'redirect'
            ) {
              isRedirect = true
            }
          }
          if (!isRedirect) return

          // Express takes a status first: res.redirect(302, url)
          const arg = call.arguments.length > 1 && call.arguments[0].type === 'NumericLiteral' ? call.arguments[1] : call.arguments[0]
          if (!arg) return
          const nextOnly = arg === call.arguments[0] && /^(?:NextResponse\.)?redirect$/.test(nameOf(call.callee))

          // Static string arg → safe, skip
          if (isStaticString(arg)) return

          // For NextResponse.redirect(new URL(x, base)), check x
          let targetArg = arg
          if (arg.type === 'NewExpression' && arg.callee.type === 'Identifier' && arg.callee.name === 'URL') {
            targetArg = arg.arguments[0]
            if (!targetArg) return
            if (isStaticString(targetArg)) return
          }

          const lineNum = call.loc.start.line
          const col = call.loc.start.column + 1

          // User input → warning
          if (isUserInputNode(unwrapExpression(targetArg)) || fromRequest(arg)) {
            findings.push({
              ruleId: 'open-redirect',
              file: file.relativePath,
              line: lineNum,
              column: col,
              message: 'User input in redirect — validate against an allowlist to prevent open redirect',
              severity: 'warning',
              category: 'security',
              fix: 'Validate the redirect URL against an allowlist of trusted domains',
            })
            return
          }

          // Suspicious variable name → warning
          if (nextOnly && targetArg.type === 'Identifier' && SUSPICIOUS_VAR_NAMES.has(targetArg.name)) {
            findings.push({
              ruleId: 'open-redirect',
              file: file.relativePath,
              line: lineNum,
              column: col,
              message: 'Possible user input in redirect — verify the URL is validated before use',
              severity: 'warning',
              category: 'security',
              fix: 'Validate the redirect URL against an allowlist of trusted domains',
            })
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

      for (const pattern of DIRECT_INPUT_PATTERNS) {
        const match = pattern.exec(line)
        if (match) {
          findings.push({
            ruleId: 'open-redirect',
            file: file.relativePath,
            line: i + 1,
            column: match.index + 1,
            message: 'User input in redirect — validate against an allowlist to prevent open redirect',
            severity: 'warning',
            category: 'security',
            fix: 'Validate the redirect URL against an allowlist of trusted domains',
          })
          break
        }
      }

      for (const pattern of WARNING_PATTERNS) {
        const match = pattern.exec(line)
        if (match) {
          // Don't double-report if a direct input pattern already matched
          if (findings.some(f => f.line === i + 1)) break
          findings.push({
            ruleId: 'open-redirect',
            file: file.relativePath,
            line: i + 1,
            column: match.index + 1,
            message: 'Possible user input in redirect — verify the URL is validated before use',
            severity: 'warning',
            category: 'security',
            fix: 'Validate the redirect URL against an allowlist of trusted domains',
          })
          break
        }
      }
    }

    return findings
  },
}

/** A dotted name as it's written: window.location.href */
function nameOf(node: Node): string {
  if (node.type === 'Identifier') return node.name
  return node.type === 'MemberExpression' && !node.computed && node.property.type === 'Identifier' ? `${nameOf(node.object)}.${node.property.name}` : ''
}
