import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isCommentLine, isTestFile, isApiRoute } from '../utils/patterns.js'
import { blankNodes, walkAST, isStaticString, isUserInputNode, unwrapExpression } from '../utils/ast.js'
import { mayServe } from '../utils/server-routes.js'
import { readValues } from '../utils/values.js'
import type { Values } from '../utils/values.js'
import type { Node, CallExpression, MemberExpression } from '@babel/types'

const USER_INPUT_IN_FETCH = [
  /fetch\s*\(\s*(?:req|request)\.(?:body|query|params|nextUrl)/,
  /fetch\s*\(\s*(?:url|href|endpoint|target|link|src)\s*[,)]/,
  /fetch\s*\(\s*searchParams\.get\s*\(/,
  /fetch\s*\(\s*formData\.get\s*\(/,
  /new\s+URL\s*\(\s*(?:req|request)\.(?:body|query)/,
  /axios\s*[.(]\s*(?:req|request)\.(?:body|query)/,
  /axios\.get\s*\(\s*(?:url|href|endpoint|target|link)\s*[,)]/,
]

const VALIDATION_PATTERNS = [
  /allowlist/i,
  /allowedUrls/i,
  /allowedHosts/i,
  /allowedDomains/i,
  /whitelist/i,
  /validUrl/i,
  /validateUrl/i,
  /URL\.canParse/,
  /new\s+URL\s*\(.*\)\.host/,
  /\.startsWith\s*\(\s*['"]https?:\/\//,
  /\.hostname\s*[!=]==?\s*['"`]/,
  // isAllowedUrl(url), assertPublicHost(host), isPrivateIp(ip), checkSsrf(url)
  /\b(?:is|assert|check|ensure|verify|validate)\w*(?:Allowed|Safe|Public|Private|External|Internal|Trusted|Ssrf|SSRF|Host|Domain|Origin)\w*\s*\(/,
  /\b(?:ALLOWED|TRUSTED|SAFE)_\w+/,
]

const SUSPICIOUS_URL_VARS = new Set([
  'url', 'href', 'endpoint', 'target', 'link', 'src',
])

/**
 * Whether the request says which host a URL is for: all of the URL, or what comes first in it.
 * After the host it only picks a path: `https://api.example.com/users/${id}`
 */
function requestPicksHost(url: Node, values: Values): boolean {
  url = unwrapExpression(url)
  if (url.type === 'NewExpression' && url.callee.type === 'Identifier' && url.callee.name === 'URL' && url.arguments.length > 0) {
    // new URL(path, base) is the base's host, unless the path is a whole URL of its own
    return requestPicksHost(url.arguments[0], values)
  }
  if (url.type === 'TemplateLiteral') {
    const start = url.quasis[0].value.raw
    return /^(?:https?:\/\/(?:[\w-]+\.)*)?$/.test(start) && url.expressions.length > 0 && values.comesFromRequest(url.expressions[0])
  }
  if (url.type === 'BinaryExpression' && url.operator === '+') {
    let first: Node = url
    let next: Node = url
    while (first.type === 'BinaryExpression') { next = first; first = unwrapExpression(first.left) }
    if (first.type === 'StringLiteral') return /^https?:\/\/$/.test(first.value) && next.type === 'BinaryExpression' && values.comesFromRequest(next.right)
    return values.comesFromRequest(first)
  }
  return values.comesFromRequest(url)
}

export const ssrfRiskRule: Rule = {
  id: 'ssrf-risk',
  name: 'SSRF Risk',
  description: 'Detects fetch/HTTP calls with user-controlled URLs without validation — allows attackers to probe internal services',
  category: 'security',
  severity: 'warning',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []
    // In a server app's file only what the request shows counts, not what a variable is called
    const nextServer = isApiRoute(file.relativePath) || /['"]use server['"]/.test(file.content)
    if (!nextServer && !(mayServe(file.content) && /\breq(?:uest)?\b|\bctx\b/.test(file.content))) return []

    const findings: Finding[] = []

    // AST path: per-call arg checking, no file-wide escape hatch for direct user input
    if (file.ast) {
      try {
        // For heuristic (variable name) checks, still respect validation patterns in code
        const source = blankNodes(file.content, file.ast.comments ?? [])
        const hasValidationInCode = VALIDATION_PATTERNS.some(p => p.test(source))
        let values: Values | undefined

        walkAST(file.ast.program, (node: Node) => {
          if (node.type !== 'CallExpression') return
          const call = node as CallExpression
          if (!call.loc) return

          // Match fetch() or axios.get/post/etc
          let isFetchLike = false
          if (call.callee.type === 'Identifier' && /^(?:fetch|axios|got|ky)$/.test(call.callee.name)) {
            isFetchLike = true
          }
          if (call.callee.type === 'MemberExpression') {
            const mem = call.callee as MemberExpression
            if (mem.object.type === 'Identifier' && /^(?:axios|got|ky|needle|superagent)$/.test(mem.object.name)) {
              isFetchLike = true
            }
          }
          if (!isFetchLike) return

          const arg = call.arguments[0]
          if (!arg) return

          // Static string → safe
          if (isStaticString(arg)) return

          const lineNum = call.loc.start.line
          const col = call.loc.start.column + 1

          // Direct user input → always flag (ignores file-wide escape)
          if (isUserInputNode(unwrapExpression(arg))) {
            findings.push({
              ruleId: 'ssrf-risk',
              file: file.relativePath,
              line: lineNum,
              column: col,
              message: 'User-controlled URL passed to fetch — validate against an allowlist to prevent SSRF',
              severity: 'warning',
              category: 'security',
              fix: 'Validate the URL against an allowlist of permitted domains before making the request',
            })
            return
          }

          // Suspicious variable name, or request input under any name → skip if validation patterns exist in code
          const target = unwrapExpression(arg)
          if ((nextServer && target.type === 'Identifier' && SUSPICIOUS_URL_VARS.has(target.name)) || requestPicksHost(arg, values ??= readValues(file.ast!.program))) {
            if (hasValidationInCode) return
            findings.push({
              ruleId: 'ssrf-risk',
              file: file.relativePath,
              line: lineNum,
              column: col,
              message: 'User-controlled URL passed to fetch — validate against an allowlist to prevent SSRF',
              severity: 'warning',
              category: 'security',
              fix: 'Validate the URL against an allowlist of permitted domains before making the request',
            })
          }
        })
        return findings
      } catch {
        // AST walk failed, fall through to regex
      }
    }

    if (!nextServer) return []

    // Regex fallback (keeps file-wide validation escape hatch)
    const hasValidation = VALIDATION_PATTERNS.some(p => p.test(file.content))
    if (hasValidation) return []

    for (let i = 0; i < file.lines.length; i++) {
      if (isCommentLine(file.lines, i, file.commentMap)) continue
      const line = file.lines[i]

      for (const pattern of USER_INPUT_IN_FETCH) {
        const match = pattern.exec(line)
        if (match) {
          findings.push({
            ruleId: 'ssrf-risk',
            file: file.relativePath,
            line: i + 1,
            column: match.index + 1,
            message: 'User-controlled URL passed to fetch — validate against an allowlist to prevent SSRF',
            severity: 'warning',
            category: 'security',
            fix: 'Validate the URL against an allowlist of permitted domains before making the request',
          })
          break
        }
      }
    }

    return findings
  },
}
