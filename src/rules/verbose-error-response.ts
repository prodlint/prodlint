import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import type { Node } from '@babel/types'
import { walkAST } from '../utils/ast.js'
import { isCommentLine, isTestFile, isApiRoute } from '../utils/patterns.js'
import { mayServe, serverRoutesOf } from '../utils/server-routes.js'

const ERROR_LEAK_PATTERNS = [
  { pattern: /\b(?:error|err|e|ex|exception)\??\.stack\b/, msg: 'error.stack exposed — leaks internal file paths and code structure' },
  { pattern: /\b(?:error|err|ex|exception)\??\.message\b/, msg: 'error.message may leak internal details to clients' },
  // res.json(err), Response.json({ error: err })
  { pattern: /\b(?:json|send)\s*\(\s*(?:\{\s*(?:error|details|message)\s*:\s*)?(?:error|err|e|ex|exception)\s*[,})]/, msg: 'The whole error is sent to the client — it may leak internal details' },
]

// Written to the server's own log, which is where it belongs
const LOGS = /\b(?:console|log|logger|logging|Sentry|captureException|winston|pino)\b(?:\s*\??\.\s*\w+)?\s*\(/
// Shown on the developer's own machine alone
const DEVELOPMENT = /NODE_ENV|\bis_?(?:dev|prod)\w*|\bdev(?:elopment)?\b|\bprod(?:uction)?\b|\bdebug\b/i

/**
 * The lines where an error's text goes to a log, whatever line the call starts on, or is sent in
 * development only: stack: NODE_ENV === 'production' ? null : err.stack
 */
function harmlessLines(file: FileContext): Set<number> {
  const lines = new Set<number>()
  if (!file.ast) return lines
  const add = (node: Node) => {
    for (let line = node.loc?.start.line ?? 0; line <= (node.loc?.end.line ?? -1); line++) lines.add(line)
  }
  walkAST(file.ast.program, (node) => {
    if (!node.loc) return
    if (node.type === 'CallExpression') {
      if (LOGS.test(file.content.slice(node.start ?? 0, (node.callee.end ?? 0) + 1))) add(node)
    } else if (node.type === 'ConditionalExpression' || node.type === 'IfStatement' || (node.type === 'LogicalExpression' && node.operator === '&&')) {
      const test = node.type === 'LogicalExpression' ? node.left : node.test
      if (DEVELOPMENT.test(file.content.slice(test.start ?? 0, Math.min(test.end ?? 0, (test.start ?? 0) + 300)))) add(node)
    }
  })
  return lines
}

/** A file with an Express, Hono, Fastify or Koa route in it */
function isServerFile(file: FileContext, project: ProjectContext): boolean {
  if (!file.ast || !mayServe(file.content)) return false
  try {
    return serverRoutesOf(file, project).routes.some(r => r.handler && !r.elsewhere)
  } catch {
    return false // Nested too deep to walk
  }
}

export const verboseErrorResponseRule: Rule = {
  id: 'verbose-error-response',
  name: 'Verbose Error Response',
  description: 'Detects error details (stack traces, error messages) sent directly in API responses',
  category: 'security',
  severity: 'warning',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'],

  check(file: FileContext, project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []
    if (!isApiRoute(file.relativePath) && !/['"]use server['"]/.test(file.content) && !isServerFile(file, project)) return []

    const findings: Finding[] = []
    let harmless: Set<number> | undefined

    for (let i = 0; i < file.lines.length; i++) {
      if (isCommentLine(file.lines, i, file.commentMap)) continue
      const line = file.lines[i]

      for (const { pattern, msg } of ERROR_LEAK_PATTERNS) {
        const match = pattern.exec(line)
        if (match && !LOGS.test(line.slice(0, match.index)) && !(harmless ??= harmlessLines(file)).has(i + 1)) {
          const severity = pattern.source.includes('stack') ? 'warning' : 'info'
          findings.push({
            ruleId: 'verbose-error-response',
            file: file.relativePath,
            line: i + 1,
            column: match.index + 1,
            message: msg,
            severity,
            category: 'security',
            fix: 'Return a generic error message: { error: "Internal server error" }. Log the real error server-side.',
          })
          break
        }
      }
    }

    return findings
  },
}
