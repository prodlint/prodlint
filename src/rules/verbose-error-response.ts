import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isCommentLine, isTestFile, isApiRoute } from '../utils/patterns.js'
import { mayServe, readServerRoutes } from '../utils/server-routes.js'

const ERROR_LEAK_PATTERNS = [
  { pattern: /\b(?:error|err|e|ex|exception)\??\.stack\b/, msg: 'error.stack exposed — leaks internal file paths and code structure' },
  { pattern: /\b(?:error|err|ex|exception)\??\.message\b/, msg: 'error.message may leak internal details to clients' },
  // res.json(err), Response.json({ error: err })
  { pattern: /\b(?:json|send)\s*\(\s*(?:\{\s*(?:error|details|message)\s*:\s*)?(?:error|err|e|ex|exception)\s*[,})]/, msg: 'The whole error is sent to the client — it may leak internal details' },
]

// Written to the server's own log, which is where it belongs
const LOGS = /\b(?:console|log|logger|logging|Sentry)\b\s*\??\.\s*\w+\s*\(/

/** A file with an Express, Hono, Fastify or Koa route in it */
function isServerFile(file: FileContext, project: ProjectContext): boolean {
  if (!file.ast || !mayServe(file.content)) return false
  try {
    return readServerRoutes(file.ast.program, () => false, project.servesRoutes === true).routes.some(r => r.handler)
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
  fileExtensions: ['ts', 'tsx', 'js', 'jsx'],

  check(file: FileContext, project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []
    if (!isApiRoute(file.relativePath) && !/['"]use server['"]/.test(file.content) && !isServerFile(file, project)) return []

    const findings: Finding[] = []

    for (let i = 0; i < file.lines.length; i++) {
      if (isCommentLine(file.lines, i, file.commentMap)) continue
      const line = file.lines[i]

      for (const { pattern, msg } of ERROR_LEAK_PATTERNS) {
        const match = pattern.exec(line)
        if (match && !LOGS.test(line.slice(0, match.index))) {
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
