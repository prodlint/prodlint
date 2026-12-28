import type { Rule, Finding, FileContext, ProjectContext, Severity } from '../types.js'
import { isTestFile } from '../utils/patterns.js'

// The directive starts a line (file top or function body); "use server" inside a string,
// like an error message in React's compiled server bundles, doesn't make a server action
const USE_SERVER = /^\s*['"]use server['"]/m
const FORM_DATA_GET = /formData\.get\s*\(/
const VALIDATION_PATTERNS = [
  // A schema's .parse(), but not parsers that validate nothing: JSON.parse(), Date.parse()...
  /(?<!\b(?:JSON|Date|URL|path|qs|querystring))\.parse\s*\(/,
  /\.safeParse\s*\(/,
  /\bvalidate\s*\(/,
  /\.parseAsync\s*\(/,
  /\.safeParseAsync\s*\(/,
]

// Checked by hand: if (typeof name !== 'string' || name.length > 80) return
const CHECKED_BY_HAND = /\btypeof\s+[\w.]+\s*!==?\s*['"]string['"]/g

/**
 * How bad the worst of a file's actions is, and the line it first reads the form on: each is judged
 * by its own checks, so one that checks what it reads says nothing about the one next to it
 */
function worstAction(file: FileContext): { line: number; severity: Severity } | null {
  if (!file.ast) return null
  let worst: { line: number; severity: Severity } | null = null
  for (const st of file.ast.program.body) {
    const reads = [...file.content.slice(st.start ?? 0, st.end ?? 0).matchAll(new RegExp(FORM_DATA_GET, 'g'))]
    if (reads.length === 0) continue
    const checks = file.content.slice(st.start ?? 0, st.end ?? 0).match(CHECKED_BY_HAND)?.length ?? 0
    const severity = checks < reads.length ? 'warning' : 'info'
    const line = file.content.slice(0, (st.start ?? 0) + reads[0].index).split('\n').length
    if (!worst || RANK[severity] > RANK[worst.severity]) worst = { line, severity }
  }
  return worst
}
const RANK = { critical: 2, warning: 1, info: 0 }

export const nextServerActionValidationRule: Rule = {
  id: 'next-server-action-validation',
  name: 'Next.js Server Action Validation',
  description: 'Detects server actions using formData without schema validation — unvalidated user input',
  category: 'security',
  // What's written unchecked may be harmless, as in an API route, where input-validation warns too
  severity: 'warning',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []

    // Must have 'use server' directive
    if (!USE_SERVER.test(file.content)) return []

    // Must use formData.get()
    if (!FORM_DATA_GET.test(file.content)) return []

    // Check if any validation is present
    const hasValidation = VALIDATION_PATTERNS.some(p => p.test(file.content))
    if (hasValidation) return []

    // Find the first formData.get() line for reporting
    let reportLine = 1
    const worst = worstAction(file)
    if (worst) reportLine = worst.line
    else for (let i = 0; i < file.lines.length; i++) {
      if (FORM_DATA_GET.test(file.lines[i])) {
        reportLine = i + 1
        break
      }
    }

    return [{
      ruleId: 'next-server-action-validation',
      file: file.relativePath,
      line: reportLine,
      column: 1,
      message: 'Server action reads formData without schema validation — unvalidated user input',
      severity: worst?.severity ?? 'warning',
      category: 'security',
      fix: 'Validate with Zod: const data = schema.safeParse(Object.fromEntries(formData))',
    }]
  },
}
