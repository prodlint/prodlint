import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { blankOut, isApiRoute, isScriptFile, isTestFile } from '../utils/patterns.js'
import { blankNodes } from '../utils/ast.js'
import { mayServe, serverRoutesOf } from '../utils/server-routes.js'

const VALIDATION_PATTERNS = [
  // A schema's .parse(), but not parsers that validate nothing: JSON.parse(), Date.parse()...
  /(?<!\b(?:JSON|Date|URL|path|qs|querystring))\.parse\s*\(/,
  /\.safeParse\s*\(/,
  /\.validate\s*\(/,
  /\.validateSync\s*\(/,
  /Joi\.object/,
  /z\.object/,
  /z\.string/,
  /z\.number/,
  /z\.array/,
  /yup\.object/,
  /ajv/i,
  /typebox/i,
  /valibot/i,
  /typeof\s+.*body/,
  // Inline guard clauses on parsed body/data (\b prevents matching inside metadata, database, etc.)
  /if\s*\(\s*!\b(body|data)\b\./,
  /\b(body|data)\b\?\.\w+\s*(!==|===)/,
  /typeof\s+\b(body|data)\b/,
  // Hono's validator, Fastify's schemas, express-validator
  /\b\w*[vV]alidator\s*\(|\.valid\s*\(\s*['"]|\bvalidationResult\s*\(/,
  /\bschema\s*:\s*\{\s*(?:body|querystring|params|headers|response|tags|summary|description|security|operationId)\b/,
  // app.post('/users', { schema: createUserSchema }, handler)
  /['"`]\s*,\s*\{\s*(?:\w+\s*:\s*[^{},]{1,80},\s*)?schema\b/,
]

const BODY_ACCESS_PATTERNS = [
  /req\.body/,
  /request\.json\s*\(\)/,
  /req\.json\s*\(\)/,
]

/** An Express, Hono, Fastify or Koa app's file, with a route that takes a body and handles it there */
function hasServerRoutes(file: FileContext, project: ProjectContext): boolean {
  if (!file.ast || isTestFile(file.relativePath) || isScriptFile(file.relativePath) || !mayServe(file.content)) return false
  try {
    return serverRoutesOf(file, project).routes.some(r => r.handler && !r.elsewhere && r.method !== 'GET')
  } catch {
    return false // Nested too deep to walk
  }
}

export const inputValidationRule: Rule = {
  id: 'input-validation',
  name: 'Missing Input Validation',
  description: 'Detects API routes that access request body without validation',
  category: 'security',
  severity: 'warning',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'],

  check(file: FileContext, project: ProjectContext): Finding[] {
    if (!isApiRoute(file.relativePath) && !hasServerRoutes(file, project)) return []

    const accessesBody = BODY_ACCESS_PATTERNS.some(p => p.test(file.content))
    if (!accessesBody) return []

    // A comment that says to validate it doesn't
    const source = file.ast ? blankNodes(file.content, file.ast.comments ?? []) : blankOut(file.content, false)
    const hasValidation = VALIDATION_PATTERNS.some(p => p.test(source))
    if (hasValidation) return []

    let bodyLine = 1
    for (let i = 0; i < file.lines.length; i++) {
      if (BODY_ACCESS_PATTERNS.some(p => p.test(file.lines[i]))) {
        bodyLine = i + 1
        break
      }
    }

    return [{
      ruleId: 'input-validation',
      file: file.relativePath,
      line: bodyLine,
      column: 1,
      message: 'Request body accessed without validation (consider using Zod, Yup, or similar)',
      severity: 'warning',
      category: 'security',
      fix: 'Validate input with Zod or a similar schema library before using it',
    }]
  },
}
