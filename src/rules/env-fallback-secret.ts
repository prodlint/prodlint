import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isCommentLine, isTestFile, isConfigFile } from '../utils/patterns.js'
import { unwrapExpression, walkAST } from '../utils/ast.js'
import type { Node } from '@babel/types'

const SENSITIVE_ENV = /process\.env\.(JWT_SECRET|SECRET_KEY|AUTH_SECRET|SESSION_SECRET|ENCRYPTION_KEY|API_SECRET|PRIVATE_KEY|SIGNING_KEY|NEXTAUTH_SECRET|TOKEN_SECRET|APP_SECRET|COOKIE_SECRET|HASH_SECRET)\s*(?:\|\||&&|\?\?)\s*['"`]/i

const ENV_FALLBACK = /process\.env\.\w{0,60}(SECRET|KEY|PASSWORD|TOKEN)\w{0,60}\s*(?:\|\||\?\?)\s*(['"`])(?!\2)/i // An empty string is no secret

const CONN_STRING_FALLBACK = /process\.env\.\w+\s*(?:\|\||\?\?)\s*['"`](?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql):\/\//i

const SENSITIVE_NAME = /^(?:JWT_SECRET|SECRET_KEY|AUTH_SECRET|SESSION_SECRET|ENCRYPTION_KEY|API_SECRET|PRIVATE_KEY|SIGNING_KEY|NEXTAUTH_SECRET|TOKEN_SECRET|APP_SECRET|COOKIE_SECRET|HASH_SECRET)$/i

const isProcessEnv = (node: Node): boolean => {
  node = unwrapExpression(node)
  return node.type === 'MemberExpression' && node.object.type === 'Identifier' && node.object.name === 'process' &&
    node.property.type === 'Identifier' && node.property.name === 'env'
}

/**
 * The secrets a file gives a literal fallback in a way that isn't all on one line, or isn't a ||:
 * const { JWT_SECRET = 'dev' } = process.env, and process.env.JWT_SECRET ? … : 'dev'
 */
function fallbacksIn(program: Node): { name: string; line: number; column: number }[] {
  const found: { name: string; line: number; column: number }[] = []
  // The variable an expression reads, through new TextEncoder().encode(process.env.JWT_SECRET || …)
  const read = (node: Node): { name: string; at: Node } | null => {
    node = unwrapExpression(node)
    return node.type === 'MemberExpression' && isProcessEnv(node.object) && node.property.type === 'Identifier' ? { name: node.property.name, at: node } : null
  }
  const add = (name: string, at: Node, fallback: Node) => {
    fallback = unwrapExpression(fallback)
    const literal = fallback.type === 'StringLiteral' ? fallback.value : fallback.type === 'TemplateLiteral' && fallback.expressions.length === 0 ? fallback.quasis[0].value.raw : ''
    if (literal && SENSITIVE_NAME.test(name) && at.loc) found.push({ name, line: at.loc.start.line, column: at.loc.start.column + 1 })
  }
  walkAST(program, (node) => {
    if (node.type === 'LogicalExpression' && node.operator !== '&&') {
      const env = read(node.left)
      if (env) add(env.name, env.at, node.right)
    } else if (node.type === 'ConditionalExpression') {
      // Only where it's the secret or the fallback: SECRET ? 'set' : 'missing' shows neither
      const env = read(node.test)
      if (env && read(node.consequent)?.name === env.name) add(env.name, env.at, node.alternate)
    } else if (node.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern' && node.init && isProcessEnv(node.init)) {
      for (const p of node.id.properties) {
        if (p.type === 'ObjectProperty' && p.key.type === 'Identifier' && p.value.type === 'AssignmentPattern') add(p.key.name, p, p.value.right)
      }
    }
  })
  return found
}

export const envFallbackSecretRule: Rule = {
  id: 'env-fallback-secret',
  name: 'Secret with Fallback Value',
  description: 'Detects security-sensitive env vars with hardcoded fallback values — if the env var is missing, the fallback becomes the production secret',
  category: 'security',
  severity: 'critical',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []

    const findings: Finding[] = []

    for (let i = 0; i < file.lines.length; i++) {
      if (isCommentLine(file.lines, i, file.commentMap)) continue
      const line = file.lines[i]

      const directMatch = SENSITIVE_ENV.exec(line)
      if (directMatch) {
        findings.push({
          ruleId: 'env-fallback-secret',
          file: file.relativePath,
          line: i + 1,
          column: directMatch.index + 1,
          message: `Secret env var has a hardcoded fallback — if ${directMatch[1] || 'the var'} is unset, this literal becomes the production secret`,
          severity: 'critical',
          category: 'security',
          fix: 'Throw an error if the env var is missing: const secret = process.env.SECRET ?? (() => { throw new Error("SECRET is required") })()',
        })
        continue
      }

      const connMatch = CONN_STRING_FALLBACK.exec(line)
      if (connMatch) {
        findings.push({
          ruleId: 'env-fallback-secret',
          file: file.relativePath,
          line: i + 1,
          column: connMatch.index + 1,
          message: 'Connection string with credentials used as fallback — hardcoded DB/service URL becomes the production connection when env var is missing',
          severity: 'warning',
          category: 'security',
          fix: 'Fail fast when required env vars are missing instead of falling back to a default value',
        })
        continue
      }

      const genericMatch = ENV_FALLBACK.exec(line)
      if (genericMatch && !isConfigFile(file.relativePath)) {
        findings.push({
          ruleId: 'env-fallback-secret',
          file: file.relativePath,
          line: i + 1,
          column: genericMatch.index + 1,
          message: 'Security-sensitive env var has a hardcoded fallback — defaults to a literal string when missing',
          severity: 'warning',
          category: 'security',
          fix: 'Fail fast when required env vars are missing instead of falling back to a default value',
        })
      }
    }

    if (file.ast && file.content.includes('process.env')) {
      try {
        for (const { name, line, column } of fallbacksIn(file.ast.program)) {
          if (findings.some(f => f.line === line)) continue
          findings.push({
            ruleId: 'env-fallback-secret',
            file: file.relativePath,
            line,
            column,
            message: `Secret env var has a hardcoded fallback — if ${name} is unset, this literal becomes the production secret`,
            severity: 'critical',
            category: 'security',
            fix: 'Throw an error if the env var is missing: const secret = process.env.SECRET ?? (() => { throw new Error("SECRET is required") })()',
          })
        }
      } catch {
        // Nested too deep to walk
      }
    }

    return findings
  },
}
