import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isClientComponent, isCommentLine } from '../utils/patterns.js'
import { walkAST } from '../utils/ast.js'
import type { Node } from '@babel/types'

// Server-only env vars that should never appear in client code
const SERVER_ENV_PATTERN = /process\.env\.(?!NEXT_PUBLIC_)([A-Z][A-Z0-9_]*)/g

// Env var names that are definitely server-only sensitive
const SENSITIVE_ENV_NAMES = new Set([
  'DATABASE_URL',
  'SUPABASE_SERVICE_ROLE_KEY',
  'STRIPE_SECRET_KEY',
  'STRIPE_WEBHOOK_SECRET',
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'AWS_SECRET_ACCESS_KEY',
  'JWT_SECRET',
  'SESSION_SECRET',
  'REDIS_URL',
  'SMTP_PASSWORD',
  'SENDGRID_API_KEY',
])

// Every bundler writes this one's value into client code, so it's never undefined there
const INLINED = new Set(['NODE_ENV'])

/** The process.env reads of a file as "line:NAME": not ones in the text of an example it shows */
function envReads(program: Node): Set<string> {
  const reads = new Set<string>()
  walkAST(program, (node) => {
    if ((node.type !== 'MemberExpression' && node.type !== 'OptionalMemberExpression') || node.property.type !== 'Identifier') return
    const { object, property } = node
    if ((object.type === 'MemberExpression' || object.type === 'OptionalMemberExpression') && object.object.type === 'Identifier' &&
        object.object.name === 'process' && property.loc) reads.add(`${property.loc.start.line}:${property.name}`)
  })
  return reads
}

export const envExposureRule: Rule = {
  id: 'env-exposure',
  name: 'Environment Variable Exposure',
  description: 'Detects server environment variables used in client components and .env files not in .gitignore',
  category: 'security',
  severity: 'critical',
  fileExtensions: [],

  check(file: FileContext, project: ProjectContext): Finding[] {
    const findings: Finding[] = []

    // Check 1: .env not in .gitignore
    if (file.relativePath === '.gitignore') {
      if (!project.envInGitignore) {
        findings.push({
          ruleId: 'env-exposure',
          file: file.relativePath,
          line: 1,
          column: 1,
          message: '.env is not listed in .gitignore — secrets may be committed',
          severity: 'critical',
          category: 'security',
          fix: 'Add .env to .gitignore to prevent committing secrets',
        })
      }
      return findings
    }

    // Check 2: Server env vars in client components
    if (!['ts', 'tsx', 'js', 'jsx'].includes(file.ext)) return findings
    if (!isClientComponent(file.content)) return findings

    let reads: Set<string> | null = null
    if (file.ast && file.content.includes('process.env')) {
      try {
        reads = envReads(file.ast.program)
      } catch {
        // Nested too deep to walk
      }
    }

    for (let i = 0; i < file.lines.length; i++) {
      if (isCommentLine(file.lines, i, file.commentMap)) continue

      const line = file.lines[i]
      const regex = new RegExp(SERVER_ENV_PATTERN.source, SERVER_ENV_PATTERN.flags)
      let match: RegExpExecArray | null
      while ((match = regex.exec(line)) !== null) {
        const envName = match[1]
        if (INLINED.has(envName) || (reads && !reads.has(`${i + 1}:${envName}`))) continue
        const isSensitive = SENSITIVE_ENV_NAMES.has(envName)
        findings.push({
          ruleId: 'env-exposure',
          file: file.relativePath,
          line: i + 1,
          column: match.index + 1,
          message: isSensitive
            ? `Sensitive server env var "${envName}" used in client component`
            : `Server env var "${envName}" used in client component (will be undefined at runtime)`,
          severity: isSensitive ? 'critical' : 'warning',
          category: 'security',
          fix: 'Move to server-only file or use NEXT_PUBLIC_ prefix only for non-sensitive values',
        })
      }
    }

    return findings
  },
}
