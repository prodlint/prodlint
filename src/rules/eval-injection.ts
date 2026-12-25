// prodlint-disable eval-injection
import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isCommentLine, isTestFile } from '../utils/patterns.js'
import { unwrapExpression, walkAST } from '../utils/ast.js'
import { readValues } from '../utils/values.js'
import type { Node } from '@babel/types'

const EVAL_PATTERNS = [
  // Not a method of that name: redis.eval() runs a script on the server, page.$eval() a function
  { pattern: /(?:\b(?:window|globalThis|global|self)\s*\.\s*|(?<![\w$.]))eval\s*\(/, msg: 'eval() executes arbitrary code — never use with dynamic input' },
  { pattern: /\bnew\s+Function\s*\(/, msg: 'new Function() is equivalent to eval — avoid dynamic code execution' },
  { pattern: /\bsetTimeout\s*\(\s*['"`]/, msg: 'setTimeout with a string argument is eval — pass a function instead' },
  { pattern: /\bsetInterval\s*\(\s*['"`]/, msg: 'setInterval with a string argument is eval — pass a function instead' },
]

const GLOBAL_OBJECT = /^(?:window|globalThis|global|self)$/

/**
 * The lines where a call or a `new` runs text as code, of those the patterns can match. Not the
 * same words in a string, a method that's called eval, or a Function the file imports, as an
 * SST or CDK stack does. True for one whose code is all in the source, which injects nothing:
 * new Function('path', 'return import(path)') keeps a bundler from reading the import
 */
function evalLines(program: Node): Map<number, boolean> {
  const lines = new Map<number, boolean>()
  const values = readValues(program)
  walkAST(program, (node) => {
    if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression' && node.type !== 'NewExpression') return
    let callee = unwrapExpression(node.callee)
    if (callee.type === 'MemberExpression') {
      if (callee.object.type !== 'Identifier' || !GLOBAL_OBJECT.test(callee.object.name)) return
      callee = callee.property
    }
    if (callee.type !== 'Identifier' || values.bindingOf(callee) || !callee.loc) return
    const text = node.arguments[0] && unwrapExpression(node.arguments[0])
    const runs = callee.name === 'Function' || callee.name === 'eval' ||
      (/^set(?:Timeout|Interval)$/.test(callee.name) && (text?.type === 'StringLiteral' || text?.type === 'TemplateLiteral' || (text?.type === 'BinaryExpression' && text.operator === '+')))
    if (!runs) return
    const line = callee.loc.start.line
    const fixed = node.arguments.length > 0 && (callee.name === 'Function' ? node.arguments : node.arguments.slice(0, 1)).every(a => values.isConstant(a))
    lines.set(line, fixed && lines.get(line) !== false)
  })
  return lines
}

export const evalInjectionRule: Rule = {
  id: 'eval-injection',
  name: 'Eval / Code Injection',
  description: 'Detects eval(), new Function(), and string arguments to setTimeout/setInterval',
  category: 'security',
  severity: 'critical',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []

    const findings: Finding[] = []
    // Read when a pattern first matches; null without a syntax tree to read
    let calls: Map<number, boolean> | null | undefined

    for (let i = 0; i < file.lines.length; i++) {
      if (isCommentLine(file.lines, i, file.commentMap)) continue
      const line = file.lines[i]

      for (const { pattern, msg } of EVAL_PATTERNS) {
        const match = pattern.exec(line)
        if (match) {
          if (calls === undefined) {
            try {
              calls = file.ast ? evalLines(file.ast.program) : null
            } catch {
              calls = null // Nested too deep to walk
            }
          }
          if (calls && !calls.has(i + 1)) continue
          findings.push({
            ruleId: 'eval-injection',
            file: file.relativePath,
            line: i + 1,
            column: match.index + 1,
            message: msg,
            severity: calls?.get(i + 1) ? 'warning' : 'critical',
            category: 'security',
            fix: 'Replace eval/Function constructor with a safe alternative like JSON.parse() or a sandboxed interpreter',
          })
          break
        }
      }
    }

    return findings
  },
}
