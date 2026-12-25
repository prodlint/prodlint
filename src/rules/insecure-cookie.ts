import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isCommentLine, isTestFile, isScriptFile, nameWords } from '../utils/patterns.js'
import { unwrapExpression, walkAST } from '../utils/ast.js'
import { calledName, readValues } from '../utils/values.js'
import { work } from '../utils/work.js'
import type { Node } from '@babel/types'

const SENSITIVE_COOKIE_NAMES = /['"](?:session|token|auth|sid|jwt)['"]|\.set\s*\(\s*['"](?:session|token|auth|sid|jwt)['"]/i

// Next.js cookies().set() or Express res.cookie()
const COOKIE_SET_PATTERNS = [
  /cookies\(\)\s*\.set\s*\(/,
  /res\.cookie\s*\(/,
  /response\.cookies\.set\s*\(/,
]

const SECURE_OPTIONS = [
  /httpOnly\s*:\s*true/,
  /secure\s*:\s*true/,
  /sameSite\s*:/,
]

// A cookie that signs someone in, by a word of its name: access_token, connect.sid, better-auth.session
const SIGNS_IN = /^(?:session|token|auth|sid|jwt|refresh)$/i
// One the page's own code has to read, or that holds a step and not a login
const NOT_A_LOGIN = /^(?:csrf|xsrf|state|nonce|verifier|pkce|hint|expires|expiry|expired|flash|csrftoken)$/i
const signsIn = (name: string) => {
  const words = nameWords(name)
  return words.some(word => SIGNS_IN.test(word)) && !words.some(word => NOT_A_LOGIN.test(word))
}
const OPTIONS = ['httpOnly', 'secure', 'sameSite'] as const

/**
 * The login cookies a file sets, with the options each leaves out: Next.js's cookies(), awaited or
 * under a name, a response's .cookies, Express's res.cookie(), Hono's and Fastify's setCookie().
 * Options from another file (...opts, cookieOptions) aren't judged, nor is clearing one
 */
function loginCookies(program: Node): { line: number; column: number; missing: string[] }[] {
  const values = readValues(program)
  const found: { line: number; column: number; missing: string[] }[] = []

  const isStore = (node: Node, depth = 0): boolean => {
    node = unwrapExpression(node)
    if (node.type === 'Identifier') {
      const [value] = values.bindingOf(node)?.values ?? []
      return value !== undefined && depth < 5 && isStore(value.node, depth + 1)
    }
    if (node.type === 'CallExpression') return calledName(node) === 'cookies'
    return node.type === 'MemberExpression' && node.property.type === 'Identifier' && node.property.name === 'cookies'
  }
  // A literal, or a constant that says what it is: SESSION_COOKIE
  const nameOf = (node: Node | undefined): string => {
    if (!node) return ''
    node = unwrapExpression(node)
    if (node.type === 'StringLiteral') return node.value
    if (node.type !== 'Identifier') return ''
    const [value] = values.bindingOf(node)?.values ?? []
    return value ? (value.node.type === 'StringLiteral' ? value.node.value : '') : /^[A-Z][A-Z\d_]*$/.test(node.name) ? node.name : ''
  }
  const isEmpty = (node: Node | undefined) => node?.type === 'StringLiteral' && node.value === ''

  /** The options of an object the file shows: written there, spread in, or under a name of the file */
  const optionsKnown = new Map<Node, Map<string, Node> | null>()
  const optionsOf = (node: Node, depth = 0): Map<string, Node> | null => {
    node = unwrapExpression(node)
    // Each object once: { ...b, ...b } of { ...a, ...a } is read as often as those multiply to
    if (!optionsKnown.has(node)) optionsKnown.set(node, readOptions(node, depth))
    return optionsKnown.get(node) ?? null
  }
  const readOptions = (node: Node, depth: number): Map<string, Node> | null => {
    if (node.type === 'Identifier') {
      const binding = values.bindingOf(node)
      return depth < 5 && binding?.constant && binding.values.length === 1 ? optionsOf(binding.values[0].node, depth + 1) : null
    }
    if (node.type !== 'ObjectExpression') return null
    const set = new Map<string, Node>()
    for (const p of node.properties) {
      const spread = p.type === 'SpreadElement' ? optionsOf(p.argument, depth + 1) : null
      if (p.type !== 'ObjectProperty' && !spread) return null
      work(spread?.size)
      for (const [key, value] of spread ?? []) set.set(key, value)
      if (p.type === 'ObjectProperty' && p.key.type === 'Identifier') set.set(p.key.name, p.value)
    }
    return set
  }

  /** res, ctx.res, this.response */
  const isResponse = (node: Node): boolean => {
    node = unwrapExpression(node)
    const name = node.type === 'MemberExpression' ? node.property : node
    return name.type === 'Identifier' && /^(?:res|response|reply)$/.test(name.name)
  }

  const judge = (at: Node, options: Node | undefined) => {
    if (!at.loc) return
    let missing: string[] = [...OPTIONS]
    if (options) {
      const set = optionsOf(options)
      if (!set) return
      const age = set.get('maxAge')
      if (age?.type === 'NumericLiteral' && age.value === 0) return
      // `secure` is often process.env.NODE_ENV === 'production'
      missing = OPTIONS.filter(o => !set.has(o) || (set.get(o)!.type === 'BooleanLiteral' && !(set.get(o) as { value: boolean }).value))
    }
    if (missing.length > 0) found.push({ line: at.loc.start.line, column: at.loc.start.column + 1, missing })
  }

  walkAST(program, (node) => {
    // document.cookie = `token=${token}`: the page's code set it, so any script can read it
    if (node.type === 'AssignmentExpression' && node.left.type === 'MemberExpression' && node.left.property.type === 'Identifier' &&
        node.left.property.name === 'cookie' && node.left.object.type === 'Identifier' && node.left.object.name === 'document') {
      let text: Node = unwrapExpression(node.right)
      while (text.type === 'BinaryExpression') text = unwrapExpression(text.left)
      const start = text.type === 'TemplateLiteral' ? text.quasis[0].value.raw : text.type === 'StringLiteral' ? text.value : ''
      const [, name, value] = /^\s*([\w.-]+)=([^;]*)/.exec(start) ?? []
      // A value that's in the code is a flag, hasSession=true, or clears it
      if (name && signsIn(name) && value === '' && start.endsWith('=') && !values.isConstant(node.right) && node.loc) {
        found.push({ line: node.loc.start.line, column: node.loc.start.column + 1, missing: ['httpOnly'] })
      }
      return
    }
    if (node.type !== 'CallExpression') return
    const { arguments: args } = node
    const name = calledName(node)
    if (name === 'setCookie') {
      // setCookie(c, 'session', value, options), reply.setCookie('session', value, options)
      const own = node.callee.type === 'Identifier' ? args.slice(1) : args
      if (signsIn(nameOf(own[0])) && own.length > 1 && !isEmpty(own[1])) judge(node, own[2])
      return
    }
    if (node.callee.type !== 'MemberExpression') return
    const express = name === 'cookie' && isResponse(node.callee.object)
    if (!express && !(name === 'set' && isStore(node.callee.object))) return
    const [first] = args
    if (!express && args.length === 1 && first?.type === 'ObjectExpression') {
      // cookies().set({ name: 'session', value, httpOnly: true })
      const property = (key: string) => first.properties.find(p => p.type === 'ObjectProperty' && p.key.type === 'Identifier' && p.key.name === key) as { value: Node } | undefined
      if (signsIn(nameOf(property('name')?.value)) && !isEmpty(property('value')?.value)) judge(node, first)
      return
    }
    if (signsIn(nameOf(first)) && args.length > 1 && !isEmpty(args[1])) judge(node, args[2])
  })
  return found
}

export const insecureCookieRule: Rule = {
  id: 'insecure-cookie',
  name: 'Insecure Cookie',
  description: 'Detects sensitive cookies set without httpOnly, secure, or sameSite options',
  category: 'security',
  severity: 'warning',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []
    if (isScriptFile(file.relativePath)) return []

    const findings: Finding[] = []

    if (file.ast) {
      if (!/cookie/i.test(file.content)) return []
      try {
        return loginCookies(file.ast.program).map(({ line, column, missing }) => ({
          ruleId: 'insecure-cookie',
          file: file.relativePath,
          line,
          column,
          message: `Sensitive cookie missing security options: ${missing.join(', ')}`,
          severity: 'warning',
          category: 'security',
          fix: "Add { httpOnly: true, secure: true, sameSite: 'lax' } to cookie options",
        }))
      } catch {
        // Nested too deep to walk: read the lines
      }
    }

    for (let i = 0; i < file.lines.length; i++) {
      if (isCommentLine(file.lines, i, file.commentMap)) continue
      const line = file.lines[i]

      const isCookieSet = COOKIE_SET_PATTERNS.some(p => p.test(line))
      if (!isCookieSet) continue

      // Check if the cookie name is security-sensitive
      if (!SENSITIVE_COOKIE_NAMES.test(line)) continue

      // Look ahead for secure options in the next few lines (options object may span lines)
      const block = file.lines.slice(i, Math.min(i + 8, file.lines.length)).join('\n')
      const missingOptions = SECURE_OPTIONS.filter(p => !p.test(block))

      if (missingOptions.length > 0) {
        const missing: string[] = []
        if (!/httpOnly\s*:\s*true/.test(block)) missing.push('httpOnly')
        if (!/secure\s*:\s*true/.test(block)) missing.push('secure')
        if (!/sameSite\s*:/.test(block)) missing.push('sameSite')

        findings.push({
          ruleId: 'insecure-cookie',
          file: file.relativePath,
          line: i + 1,
          column: 1,
          message: `Sensitive cookie missing security options: ${missing.join(', ')}`,
          severity: 'warning',
          category: 'security',
          fix: "Add { httpOnly: true, secure: true, sameSite: 'lax' } to cookie options",
        })
      }
    }

    return findings
  },
}
