/**
 * Check if a file path looks like a Next.js API route
 */
export function isApiRoute(relativePath: string): boolean {
  // Next.js App Router: app/**/route.ts
  if (/app\/.*route\.(ts|js|tsx|jsx)$/.test(relativePath)) return true
  // Next.js Pages Router: pages/api/**
  if (/pages\/api\//.test(relativePath)) return true
  return false
}

/**
 * Check if a file is a React client component (has "use client" directive)
 */
export function isClientComponent(content: string): boolean {
  // Must be at the very top (possibly after comments/whitespace)
  const firstLines = content.slice(0, 500)
  return /^(['"])use client\1/m.test(firstLines)
}

/**
 * Check if a file is a React server component (default in App Router)
 */
export function isServerComponent(content: string): boolean {
  return !isClientComponent(content)
}

/**
 * Pre-compute which lines are inside block comments.
 * Returns a boolean array where true = line is inside a block comment.
 */
export function buildCommentMap(lines: string[]): boolean[] {
  const map = new Array<boolean>(lines.length).fill(false)
  let inBlock = false

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]

    if (inBlock) {
      map[i] = true
      if (line.includes('*/')) {
        inBlock = false
      }
      continue
    }

    // Check for block comment start (not preceded by code on the same line that matters)
    const trimmed = line.trim()
    if (trimmed.startsWith('/*')) {
      map[i] = true
      if (!trimmed.includes('*/')) {
        inBlock = true
      }
      continue
    }

    // Inline /* ... */ on a line with code — don't mark the whole line
    // But a line that's ONLY a mid-block comment continuation (starts with *)
    if (trimmed.startsWith('*')) {
      // Could be JSDoc or block comment continuation
      map[i] = true
    }
  }

  return map
}

/**
 * The same from what the parser took for comments. How a line starts says less: a block comment that
 * ends before the code on its line hid that code from the rules that read lines, and a line of a
 * template literal that starts with one hid the rest of the file. Block comments only, as above: rules
 * read the // ones themselves, a TODO for one.
 */
export function commentMapOf(lines: string[], comments: { type: string; loc?: { start: { line: number; column: number }; end: { line: number; column: number } } | null }[]): boolean[] {
  const map = new Array<boolean>(lines.length).fill(false)
  // Where comments start and end on a line that may have code too
  const parts = new Map<number, [number, number][]>()
  const add = (line: number, from: number, to: number) => parts.set(line, [...(parts.get(line) ?? []), [from, to]])
  for (const { type, loc } of comments) {
    if (!loc) continue
    const [first, last] = [loc.start.line - 1, loc.end.line - 1]
    if (type === 'CommentLine' && !parts.has(first)) continue // /* one */ // two
    if (first === last) add(first, loc.start.column, loc.end.column)
    else {
      add(first, loc.start.column, Infinity)
      for (let i = first + 1; i < last; i++) map[i] = true
      add(last, 0, loc.end.column)
    }
  }
  for (const [i, ranges] of parts) {
    let at = 0
    let code = ''
    for (const [from, to] of ranges) {
      code += lines[i]?.slice(at, from) ?? ''
      at = to
    }
    map[i] = (code + (at === Infinity ? '' : lines[i]?.slice(at) ?? '')).trim() === ''
  }
  return map
}

/**
 * Check if a line is a comment (single-line or inside block comment)
 */
export function isCommentLine(lines: string[], lineIndex: number, commentMap: boolean[]): boolean {
  if (commentMap[lineIndex]) return true
  const trimmed = lines[lineIndex]?.trim() ?? ''
  return trimmed.startsWith('//')
}

// What regex fallbacks blank out: comments, and string and template literals.
// One alternation, so whichever starts first wins (`'https://...'` stays a string).
// Template `${}` nesting and regex literals aren't understood.
const NON_CODE = /\/\/.*|\/\*[\s\S]*?\*\/|'(?:[^'\\\n]|\\[\s\S])*'|"(?:[^"\\\n]|\\[\s\S])*"|`(?:[^`\\]|\\[\s\S])*`/g

/** `source` with comments, and string contents too if `strings`, turned to spaces; offsets and line breaks are kept */
export function blankOut(source: string, strings: boolean): string {
  const blank = (s: string) => s.replace(/[^\n]/g, ' ')
  return source.replace(NON_CODE, m =>
    m[0] === '/' ? blank(m) : strings ? m[0] + blank(m.slice(1, -1)) + m[0] : m)
}

/** Index of the `}` that closes the `{` at `open` in blanked-out `code`, or -1 */
export function closingBrace(code: string, open: number): number {
  let depth = 0
  for (let i = open; i < code.length; i++) {
    if (code[i] === '{') depth++
    else if (code[i] === '}' && --depth === 0) return i
  }
  return -1
}

// The rules a file turns off in the comments it starts with. Read once: a file can have thousands of findings
const disabledByFile = new WeakMap<string[], Set<string>>()

function disabledIn(lines: string[]): Set<string> {
  let disabled = disabledByFile.get(lines)
  if (disabled) return disabled
  disabledByFile.set(lines, disabled = new Set())
  for (const line of lines) {
    const trimmed = line.trim()
    if (trimmed === '') continue
    // The first line of code. A comment is -- in SQL and # in a .env file, and #! starts a script
    if (!/^(?:\/\/|\/\*|--|#)/.test(trimmed)) break
    const match = trimmed.match(/prodlint-disable\s+(.+)/)
    for (const id of match ? match[1].split(/[\s,]+/) : []) if (id) disabled.add(id)
  }
  return disabled
}

/**
 * Check if line is suppressed by a prodlint-disable comment
 */
export function isLineSuppressed(
  lines: string[],
  lineIndex: number,
  ruleId: string,
): boolean {
  if (disabledIn(lines).has(ruleId)) return true

  // Check line-level disable (previous line)
  if (lineIndex > 0) {
    const prevLine = (lines[lineIndex - 1] ?? '').trim()
    const match = prevLine.match(/prodlint-disable-next-line\s+(.+)/)
    if (match) {
      const ids = match[1].split(/[\s,]+/).filter(Boolean)
      if (ids.includes(ruleId)) return true
    }
  }

  return false
}

/**
 * Check if a file path looks like a test/spec file
 */
export function isTestFile(relativePath: string): boolean {
  // app/api/test/route.ts is served like any other route: only the folders above app/ or pages/ say it's a test
  if (isApiRoute(relativePath) && !/\.(?:test|spec)\.[cm]?[jt]sx?$/.test(relativePath)) relativePath = relativePath.replace(/(^|\/)(?:app|pages)\/.*$/, '$1')
  return /\.(test|spec)\.[cm]?[jt]sx?$/.test(relativePath) ||
    // Jest's __tests__ and __mocks__, jscodeshift's __testfixtures__
    /(?:^|\/)__(?:tests|testfixtures|fixtures|mocks)__\//.test(relativePath) ||
    /(?:^|\/)tests?\//.test(relativePath) ||
    /(?:^|\/)fixtures?\//.test(relativePath) ||
    /(?:^|\/)mocks?\//.test(relativePath)
}

/**
 * Check if a file path looks like a script (not application code)
 */
export function isScriptFile(relativePath: string): boolean {
  if (/(?:^|\/)scripts?\//.test(relativePath)) return true
  // Common standalone script filenames
  const name = relativePath.split('/').pop() ?? ''
  const base = name.replace(/\.[^.]+$/, '')
  return /^(seed|migrate|setup|bootstrap|generate|codegen|sync|deploy|cleanup|reset)$/.test(base)
}

/**
 * Check if a file path looks like a config file
 */
export function isConfigFile(relativePath: string): boolean {
  const name = relativePath.split('/').pop() ?? ''
  return /\.config\.[cm]?[jt]sx?$/.test(name) || name.startsWith('.env') || name === 'tsconfig.json'
}

// A word that says auth, in a name or a module path. "Author" isn't auth.
const AUTH_WORD = /^(?:auth(?!or(?:s|ed|ing|ship)?$)|session)/i
const NO_AUTH_WORD = /^(?:without|no|non|skip|bypass|optional|public|anon|anonymous|guest)$/i

/**
 * Split a name or a module path into words:
 * withApiAuthRequired → with Api Auth Required; '@auth0/nextjs-auth0' → auth0 nextjs auth0
 */
export function nameWords(name: string): string[] {
  return name.split(/[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/).filter(Boolean)
}

/**
 * Check if a name has a word that says it goes without auth: publicAction, optionalAuth
 */
export function saysNoAuth(name: string): boolean {
  return nameWords(name).some(word => NO_AUTH_WORD.test(word))
}

/**
 * Check if a name has an auth or session word, and none that says the opposite
 */
export function saysAuth(name: string): boolean {
  return nameWords(name).some(word => AUTH_WORD.test(word)) && !saysNoAuth(name)
}

/**
 * Find loop bodies in source lines via brace counting.
 * Returns array of { loopLine, bodyStart, bodyEnd } (0-indexed).
 */
export function findLoopBodies(
  lines: string[],
  commentMap: boolean[],
): { loopLine: number; bodyStart: number; bodyEnd: number }[] {
  const results: { loopLine: number; bodyStart: number; bodyEnd: number }[] = []

  for (let i = 0; i < lines.length; i++) {
    if (commentMap[i]) continue
    const trimmed = lines[i].trim()
    // Match for/forEach/map/while/for...of/for...in
    const isLoop = /^\s*(for\s*\(|for\s+await\s*\(|while\s*\()/.test(lines[i]) ||
      /\.(forEach|map)\s*\(/.test(trimmed)

    if (!isLoop) continue

    // Find the opening brace
    let braceCount = 0
    let bodyStart = -1
    let foundOpen = false

    for (let j = i; j < lines.length; j++) {
      if (commentMap[j]) continue
      const line = lines[j]
      for (let k = 0; k < line.length; k++) {
        const ch = line[k]
        if (ch === '{') {
          if (!foundOpen) {
            bodyStart = j
            foundOpen = true
          }
          braceCount++
        } else if (ch === '}') {
          braceCount--
          if (foundOpen && braceCount === 0) {
            results.push({ loopLine: i, bodyStart, bodyEnd: j })
            // Jump outer loop past the end of this loop body
            i = j
            // Use a label-free approach: set j to lines.length to break inner
            j = lines.length
            break
          }
        }
      }
    }
  }

  return results
}

/**
 * Known Node.js built-in modules
 */
export const NODE_BUILTINS = new Set([
  'assert', 'async_hooks', 'buffer', 'child_process', 'cluster',
  'console', 'constants', 'crypto', 'dgram', 'diagnostics_channel',
  'dns', 'domain', 'events', 'fs', 'http', 'http2', 'https',
  'inspector', 'module', 'net', 'os', 'path', 'perf_hooks',
  'process', 'punycode', 'querystring', 'readline', 'repl',
  'stream', 'string_decoder', 'sys', 'timers', 'tls', 'trace_events',
  'tty', 'url', 'util', 'v8', 'vm', 'wasi', 'worker_threads', 'zlib',
  // node: prefixed are handled separately
])
