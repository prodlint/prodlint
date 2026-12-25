import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isCommentLine, isTestFile } from '../utils/patterns.js'

const SERVICE_ROLE = 'Supabase service role key'

/**
 * What an HS256 JWT is, from its `role` claim. Supabase's legacy API keys are such JWTs:
 * the service_role key bypasses RLS, while the anon key is public by design (it ships to
 * the browser, and RLS guards the data), so it isn't a secret. Anything else is a bearer
 * token like any other.
 */
function nameJwt(token: string): string | null {
  try {
    const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
    if (claims?.role === 'anon') return null
    if (claims?.role === 'service_role') return SERVICE_ROLE
  } catch {
    // Payload isn't JSON: still a JWT-shaped token
  }
  return 'JWT'
}

/**
 * Whether the value of an assignment looks generated, and isn't a name, a path or a sentence:
 * 'k8s9d7f6g5h4j3k2l1qp', not 'your-api-key-goes-here', 'OPENAI_API_KEY' or 'users.settings.apiKey'
 */
function isGenerated(assignment: string): boolean {
  const value = /['"]([\w+/=.-]{20,})['"]$/.exec(assignment)?.[1] ?? ''
  if (/^[A-Z][A-Z\d_]*$/.test(value) || /[a-z]{7,}/i.test(value.replace(/[A-F\d]{16,}/gi, ''))) return false
  return (value.match(/\d/g)?.length ?? 0) >= 4 && /[a-z]/i.test(value)
}

const PRIVATE_KEY = 'private key'
const ASSIGNED = 'secret in an assignment'
const CONNECTION_STRING = 'database connection string with credentials'

const SECRET_PATTERNS: {
  name: string
  pattern: RegExp
  /** The name to report for this match, or null when it isn't a secret after all */
  nameMatch?: (match: string) => string | null
}[] = [
  { name: 'Stripe secret key', pattern: /sk_live_[a-zA-Z0-9]{8,}/ },
  { name: 'Stripe test key', pattern: /sk_test_[a-zA-Z0-9]{8,}/ },
  { name: 'AWS access key', pattern: /AKIA[0-9A-Z]{16}/ },
  { name: 'AWS secret key', pattern: /(?:aws_secret_access_key|AWS_SECRET)\s*[=:]\s*['"]?[A-Za-z0-9/+=]{40}['"]?/ },
  { name: 'JWT', pattern: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{50,}\.[A-Za-z0-9_-]{20,}/, nameMatch: nameJwt },
  { name: 'OpenAI API key (legacy)', pattern: /sk-[a-zA-Z0-9]{20,}T3BlbkFJ[a-zA-Z0-9]{20,}/ },
  { name: 'OpenAI API key', pattern: /sk-proj-[a-zA-Z0-9_\-]{20,}/ },
  { name: 'Anthropic API key', pattern: /sk-ant-(?:api|admin)[0-9]{2}-[a-zA-Z0-9_\-]{20,}/ },
  { name: 'GitHub token', pattern: /gh[ps]_[A-Za-z0-9_]{36,}/ },
  { name: 'GitHub fine-grained token', pattern: /github_pat_[A-Za-z0-9_]{22,}/ },
  { name: 'Generic API key assignment', pattern: /(?:api_key|apikey|api_secret|secret_key|private_key)\s*[=:]\s*['"][a-zA-Z0-9_\-]{20,}['"]/ },
  { name: 'OpenRouter API key', pattern: /sk-or-v1-[a-f0-9]{40,}/ },
  { name: 'Resend API key', pattern: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}/ },
  { name: 'webhook signing secret', pattern: /\bwhsec_[A-Za-z0-9+/]{24,}/ },
  { name: 'Stripe restricted key', pattern: /\brk_live_[A-Za-z0-9]{20,}/ },
  { name: 'xAI API key', pattern: /\bxai-[A-Za-z0-9]{40,}/ },
  { name: 'SendGrid API key', pattern: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/ },
  // Cloud / platform keys
  { name: 'Google API key', pattern: /AIza[0-9A-Za-z_\-]{35}/ },
  { name: 'Google OAuth client secret', pattern: /GOCSPX-[a-zA-Z0-9_\-]{20,}/ },
  { name: 'GitLab personal access token', pattern: /glpat-[A-Za-z0-9_\-]{20,}/ },
  { name: 'npm access token', pattern: /npm_[A-Za-z0-9]{36}/ },
  { name: 'Slack token', pattern: /xox[baprs]-[A-Za-z0-9-]{10,}/ },
  { name: 'Slack webhook URL', pattern: /hooks\.slack\.com\/services\/[A-Za-z0-9_\-\/]{20,}/ },
  { name: 'Supabase secret key', pattern: /sb_secret_[a-zA-Z0-9_\-]{20,}/ },
  // AI provider keys
  { name: 'Hugging Face token', pattern: /hf_[a-zA-Z0-9]{34,}/ },
  { name: 'Groq API key', pattern: /gsk_[a-zA-Z0-9]{40,}/ },
  // Structural / high-signal
  { name: PRIVATE_KEY, pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { name: CONNECTION_STRING, pattern: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^\s:@/]+:[^\s@/]{3,}@/ },
  // The names a config gives a secret, camelCase or not, on a value that looks generated: letters and
  // digits, no words in it (isGenerated)
  { name: ASSIGNED, pattern: /(?:api[-_]?key|api[-_]?secret|secret[-_]?key|private[-_]?key|jwt[-_]?secret|auth[-_]?secret|session[-_]?secret|client[-_]?secret|access[-_]?token|encryption[-_]?key|signing[-_]?key)['"]?\s*[=:]\s*['"][\w+/=.-]{20,}['"]/i, nameMatch: match => (isGenerated(match) ? ASSIGNED : null) },
]

// What a key in the docs says about itself: AKIAIOSFODNN7EXAMPLE, sb_secret_placeholder_do_not_use
const SAYS_SAMPLE = /example|placeholder|dummy|fake|sample|changeme|redacted|your[-_]|not[-_]a[-_]real|do[-_]not[-_]use|x{5,}/i
// Typed, not generated: AAAAAAAA
const TYPED = /(.)\1{7,}/

/** Whether a key can't be a real one: it says so, it's typed by hand, or it's cut short with dots */
function isSampleKey(key: string, after: string): boolean {
  return SAYS_SAMPLE.test(key) || TYPED.test(key) || /^(?:\.{2,}|…|\*{2,}|<)/.test(after)
}

// The passwords of a development database and of the docs, none of them worth stealing
const NO_PASSWORD = /^(?:(?:my|db|user|admin|test)[-_]?(?:password|passwd|pass|pwd)|password|passwd|pass|pwd|secret|postgres|postgresql|mysql|mongo|mongodb|redis|root|admin|user|test|example|changeme|app|dev|local)$/i
// A password that's a place to put one: <password>, [YOUR-PASSWORD], ****, your_password. All of it:
// Tr0ub4dor*3x has a * in it too
const STANDS_FOR_ONE = /^(?:<.*>|\[.*\]|\{.*\}|\(.*\)|\$\(.*\)|\$[A-Z][A-Z\d_]*|%[sdv]|%[A-Z][A-Z\d_]*%|[*x.#_-]{3,}|(?=.*(?:your|some|insert|enter|here|example|sample|dummy|fake|placeholder|redacted|change|goes))(?:(?:your|my|some|the|an?|db|database|insert|enter|here|example|sample|dummy|fake|placeholder|redacted|password|passwd|pass|pwd|secret|user|username|goes|change|me)[-_ ]?){2,8})$/i
// A database someone runs for others, with a label of its own: cluster0.ab1cd.mongodb.net, and not
// the docs' cluster0.mongodb.net
const HOSTED = /[\w-]{4,}\.[\w-]+\.rds\.amazonaws\.com$|\.[a-z\d]{4,8}\.mongodb\.net$|\b[a-z]{16,24}\.supabase\.(?:co|com)$|\.neon\.tech$|\.(?:upstash\.io|psdb\.cloud|cockroachlabs\.cloud|aivencloud\.com|render\.com|rlwy\.net|redis-cloud\.com|redislabs\.com|azure\.com|cloudamqp\.com)$/i
const THIS_MACHINE = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal)$/i

/** postgres://user:password@ → password */
const passwordOf = (url: string): string => url.slice(url.indexOf('://') + 3, -1).replace(/^[^:]*:/, '')

/**
 * How bad the credentials in a connection string are, or null for none at all: a database on the
 * developer's own machine, a password that's a `${}` or a placeholder. What's left of the docs'
 * own words for it (postgres:postgres@db.internal), or of a name only a local network knows
 * (user:pass@db), is a warning
 */
function rateConnection(url: string, rest: string): 'critical' | 'warning' | null {
  const password = passwordOf(url)
  const host = /^(?:\[[^\]]*\]|[^\s:/?'"`,]*)/.exec(rest)?.[0] ?? ''
  if (THIS_MACHINE.test(host) || /\$\{|[<>*{}]|x{3,}|your[-_]/i.test(host)) return null
  if (STANDS_FOR_ONE.test(password) || /\$\{/.test(password)) return null
  // An easy password opens a database anyone can reach as well as a hard one does
  if (HOSTED.test(host)) return 'critical'
  return NO_PASSWORD.test(password) || !host.includes('.') ? 'warning' : 'critical'
}

/** Whether a key follows its header, on the line or the next: code that reads a key names one too */
function hasKeyBody(lines: string[], at: number, column: number): boolean {
  const after = lines[at].slice(column) + '\n' + (lines[at + 1] ?? '') + '\n' + (lines[at + 2] ?? '')
  return /[A-Za-z\d+/=]{40,}|(?:\\n|\n)\s*['"`]?MII[A-Za-z\d+/]/.test(after.replace(/-----(?:BEGIN|END)[A-Z ]*-----/g, ''))
}

const TEST_DATA = new Set(['Stripe test key', 'JWT', 'Generic API key assignment', PRIVATE_KEY, CONNECTION_STRING])

/** A test's credentials that aren't the test's own: a hosted database, a Supabase service_role key */
const opensProduction = (name: string, reported: string, match: string, after: string): boolean =>
  name === CONNECTION_STRING ? !NO_PASSWORD.test(passwordOf(match)) && HOSTED.test(/^[^\s:/?'"`,]*/.exec(after)?.[0] ?? '') : reported === SERVICE_ROLE

export const secretsRule: Rule = {
  id: 'secrets',
  name: 'Hardcoded Secrets',
  description: 'Detects hardcoded API keys, tokens, and credentials in source code',
  category: 'security',
  severity: 'critical',
  // 'env' is what the scanner calls dotenv files. Only the ones made to be committed are read
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs', 'json', 'env'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    if (file.ext === 'env' && !/\.(?:example|sample|template|dist|defaults?)$/.test(file.relativePath)) return []
    const findings: Finding[] = []
    const inTest = isTestFile(file.relativePath)

    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]

      // Skip comments (single-line and block)
      if (file.ext === 'env' ? line.trimStart().startsWith('#') : isCommentLine(file.lines, i, file.commentMap)) continue

      for (const { name, pattern, nameMatch } of SECRET_PATTERNS) {
        const match = pattern.exec(line)
        // A key that's known by its format is reported as that
        if (match && !(name === ASSIGNED && findings.at(-1)?.line === i + 1)) {
          const reported = nameMatch ? nameMatch(match[0]) : name
          if (!reported) continue
          const after = line.slice(match.index + match[0].length)
          let severity: 'critical' | 'warning' | null = 'critical'
          if (name === CONNECTION_STRING) severity = rateConnection(match[0], after)
          else if (name === PRIVATE_KEY ? !hasKeyBody(file.lines, i, match.index + match[0].length) : isSampleKey(match[0], after)) severity = null
          if (!severity) continue
          // A test's own key or database, which opens nothing. A live key there is as leaked as anywhere
          if (inTest && TEST_DATA.has(name) && !opensProduction(name, reported, match[0], after)) severity = 'warning'
          if (name === ASSIGNED && (inTest || /0123456|1234567|abcdef0|abcdefg/i.test(match[0]))) continue
          findings.push({
            ruleId: 'secrets',
            file: file.relativePath,
            line: i + 1,
            column: match.index + 1,
            message: `Hardcoded ${reported} detected`,
            severity,
            category: 'security',
            fix: 'Move the secret to an environment variable and access via process.env.SECRET_NAME',
          })
        }
      }
    }

    return findings
  },
}
