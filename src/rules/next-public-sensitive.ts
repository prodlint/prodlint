import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isCommentLine, isTestFile } from '../utils/patterns.js'

// What each framework's build writes into the browser's code: Next.js, Vite, Expo, Create React
// App, Nuxt, Gatsby, and SvelteKit's and Astro's PUBLIC_
const PREFIX = String.raw`(?<![A-Za-z0-9_])(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY|PUBLIC)_`
// Not a setting about one: NEXT_PUBLIC_PASSWORD_MIN_LENGTH, VITE_RESET_PASSWORD_URL
const SETTING = String.raw`(?!\w*_(?:MIN|MAX|LENGTH|POLICY|REGEX|ENABLED|DISABLED|REQUIRED|EXPIRY|TTL|PATH|PAGE|ROUTE|LABEL)\b)`
const SECRET_WORD = 'SECRET|PRIVATE|PASSWORD|DATABASE_URL|SERVICE_ROLE|SERVICE_KEY|ADMIN_KEY|sk_live|sk_test|SIGNING|ENCRYPTION'
// Keys that spend the app's money or send its mail, with no public kind of them
const PAID_KEY = String.raw`(?:OPENAI|ANTHROPIC|CLAUDE|GROQ|MISTRAL|COHERE|DEEPSEEK|OPENROUTER|TOGETHER|REPLICATE|PERPLEXITY|ELEVENLABS|XAI|HUGGING_?FACE|RESEND|SENDGRID|MAILGUN|POSTMARK|TWILIO_AUTH)\w*_(?:KEY|TOKEN)`

// Firebase's config is public, its database's address with it: its rules are what guard the data
const PUBLIC_BY_DESIGN = String.raw`(?!\w*FIREBASE_DATABASE_URL\b)`

const SENSITIVE_PATTERN = new RegExp(`${PREFIX}${SETTING}${PUBLIC_BY_DESIGN}\\w*(?:${SECRET_WORD}|${PAID_KEY})`, 'i')

export const nextPublicSensitiveRule: Rule = {
  id: 'next-public-sensitive',
  name: 'Sensitive Env Var with a Public Prefix',
  description: 'Detects NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_ and similar prefixes on environment variables that should be server-only — exposes secrets to the browser',
  category: 'security',
  severity: 'critical',
  // The scanner gives every dotenv file (.env, .env.local, .env.production...) the ext 'env'
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'env'],

  check(file: FileContext, _project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []

    const findings: Finding[] = []
    const isEnvFile = file.ext === 'env'

    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]
      if (isEnvFile ? line.trim().startsWith('#') : isCommentLine(file.lines, i, file.commentMap)) continue

      const match = SENSITIVE_PATTERN.exec(line)
      if (match) {
        const prefix = /^(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY|PUBLIC)_/i.exec(match[0])![0].toUpperCase()
        findings.push({
          ruleId: 'next-public-sensitive',
          file: file.relativePath,
          line: i + 1,
          column: match.index + 1,
          message: `${prefix} prefix on a sensitive env var — this value will be embedded in the client-side JavaScript bundle`,
          severity: 'critical',
          category: 'security',
          fix: prefix === 'NEXT_PUBLIC_'
            ? 'Remove the NEXT_PUBLIC_ prefix. Access this value only in server components, API routes, or server actions.'
            : `Remove the ${prefix} prefix, and read the value only on a server: an API route, a backend or an edge function`,
        })
      }
    }

    return findings
  },
}
