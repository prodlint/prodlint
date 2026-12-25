import { describe, it, expect } from 'vitest'
import { secretsRule } from '../../src/rules/secrets.js'
import { makeFile, makeProject } from '../helpers.js'

const project = makeProject()

/** An HS256 JWT carrying `claims`, shaped like Supabase's legacy API keys (fake signature) */
function jwt(claims: Record<string, unknown>): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode(claims)}.ZmFrZS1zaWduYXR1cmUtZm9yLXRlc3RzLW9ubHk`
}

describe('secrets rule', () => {
  it('detects Stripe live key', () => {
    const file = makeFile(`const key = "sk_live_abcdefghijklmnopqrstuv"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('Stripe secret key')
  })

  it('detects Stripe test key', () => {
    const file = makeFile(`const key = "sk_test_abcdefghijklmnopqrstuv"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('Stripe test key')
  })

  it('detects AWS access key', () => {
    const file = makeFile(`const id = "${'AKIA' + 'Q7RZ2MVT9KXB4LWD'}"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('AWS access key')
  })

  it('detects GitHub PAT', () => {
    const file = makeFile(`const token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('GitHub token')
  })

  it('detects Anthropic API key', () => {
    const file = makeFile(`const key = "sk-ant-api03-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz_-1234567890aBcDeFgHiJkLmNoPqRsTuVwXyZ09"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('Anthropic API key')
  })

  it('detects Anthropic admin key', () => {
    const file = makeFile(`const key = "sk-ant-admin01-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz_-1234567890aBcDeFgHiJkLmNoPqRsT"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('Anthropic API key')
  })

  it('ignores non-key sk-ant- prefixes', () => {
    const file = makeFile(`const slug = "sk-ant-short"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('detects Google API key', () => {
    const file = makeFile(`const k = "AIzaSyD0123456789abcdefghijklmnopqrstuvwxyz"`)
    const findings = secretsRule.check(file, project)
    expect(findings.some(f => f.message.includes('Google API key'))).toBe(true)
  })

  it('detects Google OAuth client secret', () => {
    const file = makeFile(`const s = "GOCSPX-1234567890abcdefghijklmnop"`)
    const findings = secretsRule.check(file, project)
    expect(findings[0].message).toContain('Google OAuth client secret')
  })

  it('detects GitLab personal access token', () => {
    const file = makeFile(`const t = "glpat-1234567890abcdefghijkl"`)
    const findings = secretsRule.check(file, project)
    expect(findings[0].message).toContain('GitLab personal access token')
  })

  it('detects npm access token', () => {
    const file = makeFile(`const t = "npm_0123456789abcdefghijklmnopqrstuvwxyz"`)
    const findings = secretsRule.check(file, project)
    expect(findings[0].message).toContain('npm access token')
  })

  it('detects Slack token', () => {
    const file = makeFile(`const t = "xoxb-1234567890-1234567890-abcdefghij"`)
    const findings = secretsRule.check(file, project)
    expect(findings[0].message).toContain('Slack token')
  })

  it('detects Slack webhook URL', () => {
    const file = makeFile(`const url = "https://hooks.slack.com/services/${'T0A7K2M9Q' + '/B04R8XW1Z/' + 'kq3VtY7mB2nR9sLx5cHd8wPz'}"`)
    const findings = secretsRule.check(file, project)
    expect(findings.some(f => f.message.includes('Slack webhook URL'))).toBe(true)
  })

  it('detects Supabase secret key', () => {
    const file = makeFile(`const k = "sb_secret_1234567890abcdefghijkl"`)
    const findings = secretsRule.check(file, project)
    expect(findings[0].message).toContain('Supabase secret key')
  })

  it('detects Hugging Face token', () => {
    const file = makeFile(`const t = "hf_0123456789abcdefghijklmnopqrstuvwx"`)
    const findings = secretsRule.check(file, project)
    expect(findings[0].message).toContain('Hugging Face token')
  })

  it('detects Groq API key', () => {
    const file = makeFile(`const k = "gsk_0123456789abcdefghijklmnopqrstuvwxyz0123456789ABCD"`)
    const findings = secretsRule.check(file, project)
    expect(findings[0].message).toContain('Groq API key')
  })

  it('detects PEM private key block', () => {
    const file = makeFile(`const pem = \`-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgwMbRvI0MBZhpI\``)
    const findings = secretsRule.check(file, project)
    expect(findings[0].message).toContain('private key')
  })

  it('detects database connection string with credentials', () => {
    const file = makeFile(`const url = "postgres://admin:s3cr3tP4ss@db.example.com:5432/app"`)
    const findings = secretsRule.check(file, project)
    expect(findings[0].message).toContain('database connection string')
  })

  it('ignores DB URL without credentials', () => {
    const file = makeFile(`const url = "postgres://localhost:5432/app"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('detects generic API key assignment', () => {
    const file = makeFile(`const api_key = "abc123def456ghi789jkl012mno"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('Generic API key')
  })

  it('ignores env var references', () => {
    const file = makeFile(`const key = process.env.STRIPE_SECRET_KEY`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores keys in comments', () => {
    const file = makeFile(`// const key = "sk_live_abcdefghijklmnopqrstuv"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores keys in block comments', () => {
    const file = makeFile(`/*\nsk_live_abcdefghijklmnopqrstuv\n*/`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('reports correct line and column', () => {
    const file = makeFile(`const x = 1\nconst key = "sk_live_abcdefghijklmnopqrstuv"`)
    const findings = secretsRule.check(file, project)
    expect(findings[0].line).toBe(2)
    expect(findings[0].column).toBeGreaterThan(0)
  })

  it('detects short Stripe keys (8+ chars after prefix)', () => {
    const file = makeFile(`const key = "sk_live_abc123def456"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('Stripe secret key')
  })

  it('ignores too-short Stripe prefix (under 8 chars)', () => {
    const file = makeFile(`const key = "sk_live_short"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('returns no findings for clean code', () => {
    const file = makeFile(`export function hello() { return "world" }`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  // Supabase's anon key is public by design: it ships to the browser, and RLS guards the data
  it('does not report a Supabase anon key', () => {
    const key = jwt({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'anon', iat: 1700000000, exp: 2000000000 })
    const file = makeFile(`const supabaseAnonKey = "${key}"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('reports a Supabase service_role key as one', () => {
    const key = jwt({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'service_role', iat: 1700000000, exp: 2000000000 })
    const file = makeFile(`const serviceKey = "${key}"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toBe('Hardcoded Supabase service role key detected')
    expect(findings[0].severity).toBe('critical')
  })

  it('reports any other HS256 JWT as a JWT, not as a Supabase key', () => {
    const token = jwt({ sub: 'user_1234567890', scope: 'read:all', iat: 1700000000 })
    const file = makeFile(`const token = "${token}"`)
    const findings = secretsRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toBe('Hardcoded JWT detected')
  })

  const severities = (code: string, relativePath = 'lib/db.ts') => secretsRule.check(makeFile(code, { relativePath }), project).map(f => f.severity)

  it.each([
    ['a database on this machine', "const url = 'postgresql://postgres:postgres@localhost:5432/app'"],
    ['a password from a variable', 'const url = `postgres://${user}:${password}@db.example.com/app`'],
    ["a placeholder's password", "const url = 'postgresql://postgres:[YOUR-PASSWORD]@db.abc.supabase.co:5432/postgres'"],
    ["AWS's own example", `const id = '${'AKIA' + 'IOSFODNN7EXAMPLE'}'`],
    ['a key that says it is not one', "const key = 'sb_secret_placeholder_do_not_use'"],
    ['a key cut short', "const hint = 'sk_test_51234567890abcdef...'"],
    ['a key of one character', `const key = 'ghp_${'A'.repeat(36)}'`],
    ["a key's header, with no key", "const pem = raw.replace('-----BEGIN PRIVATE KEY-----', '')"],
  ])('passes %s', (_, code) => {
    expect(severities(code)).toEqual([])
  })

  it('rates a connection string by its password and its host', () => {
    expect(severities("const url = 'postgres://admin:s3cr3tP4ss@db.acme.io:5432/app'")).toEqual(['critical'])
    expect(severities("const url = 'postgres://postgres:postgres@db.acme.io:5432/app'")).toEqual(['warning'])
    expect(severities("const url = 'mongodb://svc:s3cr3tP4ss@mongo:27017/app'")).toEqual(['warning'])
  })

  it("warns of a test's own keys, and not of a live one", () => {
    expect(severities("const key = 'sk_test_confidential'", 'src/a.test.ts')).toEqual(['warning'])
    expect(severities(`const key = 'sk_live_${'4eC39HqLyjWDarjtT1zdp7dc'}'`, 'src/a.test.ts')).toEqual(['critical'])
  })

  it.each([
    ['a camelCase name', "const config = { apiKey: 'k8s9d7f6g5h4j3k2l1qp' }"],
    ['a constant', "const JWT_SECRET = 'k8s9d7f6g5h4j3k2l1qpwo'"],
    ['OpenRouter', `const key = '${'sk-or-' + 'v1-' + '3f9a1c7e5b2d8046'.repeat(4)}'`],
    ['Resend', `const key = '${'re_' + 'Jx8Kd92m' + '_4NvQpWz7LtYbRc3HsGfEa5U1i'}'`],
    ['a webhook', `const key = '${'whsec_' + 'Jx8Kd92m4NvQpWz7LtYbRc3HsGfEa5U1'}'`],
  ])('knows the key of %s, once', (_, code) => {
    expect(severities(code)).toEqual(['critical'])
  })

  it.each([
    "const apiKey = 'your-api-key-goes-here-1234'", "const apiKeyName = { apiKey: 'NEXT_PUBLIC_SUPABASE_KEY_2' }", "const t = { accessToken: 'settings.integrations.accessToken' }",
    "const secretKey = 'super-secret-development-key'",
  ])('leaves %s', (code) => {
    expect(severities(code)).toEqual([])
  })

  it("leaves a test's own secret, and reads the .env files made to be committed", () => {
    expect(severities("const JWT_SECRET = 'k8s9d7f6g5h4j3k2l1qpwo'", 'src/a.test.ts')).toEqual([])
    const env = (relativePath: string) => secretsRule.check(makeFile(`OPENAI_API_KEY=sk-proj-${'Ab3dE6gH9jK2mN5pQ8sT1vW4'}`, { relativePath, ext: 'env' }), project).length
    expect(env('.env.example')).toBe(1)
    // The developer's own, which .gitignore keeps out: env-exposure checks that it does
    expect(env('.env')).toBe(0)
  })
})
