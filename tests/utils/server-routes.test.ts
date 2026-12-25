import { describe, it, expect } from 'vitest'
import { makeFile, makeProject } from '../helpers.js'
import { authChecksRule } from '../../src/rules/auth-checks.js'
import { ssrfRiskRule } from '../../src/rules/ssrf-risk.js'
import { insecureCookieRule } from '../../src/rules/insecure-cookie.js'
import { openRedirectRule } from '../../src/rules/open-redirect.js'

// A scanned file can be anyone's, so none of this can take much longer than the file is long
describe('reading a server app stays fast', () => {
  const EXPRESS = "import express from 'express'\nconst app = express()\n"
  const repeat = (n: number, line: (i: number) => string) => Array.from({ length: n }, (_, i) => line(i)).join('\n')

  it.each([
    ['thousands of routes and checks', EXPRESS + repeat(1500, i => `app.use('/a${i}', requireAuth)\napp.post('/b${i}', (req, res) => { go(req) })`)],
    ['one long chain', "import { Hono } from 'hono'\nexport default new Hono()" + repeat(3000, i => `.post('/a${i}', (c) => go(c))`)],
    ['functions that call each other', EXPRESS + repeat(2000, i => `function f${i}(req) { f${(i + 1) % 2000}(req); f${(i * 7) % 2000}(req) }`) + "\napp.post('/x', (req, res) => { f0(req) })"],
    ['wrappers of wrappers', EXPRESS + repeat(300, i => `const w${i} = wrap(${i ? `w${i - 1}, w${i - 1}, w${i - 1}` : 'x'})`) + "\napp.post('/x', w299)"],
    ['request input built from itself', `export async function POST(req) {\nconst a0 = req.query.a\n${repeat(400, i => `const a${i + 1} = a${i} + a${i} + \`\${a${i}}\``)}\nawait fetch(a400); redirect(a400); (await cookies()).set('token', a400)\n}`],
  ])('%s', (_, code) => {
    const started = Date.now()
    for (const rule of [authChecksRule, ssrfRiskRule, insecureCookieRule, openRedirectRule]) {
      for (const relativePath of ['src/server.ts', 'app/api/x/route.ts']) rule.check(makeFile(code, { relativePath }), makeProject())
    }
    expect(Date.now() - started).toBeLessThan(6000)
  }, 30_000)
})
