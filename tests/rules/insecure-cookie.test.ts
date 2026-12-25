import { describe, it, expect } from 'vitest'
import { insecureCookieRule } from '../../src/rules/insecure-cookie.js'
import { makeFile, makeProject } from '../helpers.js'

const project = makeProject()

describe('insecure-cookie rule', () => {
  it('flags cookies().set with sensitive name missing all options', () => {
    const file = makeFile(`cookies().set('session', value)`, { relativePath: 'src/auth.ts' })
    const findings = insecureCookieRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('httpOnly')
  })

  it('flags res.cookie with token name missing options', () => {
    const file = makeFile(`res.cookie('token', jwt)`, { relativePath: 'src/auth.ts' })
    const findings = insecureCookieRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('allows cookie with all secure options', () => {
    const file = makeFile([
      `cookies().set('session', value, {`,
      `  httpOnly: true,`,
      `  secure: true,`,
      `  sameSite: 'lax',`,
      `})`,
    ].join('\n'), { relativePath: 'src/auth.ts' })
    const findings = insecureCookieRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores non-sensitive cookie names', () => {
    const file = makeFile(`cookies().set('theme', 'dark')`, { relativePath: 'src/prefs.ts' })
    const findings = insecureCookieRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('skips test files', () => {
    const file = makeFile(`cookies().set('session', value)`, { relativePath: 'tests/auth.test.ts' })
    const findings = insecureCookieRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('includes fix suggestion', () => {
    const file = makeFile(`cookies().set('auth', token)`, { relativePath: 'src/auth.ts' })
    const findings = insecureCookieRule.check(file, project)
    expect(findings[0].fix).toContain('httpOnly')
  })

  it('flags response.cookies.set', () => {
    const file = makeFile(`response.cookies.set('jwt', token)`, { relativePath: 'src/auth.ts' })
    const findings = insecureCookieRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('flags when only some options are missing', () => {
    const file = makeFile([
      `cookies().set('session', value, {`,
      `  httpOnly: true,`,
      `})`,
    ].join('\n'), { relativePath: 'src/auth.ts' })
    const findings = insecureCookieRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('secure')
  })

  const missing = (code: string) => insecureCookieRule.check(makeFile(code, { relativePath: 'lib/session.ts' }), makeProject()).map(f => f.message.split(': ')[1])

  it.each([
    ["(await cookies()).set('session', token)", 'httpOnly, secure, sameSite'],
    ["const store = await cookies()\nstore.set('access_token', token, { httpOnly: true })", 'secure, sameSite'],
    ["const SESSION = 'better-auth.session'\ncookieStore()\n;(await cookies()).set(SESSION, token, { httpOnly: true, secure: true })", 'sameSite'],
    ["(await cookies()).set({ name: 'session', value: token, httpOnly: true, secure: true })", 'sameSite'],
    ["response.cookies.set('token', token, { httpOnly: false, secure: true, sameSite: 'lax' })", 'httpOnly'],
    ["import { setCookie } from 'hono/cookie'\nsetCookie(c, 'session', token)", 'httpOnly, secure, sameSite'],
    ["reply.setCookie('session', token, { httpOnly: true, sameSite: 'lax' })", 'secure'],
    ['document.cookie = `token=${token}; path=/`', 'httpOnly'],
  ])('reads %s', (code, options) => {
    expect(missing(code)).toEqual([options])
  })

  it.each([
    "(await cookies()).set('session', token, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax' })",
    "(await cookies()).set('session', token, cookieOptions)", "(await cookies()).set('session', token, { ...options, maxAge: 60 })",
    "(await cookies()).set('session', '', { maxAge: 0 })", "(await cookies()).set('theme', 'dark')", "(await cookies()).set('csrf_token', token)",
    "cache.set('session', data)", "new Map().set('token', value)", "document.cookie = 'token=; max-age=0'", "document.cookie = 'hasSession=true; path=/'",
  ])('leaves %s', (code) => {
    expect(missing(code)).toEqual([])
  })
})
