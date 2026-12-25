import { describe, it, expect } from 'vitest'
import { openRedirectRule } from '../../src/rules/open-redirect.js'
import { makeFile, makeProject } from '../helpers.js'

const project = makeProject()

describe('open-redirect rule', () => {
  it('detects redirect(searchParams.get(...)) as warning', () => {
    const file = makeFile(`redirect(searchParams.get('returnTo'))`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('warning')
  })

  it('detects redirect(req.query.x) as warning', () => {
    const file = makeFile(`redirect(req.query.returnTo)`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('warning')
  })

  it('detects NextResponse.redirect with searchParams as warning', () => {
    const file = makeFile(`NextResponse.redirect(new URL(searchParams.get('next'), request.url))`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('warning')
  })

  it('detects redirect(returnUrl) as warning', () => {
    const file = makeFile(`redirect(returnUrl)`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('warning')
    expect(findings[0].message).toContain('verify')
  })

  it('detects redirect(callbackUrl) as warning', () => {
    const file = makeFile(`redirect(callbackUrl)`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('warning')
  })

  it('ignores safe string literal redirects', () => {
    const file = makeFile(`redirect('/dashboard')`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores redirect with non-suspicious variable names', () => {
    const file = makeFile(`redirect(dashboardPath)`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores redirects in comments', () => {
    const file = makeFile(`// redirect(searchParams.get('returnTo'))`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('detects redirect(redirect) variable', () => {
    const file = makeFile(`redirect(redirect)`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('detects redirect(goto) variable', () => {
    const file = makeFile(`redirect(goto)`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('detects redirect(target) variable', () => {
    const file = makeFile(`redirect(target)`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  // AST improvement: static string arg is safe
  it('AST: skips redirect("/dashboard") — static string is safe', () => {
    const file = makeFile(`redirect("/dashboard")`)
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  // AST improvement: template literal without expressions is safe
  it('AST: skips redirect with static template literal', () => {
    const file = makeFile('redirect(`/home`)')
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  // AST improvement: still flags variable even if assigned to safe value (can't trace)
  it('AST: still flags redirect(url) even when url is a safe-looking variable', () => {
    const file = makeFile([
      'const url = "/safe"',
      'redirect(url)',
    ].join('\n'))
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  // AST improvement: regex fallback still works
  it('falls back to regex when AST is unavailable', () => {
    const file = makeFile(`redirect(returnUrl)`, { withAst: false })
    const findings = openRedirectRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  const count = (code: string, relativePath = 'app/auth/callback/route.ts') => openRedirectRule.check(makeFile(code, { relativePath }), makeProject()).length

  it.each([
    "const next = searchParams.get('next') ?? '/'\nredirect(next)",
    "redirect(next ?? searchParams.get('next'))",
    "const next = searchParams.get('next')\nreturn NextResponse.redirect(`${origin}${next}`)",
    "const { returnTo } = await searchParams\nredirect(returnTo)".replace('await searchParams', 'await props.searchParams'),
    'export default async function Page({ searchParams }) { const { to } = await searchParams; redirect(to) }',
    'res.redirect(req.query.url)', 'res.redirect(302, req.query.url)', "c.redirect(c.req.query('to'))",
    "window.location.href = searchParams.get('next')",
  ])('follows the request into a redirect: %s', (code) => {
    expect(count(code)).toBe(1)
  })

  it.each([
    "const next = searchParams.get('next')\nif (!next.startsWith('/')) return\nres.redirect(next)",
    "const id = searchParams.get('id')\nres.redirect(`/items/${id}`)",
    "const id = searchParams.get('id')\nreturn NextResponse.redirect(`${origin}/items/${id}`)",
    'const { config } = params\nthrow redirect(`${config.loginPath}?${query.toString()}`)',
    'res.redirect(301, url)', "window.location.href = '/login'",
  ])('leaves %s', (code) => {
    expect(count(code)).toBe(0)
  })
})
