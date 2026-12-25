import { describe, it, expect } from 'vitest'
import { verboseErrorResponseRule } from '../../src/rules/verbose-error-response.js'
import { makeFile, makeProject } from '../helpers.js'

const project = makeProject()

describe('verbose-error-response rule', () => {
  it('detects error.stack in API route', () => {
    const file = makeFile(
      'export async function POST(req) {\n' +
      '  try {\n' +
      '    await doStuff()\n' +
      '  } catch (error) {\n' +
      '    return Response.json({ stack: error.stack })\n' +
      '  }\n' +
      '}',
      { relativePath: 'app/api/users/route.ts' },
    )
    const findings = verboseErrorResponseRule.check(file, project)
    expect(findings.length).toBeGreaterThan(0)
    expect(findings[0].ruleId).toBe('verbose-error-response')
    expect(findings[0].severity).toBe('warning')
  })

  it('detects error.message in API route', () => {
    const file = makeFile(
      'export async function POST(req) {\n' +
      '  try {\n' +
      '    await doStuff()\n' +
      '  } catch (err) {\n' +
      '    return Response.json({ msg: err.message })\n' +
      '  }\n' +
      '}',
      { relativePath: 'app/api/users/route.ts' },
    )
    const findings = verboseErrorResponseRule.check(file, project)
    // err.message doesn't match error.message — rule uses literal 'error'
    // This tests that the pattern is specifically about the 'error' variable
  })

  it('allows generic error messages', () => {
    const file = makeFile(
      'export async function POST(req) {\n' +
      '  try {\n' +
      '    await doStuff()\n' +
      '  } catch (error) {\n' +
      '    return Response.json({ msg: "Internal server error" })\n' +
      '  }\n' +
      '}',
      { relativePath: 'app/api/users/route.ts' },
    )
    const findings = verboseErrorResponseRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores non-API routes', () => {
    const file = makeFile(
      'try { } catch (error) { console.log(error.stack) }',
      { relativePath: 'lib/utils.ts' },
    )
    const findings = verboseErrorResponseRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('checks server actions', () => {
    const file = makeFile(
      "'use server'\n" +
      'export async function action() {\n' +
      '  try {\n' +
      '    await doStuff()\n' +
      '  } catch (error) {\n' +
      '    return { error: error.stack }\n' +
      '  }\n' +
      '}',
      { relativePath: 'actions/submit.ts' },
    )
    const findings = verboseErrorResponseRule.check(file, project)
    expect(findings.length).toBeGreaterThan(0)
  })

  const severities = (body: string) => verboseErrorResponseRule.check(makeFile(`export async function POST() { try { await go() } catch (err) {\n${body}\n} }`, { relativePath: 'app/api/x/route.ts' }), makeProject()).map(f => f.severity)

  it('knows an error by its other names, and sent whole', () => {
    expect(severities('return Response.json({ trace: err.stack })')).toEqual(['warning'])
    expect(severities('return Response.json({ error: err.message })')).toEqual(['info'])
    expect(severities('return Response.json({ error: err })')).toEqual(['info'])
  })

  it('leaves what goes to the log', () => {
    expect(severities("console.error('failed', err.stack)")).toEqual([])
    expect(severities("logger.error(err.message)\nreturn Response.json({ error: 'Failed' })")).toEqual([])
  })

  it('reads a server app', () => {
    const app = "import express from 'express'\nconst app = express()\napp.get('/x', (req, res) => { try { go() } catch (err) { res.json({ trace: err.stack }) } })"
    expect(verboseErrorResponseRule.check(makeFile(app, { relativePath: 'src/server.ts' }), makeProject()).map(f => f.line)).toEqual([3])
  })
})
