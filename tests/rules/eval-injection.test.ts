import { describe, it, expect } from 'vitest'
import { evalInjectionRule } from '../../src/rules/eval-injection.js'
import { makeFile, makeProject } from '../helpers.js'

const project = makeProject()

describe('eval-injection rule', () => {
  it('detects eval()', () => {
    const file = makeFile(`const result = eval(userInput)`)
    const findings = evalInjectionRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('critical')
  })

  it('detects new Function()', () => {
    const file = makeFile(`const fn = new Function("return " + code)`)
    const findings = evalInjectionRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('detects setTimeout with string', () => {
    const file = makeFile(`setTimeout("alert('hello')", 1000)`)
    const findings = evalInjectionRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('detects setInterval with string', () => {
    const file = makeFile(`setInterval("doStuff()", 5000)`)
    const findings = evalInjectionRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('allows setTimeout with function', () => {
    const file = makeFile(`setTimeout(() => doStuff(), 1000)`)
    const findings = evalInjectionRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores eval in comments', () => {
    const file = makeFile(`// eval(userInput)`)
    const findings = evalInjectionRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('skips test files', () => {
    const file = makeFile(`eval(code)`, { relativePath: 'tests/eval.test.ts' })
    const findings = evalInjectionRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  const severities = (code: string) => evalInjectionRule.check(makeFile(code), makeProject()).map(f => f.severity)

  it.each([
    'await redis.eval(script, 1, key)', "await page.$eval('h1', el => el.textContent)", "const help = 'never call eval() here'",
    "import { Function } from 'sst/constructs'\nnew Function(stack, 'Fn', {})", "page.setTimeout('x' in options ? 1 : 2)",
  ])('passes %s', (code) => {
    expect(severities(code)).toEqual([])
  })

  it.each(['eval(input)', 'window.eval(input)', 'new Function(body)()', "setTimeout('run(' + id + ')', 10)", 'setTimeout(`run(${id})`, 10)'])('still flags %s as critical', (code) => {
    expect(severities(code)).toEqual(['critical'])
  })

  it('warns of code that is all in the source', () => {
    expect(severities("const load = new Function('path', 'return import(path)')")).toEqual(['warning'])
  })
})
