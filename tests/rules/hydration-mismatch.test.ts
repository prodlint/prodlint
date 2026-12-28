import { describe, it, expect } from 'vitest'
import { hydrationMismatchRule } from '../../src/rules/hydration-mismatch.js'
import { makeFile, makeProject } from '../helpers.js'

const project = makeProject()

describe('hydration-mismatch rule', () => {
  it('detects window access in server component', () => {
    const file = makeFile(`export default function Page() {
  const width = window.innerWidth
  return <div>{width}</div>
}`, { relativePath: 'app/page.tsx' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].ruleId).toBe('hydration-mismatch')
  })

  // It runs once, on the server, and its code never reaches a browser: nothing to disagree with
  it("leaves a time or a random number in a server component alone", () => {
    const file = makeFile(`export default function Page() {
  const now = new Date()
  return <div id={String(Math.random())}>{now.toISOString()}</div>
}`, { relativePath: 'app/page.tsx' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('detects localStorage in server component', () => {
    const file = makeFile(`export default function Page() {
  const token = localStorage.getItem('token')
  return <div>{token}</div>
}`, { relativePath: 'app/page.tsx' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('allows browser APIs in client components', () => {
    const file = makeFile(`'use client'
export default function Page() {
  const width = window.innerWidth
  return <div>{width}</div>
}`, { relativePath: 'app/components/size.tsx' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores files outside app directory', () => {
    const file = makeFile(`const w = window.innerWidth`, { relativePath: 'lib/utils.ts' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores API routes', () => {
    const file = makeFile(`const d = new Date()`, { relativePath: 'app/api/test/route.ts' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores server-only lib directory inside app/', () => {
    const file = makeFile(`const ts = Date.now()`, { relativePath: 'app/lib/rate-limit.ts' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores server-only lib directory inside src/app/', () => {
    const file = makeFile(`const d = new Date()`, { relativePath: 'src/app/lib/generators/og.ts' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores server actions directory inside app/', () => {
    const file = makeFile(`const d = new Date()`, { relativePath: 'app/actions/submit.ts' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores pure .ts files without JSX in app/', () => {
    const file = makeFile(`export function getTime() { return Date.now() }`, { relativePath: 'app/utils.ts' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it("leaves a check that it's running in a browser alone", () => {
    const file = makeFile(`export default function Page() {
  const wide = typeof window !== 'undefined' && window.innerWidth > 800
  return <div>{wide}</div>
}`, { relativePath: 'app/page.tsx' })
    expect(hydrationMismatchRule.check(file, project)).toHaveLength(0)
  })

  // AST improvement: precise useEffect range detection
  it('AST: skips window.innerWidth inside complex useEffect', () => {
    const file = makeFile([
      'export default function Page() {',
      '  useEffect(() => {',
      '    const handleResize = () => {',
      '      const width = window.innerWidth',
      '      setState(width)',
      '    }',
      '    window.addEventListener("resize", handleResize)',
      '    return () => window.removeEventListener("resize", handleResize)',
      '  }, [])',
      '  return <div>hello</div>',
      '}',
    ].join('\n'), { relativePath: 'app/page.tsx' })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  // AST: regex fallback still works
  it('falls back to regex when AST is unavailable', () => {
    const file = makeFile(`export default function Page() {
  const width = window.innerWidth
  return <div>{width}</div>
}`, { relativePath: 'app/page.tsx', withAst: false })
    const findings = hydrationMismatchRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  // Next.js 16.5 in Chrome: React error #418 for each of these. The rule used to skip client
  // components, and its hint for a server component was to add "use client"
  const client = (body: string, before = '') => hydrationMismatchRule.check(
    makeFile(`"use client"\nimport { useEffect, useId, useMemo, useRef, useState } from 'react'\n${before}\n${body}`, { relativePath: 'components/banner.tsx' }), project)

  it.each([
    ['in the text', 'export default function Banner() { return <p>Loaded at {Date.now()}</p> }'],
    ['through a variable', 'export function Banner() { const now = new Date(); return <p>{now.toLocaleTimeString()}</p> }'],
    ['in an attribute', 'export const Banner = () => { const id = Math.random().toString(36).slice(2); return <div id={id} /> }'],
    ['in a template', 'export const Banner = () => <div style={{ width: `${Math.random() * 100}%` }} />'],
    ['as the first state', 'export const Banner = () => { const [n] = useState(() => Math.random()); return <b>{n}</b> }'],
    ['in a memo', 'export const Banner = () => { const n = useMemo(() => Math.random(), []); return <b>{n}</b> }'],
    ['for each item of a list', 'export const Banner = ({ rows }) => <ul>{rows.map(r => <li key={r.id}>{Math.random()}</li>)}</ul>'],
    ['in a wrapped component', 'export const Banner = memo(forwardRef((props, ref) => <p>{Date.now()}</p>))'],
    ['in a component with no name', 'export default () => <p>{Date.now()}</p>'],
  ])('reports a value that changes, %s', (_, code) => {
    const findings = client(code)
    expect(findings).toHaveLength(1)
    expect(findings[0]).toMatchObject({ severity: 'warning', message: expect.stringContaining('hydration fails') })
    expect(findings[0].fix).not.toContain('use client')
  })

  it.each([
    ['an effect', 'export const A = () => { const [n, set] = useState(null); useEffect(() => { set(Date.now()) }, []); return <p>{n}</p> }'],
    ['a handler', 'export const A = () => { const [n, set] = useState(0); return <button onClick={() => set(Math.random())}>{n}</button> }'],
    ['a handler with a name', 'export const A = () => { const [n, set] = useState(0); const roll = () => { const x = Math.random(); set(x) }; return <button onClick={roll}>{n}</button> }'],
    ['a ref', 'export const A = () => { const start = useRef(Date.now()); return <p ref={start} /> }'],
    ['a key', 'export const A = () => <p key={Math.random()} />'],
    ['a comparison', 'export const A = ({ end }) => <p>{new Date() > end ? "over" : "open"}</p>'],
    ['the year', 'export const A = () => <footer>© {new Date().getFullYear()}</footer>'],
    ["a prop of another component", 'export const A = () => { const now = new Date(); return <Calendar today={now} /> }'],
    ['a value nobody renders', 'export const A = () => { const t = Date.now(); console.log(t); return <p>{"t"}</p> }'],
    ['a difference that is allowed', 'export const A = () => <time suppressHydrationWarning>{new Date().toString()}</time>'],
    ['a date that is given', 'export const A = ({ at }) => <time>{new Date(at).toISOString()}</time>'],
    ['a function that is no component', 'export function token() { return Math.random() }\nexport const A = () => <p>hi</p>'],
    ['another variable of the same name', 'export const A = ({ rows }) => { const go = () => { const id = Math.random(); send(id) }; return <ul onClick={go}>{rows.map(id => <li key={id}>{id}</li>)}</ul> }'],
  ])('leaves %s alone', (_, code) => {
    expect(client(code)).toEqual([])
  })

  it('reads a long file quickly', () => {
    const many = Array.from({ length: 4000 }, (_, i) => `const a${i} = Math.random()`).join('\n')
    const uses = Array.from({ length: 4000 }, (_, i) => `{a${i}}`).join('')
    const start = performance.now()
    expect(client(`export const A = () => { ${many}\nreturn <p>${uses}</p> }`)).toHaveLength(4000)
    expect(performance.now() - start).toBeLessThan(3000)
  })
})
