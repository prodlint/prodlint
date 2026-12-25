import { describe, it, expect } from 'vitest'
import type { Node } from '@babel/types'
import { parseFile, walkAST } from '../../src/utils/ast.js'
import { isConstantName, readValues } from '../../src/utils/values.js'
import { readSqlStrings } from '../../src/utils/sql.js'

/** What readValues says of the argument of `use(…)` in the code */
function valueOf(code: string) {
  const { program } = parseFile(code, 'a.ts')!
  let found: Node | undefined
  walkAST(program, (node) => {
    if (node.type === 'CallExpression' && node.callee.type === 'Identifier' && node.callee.name === 'use') found = node.arguments[0]
  })
  const values = readValues(program)
  return { constant: values.isConstant(found!), number: values.isNumber(found!), request: values.isRequest(found!), named: isConstantName(found!) }
}

describe('readValues', () => {
  it.each([
    "use('a')", 'use(`a${1}`)', "const A = 'x'\nuse(A + 'y')", "const A = ['a', 'b']\nuse(A.join(', '))", "const A = { x: 'a' }\nuse(A[key])",
    "use(ok ? 'a' : 'b')", "use(ids.map(() => '?').join(','))", "use(Array(3).fill('?').join())",
  ])('is constant: %s', (code) => {
    expect(valueOf(code).constant).toBe(true)
  })

  it.each([
    'use(a)', 'use(`a${b}`)', "let a = 'x'\nuse(a)", "function f(a) { use(a) }", "function f(a) { a = 'x'; use(a) }", "import { a } from './a'\nuse(a)",
    "const a = []\na.push(b)\nuse(a.join())", "const a = []\nfill(a)\nuse(a.join())", "const a = { x: '1' }\na.x = b\nuse(a.x)",
    "const a = ['1']\nconst b = a\nb.push(c)\nuse(a.join())", "export const a = ['1']\nuse(a.join())", 'use(ids.map(id => id).join())', 'use(process.env.X)',
    'const a = b\nuse(a)', 'const { a } = b\nuse(a)', "use(ok ? 'a' : b)", 'const a = a\nuse(a)',
  ])('is not constant: %s', (code) => {
    expect(valueOf(code).constant).toBe(false)
  })

  it('tells a number from what may not be one', () => {
    for (const code of ['use(Number(x))', 'use(Math.max(a, b))', 'use(page * 10)', 'use(list.length)', 'let n = 0\nn = n + 1\nn++\nuse(n)', 'let n = 0\nn = Number(m)\nuse(n)', 'const n = parseInt(x)\nuse(n)']) expect(valueOf(code).number, code).toBe(true)
    for (const code of ['use(x)', 'use(a + b)', 'use(limit)', 'use(x ?? 10)', "let n = ''\nuse(n)", 'let n = 0\nif (m) n = m\nuse(n)', 'let n = 0\nn += m\nuse(n)', 'use(m.valueOf())', 'use(!m)', 'use(typeof m)']) expect(valueOf(code).number, code).toBe(false)
  })

  it('follows request input', () => {
    for (const code of ['use(req.query.a)', "const a = searchParams.get('a')\nuse(a)", 'const { a = 1 } = req.body\nuse(a)', 'const { a } = await request.json()\nuse(a)', "use((req.query.a ?? '').trim())"]) expect(valueOf(code).request, code).toBe(true)
    for (const code of ['use(a)', 'const { a } = await res.json()\nuse(a)', 'use(COLUMNS[req.query.a])', "use(req.query.a.replace(/\\W/g, ''))"]) expect(valueOf(code).request, code).toBe(false)
  })

  it('takes a name in capitals for a constant, and a property in capitals only of one', () => {
    for (const code of ['use(TABLE_NAME)', 'use(TABLES.users)', 'use(process.env.SCHEMA)', 'use(import.meta.env.VITE_ID)']) expect(valueOf(code).named, code).toBe(true)
    for (const code of ['use(table)', 'use(row.ID)', 'use(params.USER_ID)', 'use(Table)']) expect(valueOf(code).named, code).toBe(false)
  })

  // Reading each name again for every mention doubled the work at each step
  it('reads names built from names in no time', () => {
    const chain = (first: string, join: (name: string) => string) =>
      [first, ...Array.from({ length: 200 }, (_, i) => `const a${i + 1} = ${join(`a${i}`)}`)].join('\n')
    const started = Date.now()
    valueOf(`${chain("const a0 = 'x'", a => `${a} + ${a}`)}\nuse(a200)`)
    valueOf(`${chain('const a0 = 1', a => `${a} + ${a}`)}\nuse(a200)`)
    valueOf(`${chain('const a0 = b', a => `${a} ?? ${a}`)}\nuse(a200)`)
    const sql = `${chain('const a0 = escape(b)', a => `\`\${${a}}\${${a}}\``)}\ndb.query(\`SELECT * FROM t WHERE a = \${a200}\`)`
    readSqlStrings(parseFile(sql, 'a.ts')!.program)(sql.split('\n').length)
    // A long query with a value in every line of it
    const long = `db.query(\`SELECT * FROM t WHERE id IN (\${${"a}, ${b.c}, VALUES(${d}, ${".repeat(8000)}e})\`)`
    readSqlStrings(parseFile(long, 'a.ts')!.program)(1)
    expect(Date.now() - started).toBeLessThan(4000)
  }, 15_000)
})
