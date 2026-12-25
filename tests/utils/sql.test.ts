import { describe, it, expect } from 'vitest'
import { parseFile } from '../../src/utils/ast.js'
import { readSqlStrings } from '../../src/utils/sql.js'

/** What the SQL on the last line of the code takes in */
function takes(code: string) {
  return readSqlStrings(parseFile(code, 'query.ts')!.program)(code.split('\n').length)
}

describe('readSqlStrings', () => {
  // Each of these is an injection. None may read as anything else
  it.each([
    ['a value compared', 'db.query(`SELECT * FROM users WHERE id = ${id}`)'],
    ['a value in quotes', "db.query(`SELECT * FROM users WHERE name = '${name}'`)"],
    ['a search', 'db.query("SELECT * FROM posts WHERE title LIKE \'%" + q + "%\'")'],
    ['a value concatenated', 'const sql = "DELETE FROM users WHERE id = " + id'],
    ['the second of two', 'db.query(`SELECT * FROM t WHERE a = ${1} AND b = ${b}`)'],
    ['a value inserted', 'db.query(`INSERT INTO t (a, b) VALUES (1, ${name})`)'],
    ['a value set', 'db.query(`UPDATE users SET role = ${role} WHERE id = 1`)'],
    ['a list of values', "db.query(`SELECT * FROM t WHERE id IN (${ids.join(',')})`)"],
    ['a limit', 'db.query(`SELECT * FROM t LIMIT ${limit}`)'],
    ['a range', 'db.query(`SELECT * FROM t WHERE a BETWEEN 1 AND ${to}`)'],
    ['a value in double quotes, a string in MySQL', 'db.query(`SELECT * FROM t WHERE email = "${email}"`)'],
    ['either side of a ?:', "db.query(`SELECT * FROM t WHERE ${all ? '1 = 1' : `id = ${id}`}`)"],
    ['a property in capitals', 'db.query(`SELECT * FROM t WHERE id = ${row.ID}`)'],
    ['request input as a column', 'db.query(`SELECT * FROM t ORDER BY ${req.query.sort}`)'],
    ['request input under a name', "const sort = searchParams.get('sort') ?? 'id'\ndb.query(`SELECT * FROM t ORDER BY ${sort}`)"],
    ['request input taken apart', 'const { sort } = req.query\ndb.query(`SELECT * FROM t ORDER BY ${sort}`)'],
    ['a body taken apart', 'const { table } = await req.json()\ndb.query(`SELECT * FROM ${table}`)'],
    ['a list that is added to', "const p = ['a = 1']; p.push(`b = '${b}'`)\ndb.query(`SELECT * FROM t WHERE x = ${p.join(' AND ')}`)"],
    ['an object that is changed', "const o = { a: '1' }; o.a = input\ndb.query(`SELECT * FROM t WHERE x = ${o.a}`)"],
    ['a let', "let id = '1'\nif (input) id = input\ndb.query(`SELECT * FROM t WHERE id = ${id}`)"],
    ['a parameter with a default', "const f = (id = '1') =>\ndb.query(`SELECT * FROM t WHERE id = ${id}`)"],
    ['a tag that only joins the text', 'db.query(dedent`SELECT * FROM t WHERE id = ${id}`)'],
  ])('takes in a value: %s', (_, code) => {
    expect(takes(code)).toBe('value')
  })

  it.each([
    ['a table', 'db.query(`SELECT * FROM ${table} WHERE id = ?`, [id])'],
    ['a quoted table', 'db.query(`DELETE FROM "${table}" WHERE id = $1`, [id])'],
    ['a column', 'db.query(`SELECT ${column} FROM t`)'],
    ['conditions', "db.query(`SELECT * FROM t WHERE ${where.join(' AND ')}`, params)"],
    ['assignments', "db.query(`UPDATE t SET ${sets.join(', ')} WHERE id = ?`, params)"],
  ])('takes in a name or a piece of SQL: %s', (_, code) => {
    expect(takes(code)).toBe('name')
  })

  it.each([
    ['a + inside the SQL', "db.query('UPDATE posts SET views = views + 1 WHERE id = ?', [id])"],
    ['a regex', "const rules = [['DROP POLICY', /\\bDROP\\s+POLICY\\b/i]]"],
    ['a sentence', 'log(`no \\`ALTER ROLE ${role}\\` in any migration`)'],
    ['a test helper', 'http.expectDELETE(URL + id)'],
    ['a constant', "const COLUMNS = ['id', 'name']\ndb.query(`SELECT ${COLUMNS.join(', ')} FROM t`)"],
    ['a constant from another file', "import { FIELDS } from './fields'\ndb.query(`SELECT ${FIELDS} FROM t`)"],
    ['placeholders', "const placeholders = ids.map(() => '?').join(',')\ndb.query(`SELECT * FROM t WHERE id IN (${placeholders})`, ids)"],
    ['numbered placeholders', "db.query(`SELECT * FROM t WHERE id IN (${ids.map((_, i) => `$${i + 1}`).join(',')})`, ids)"],
    ['named placeholders', "db.query(`INSERT INTO t (a) VALUES (${cols.map(c => '@' + c).join(', ')})`)"],
    ['a number', 'db.query(`SELECT * FROM t LIMIT ${Math.min(Number(limit), 100)}`)'],
    ['an escaped value', 'db.query(`SELECT * FROM t WHERE id = ${mysql.escape(id)}`)'],
    ['a quoted name', 'db.query(`SELECT * FROM ${quoteIdent(table)}`)'],
    ['doubled quotes', "const escaped = path.replace(/'/g, \"''\")\ndb.query(`VACUUM INTO '${escaped}'`)"],
    ["postgres.js's transaction tag", "await tx`SELECT set_config('claims', ${claims}, true)`"],
  ])('takes in nothing: %s', (_, code) => {
    expect(takes(code)).toBe('nothing')
  })
})
