import { describe, it, expect } from 'vitest'
import { scanFiles } from '../helpers.js'

// What a user gets for a query, through the whole scan: tests/utils/sql.test.ts has what the SQL
// takes in, and this has the severity that makes of it, with an ORM in package.json and without.
async function severities(code: string, dependencies: Record<string, string> = {}) {
  const { findings } = await scanFiles({
    'package.json': JSON.stringify({ name: 'app', dependencies }),
    'lib/query.ts': code,
  })
  return findings.filter(f => f.ruleId === 'sql-injection').map(f => f.severity)
}

describe('sql-injection severity in a scan', () => {
  it.each([
    'db.query(`SELECT * FROM t WHERE id = ${row.ID}`)',
    'db.query(`SELECT * FROM t WHERE id = ${params.USER_ID}`)',
    'db.query("SELECT * FROM t WHERE name LIKE \'%" + q + "%\'")',
    "db.query(`SELECT * FROM t WHERE id IN (${ids.join(',')})`)",
    'db.query(`INSERT INTO t VALUES (1, ${name})`)',
    "const p = []; p.push(`a = '${x}'`)\ndb.query(`SELECT * FROM t WHERE ${p.join(' AND ')} LIMIT ${n}`)",
    'const { sort } = req.query\ndb.query(`SELECT * FROM t ORDER BY ${sort}`)',
    "const sort = searchParams.get('sort') ?? 'id'\ndb.query(`SELECT * FROM t ORDER BY ${sort}`)",
  ])('a value is critical, and a warning with an ORM: %s', async (code) => {
    expect(await severities(code)).toEqual(['critical'])
    expect(await severities(code, { 'drizzle-orm': '1.0.0' })).toEqual(['warning'])
  })

  it.each([
    'sequelize.query(`SELECT COUNT(*) AS total FROM sys_user u ${whereSql}`, { replacements })',
    "const where = parts.length > 0 ? `WHERE ${parts.join(' AND ')}` : ''\ndb.query(`SELECT 1 FROM u ${where}`)",
  ])('a piece of SQL is a warning: %s', async (code) => {
    expect(await severities(code)).toEqual(['warning'])
  })

  it.each([
    'db.query(`SELECT * FROM t WHERE id = ${TABLES.x}`)',
    "db.query(`SELECT * FROM t WHERE id IN (${ids.map(() => '?').join(',')})`, ids)",
  ])('a constant or a placeholder is nothing: %s', async (code) => {
    expect(await severities(code)).toEqual([])
  })
})
