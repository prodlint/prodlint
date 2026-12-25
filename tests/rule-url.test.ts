import { describe, expect, it } from 'vitest'
import { reportJson, reportSarif } from '../src/reporter.js'
import { rules } from '../src/rules/index.js'
import { ruleUrl } from '../src/utils/rule-url.js'
import { scanFiles } from './helpers.js'

describe("a rule's page", () => {
  it('is on every finding, a project rule\'s and a failed one\'s too', async () => {
    const rule = rules.find(r => r.id === 'eval-injection')!
    const { check } = rule
    rule.check = () => { throw new Error('boom') }
    try {
      const result = await scanFiles({ 'package.json': '{}', 'supabase/migrations/1.sql': 'CREATE TABLE posts (id int);', 'a.ts': 'export const f = (id) => db.query(`DELETE FROM users WHERE id = ${id}`)' })
      const ids = result.findings.map(f => f.ruleId)
      expect(ids).toEqual(expect.arrayContaining(['eval-injection', 'sql-injection', 'supabase-missing-rls']))
      for (const f of JSON.parse(reportJson(result)).findings) expect(f.url).toBe(`https://prodlint.com/rules/${f.ruleId}`)
      // SARIF has it once per rule
      for (const r of JSON.parse(reportSarif(result)).runs[0].tool.driver.rules) expect(r.helpUri).toBe(ruleUrl(r.id))
    } finally {
      rule.check = check
    }
  })
})
