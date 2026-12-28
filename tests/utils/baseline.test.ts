import { describe, it, expect } from 'vitest'
import { newFindings, readBaseline } from '../../src/utils/baseline.js'
import type { Finding } from '../../src/types.js'

const finding = (line: number, message = 'Empty catch block', ruleId = 'shallow-catch', file = 'src/a.ts'): Finding =>
  ({ ruleId, file, line, column: 1, message, severity: 'warning', category: 'reliability' })

describe('newFindings', () => {
  // Two lines of comment at the top of a file used to bring all of its findings back
  it('knows a finding that moved', () => {
    expect(newFindings([finding(12), finding(32)], [finding(10), finding(30)])).toEqual([])
  })

  it('counts: one more of the same is new, and it is the one that was not there', () => {
    expect(newFindings([finding(10), finding(20), finding(30)], [finding(10), finding(30)]).map(f => f.line)).toEqual([20])
    expect(newFindings([finding(1), finding(2)], [])).toHaveLength(2)
  })

  // A rule that reports a file once stayed hidden at its old line, however many open routes were added
  it('shows a file-wide finding again when what it says has changed', () => {
    const open = (more: number) => finding(3, `GET has no check, nor do ${more} others in this file`, 'auth-checks')
    expect(newFindings([open(2)], [open(2)])).toEqual([])
    expect(newFindings([open(4)], [open(2)])).toHaveLength(1)
  })

  it('keeps files and rules apart', () => {
    expect(newFindings([finding(1, 'm', 'secrets')], [finding(1, 'm')])).toHaveLength(1)
    expect(newFindings([finding(1, 'm', 'secrets', 'b.ts')], [finding(1, 'm', 'secrets')])).toHaveLength(1)
  })
})

describe('readBaseline', () => {
  it('reads what --baseline-save writes, and nothing else', () => {
    const entry = { ruleId: 'secrets', file: 'a.ts', line: 1, message: 'm' }
    expect(readBaseline(JSON.stringify([entry]))).toEqual([entry])
    expect(readBaseline('[]')).toEqual([])
    for (const broken of ['', '{}', 'null', '[null]', '[{}]', '{"findings":[]}', JSON.stringify([{ ...entry, line: '1' }])]) expect(readBaseline(broken), broken).toBeNull()
  })
})
