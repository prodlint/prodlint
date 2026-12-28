import { describe, it, expect } from 'vitest'
import { reportSummary, reportSarif, reportJson, reportPretty } from '../src/reporter.js'
import type { ScanResult, Finding } from '../src/types.js'

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    ruleId: 'test-rule',
    file: 'src/test.ts',
    line: 10,
    column: 1,
    message: 'Test finding',
    severity: 'warning',
    category: 'security',
    ...overrides,
  }
}

function makeResult(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    version: '0.12.0',
    scannedPath: '.',
    filesScanned: 5,
    scanDurationMs: 42,
    findings: [],
    overallScore: 100,
    categoryScores: [
      { category: 'security', score: 100, findingCount: 0 },
      { category: 'reliability', score: 100, findingCount: 0 },
      { category: 'performance', score: 100, findingCount: 0 },
      { category: 'ai-quality', score: 100, findingCount: 0 },
    ],
    summary: { critical: 0, warning: 0, info: 0 },
    ...overrides,
  }
}

describe('reportSummary', () => {
  it('outputs PASS when no findings', () => {
    const output = reportSummary(makeResult())
    expect(output).toContain('PASS')
    expect(output).toContain('no issues')
    expect(output).toContain('100/100')
  })

  it('outputs FAIL when critical findings exist', () => {
    const result = makeResult({
      findings: [
        makeFinding({ severity: 'critical', ruleId: 'secrets', message: 'Hardcoded secret' }),
      ],
      overallScore: 42,
      summary: { critical: 1, warning: 0, info: 0 },
    })
    const output = reportSummary(result)
    expect(output).toContain('FAIL')
    expect(output).toContain('1 critical')
    expect(output).toContain('42/100')
    expect(output).toContain('Hardcoded secret')
  })

  it('shows top 3 findings only', () => {
    const findings = [
      makeFinding({ severity: 'critical', ruleId: 'r1', message: 'First' }),
      makeFinding({ severity: 'critical', ruleId: 'r2', message: 'Second' }),
      makeFinding({ severity: 'critical', ruleId: 'r3', message: 'Third' }),
      makeFinding({ severity: 'critical', ruleId: 'r4', message: 'Fourth should be hidden' }),
    ]
    const result = makeResult({
      findings,
      summary: { critical: 4, warning: 0, info: 0 },
    })
    const output = reportSummary(result)
    expect(output).toContain('First')
    expect(output).toContain('Second')
    expect(output).toContain('Third')
    expect(output).not.toContain('Fourth should be hidden')
  })

  it('includes warnings and criticals, skips info', () => {
    const findings = [
      makeFinding({ severity: 'critical', message: 'Critical one' }),
      makeFinding({ severity: 'warning', message: 'Warning one' }),
      makeFinding({ severity: 'info', message: 'Info should not show' }),
    ]
    const result = makeResult({
      findings,
      summary: { critical: 1, warning: 1, info: 1 },
    })
    const output = reportSummary(result)
    expect(output).toContain('Critical one')
    expect(output).toContain('Warning one')
    expect(output).not.toContain('Info should not show')
  })

  // Findings come in file order. Three warnings in the first file used to fill the list and
  // leave every critical finding out of a summary that said FAIL.
  it('lists critical findings before warnings', () => {
    const findings = [
      makeFinding({ severity: 'warning', file: 'a.ts', message: 'Warning A' }),
      makeFinding({ severity: 'warning', file: 'a.ts', message: 'Warning B' }),
      makeFinding({ severity: 'warning', file: 'a.ts', message: 'Warning C' }),
      makeFinding({ severity: 'critical', file: 'z.ts', message: 'Critical first' }),
      makeFinding({ severity: 'critical', file: 'z.ts', message: 'Critical second' }),
    ]
    const output = reportSummary(makeResult({ findings, summary: { critical: 2, warning: 3, info: 0 } }))
    const order = ['Critical first', 'Critical second', 'Warning A'].map(m => output.indexOf(m))
    expect(order.every(i => i >= 0)).toBe(true)
    expect(order).toEqual([...order].sort((a, b) => a - b))
    expect(output).not.toContain('Warning B')
  })

  it('counts in the singular and the plural', () => {
    const one = reportSummary(makeResult({ findings: [makeFinding()], summary: { critical: 0, warning: 1, info: 0 } }))
    expect(one).toContain('1 warning ')
    const two = reportSummary(makeResult({ findings: [makeFinding(), makeFinding()], summary: { critical: 0, warning: 2, info: 0 } }))
    expect(two).toContain('2 warnings')
  })

  it('says when findings were filtered out', () => {
    const output = reportSummary(makeResult({ overallScore: 80 }), { hidden: 4 })
    expect(output).toContain('4 not shown')
    expect(output).not.toContain('no issues')
  })
})

describe('reportPretty', () => {
  it('counts in the singular and the plural', () => {
    const output = reportPretty(makeResult({
      filesScanned: 1,
      findings: [makeFinding()],
      summary: { critical: 0, warning: 1, info: 0 },
      categoryScores: [
        { category: 'security', score: 98, findingCount: 1 },
        { category: 'reliability', score: 100, findingCount: 0 },
        { category: 'performance', score: 96, findingCount: 2 },
        { category: 'ai-quality', score: 100, findingCount: 0 },
      ],
    }))
    expect(output).toContain('Scanned 1 file ')
    expect(output).toContain('1 warning')
    expect(output).not.toContain('1 warnings')
    expect(output).toContain('(1 issue)')
    expect(output).toContain('(2 issues)')
    expect(output).toContain('(0 issues)')
  })

  it("doesn't call a filtered scan clean", () => {
    // --profile startup on a project with only warnings: nothing to list, scores below 100
    const filtered = reportPretty(makeResult({ overallScore: 91 }), { hidden: 12 })
    expect(filtered).not.toContain('No issues found')
    expect(filtered).toContain('12 findings not shown')

    expect(reportPretty(makeResult())).toContain('No issues found!')
  })
})

// File names and import names come from the scanned repo. GitHub Actions runs a line that starts
// with ::error or ::add-mask as a command.
describe('text from the scanned repo', () => {
  const finding = makeFinding({
    severity: 'critical',
    file: '::error::a\n::warning::b.ts',
    message: 'Package "y\n::error file=app.js::forged\u001b[2J" is imported',
    fix: 'npm install y\n::stop-commands::x',
  })
  const result = makeResult({ findings: [finding], summary: { critical: 1, warning: 0, info: 0 } })

  it.each([['pretty', reportPretty], ['summary', reportSummary]])('stays on its line in the %s report', (_, report) => {
    const output = report(result)
    expect(output).toContain('Package "y\\n::error file=app.js::forged\\u001b[2J" is imported')
    expect(output).not.toContain('\u001b[2J')
    expect(output.split('\n').filter(line => line.replace(/\u001b\[\d+m/g, '').trimStart().startsWith('::'))).toEqual([])
  })

  it('is kept as it is in JSON, which escapes it', () => {
    expect(JSON.parse(reportJson(result)).findings[0].file).toBe(finding.file)
  })
})

describe('reportSarif', () => {
  it('produces valid SARIF 2.1.0 structure', () => {
    const result = makeResult()
    const output = reportSarif(result)
    const sarif = JSON.parse(output)

    expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json')
    expect(sarif.version).toBe('2.1.0')
    expect(sarif.runs).toHaveLength(1)
    expect(sarif.runs[0].tool.driver.name).toBe('prodlint')
    expect(sarif.runs[0].results).toEqual([])
  })

  it('maps findings to SARIF results', () => {
    const findings = [
      makeFinding({
        ruleId: 'secrets',
        file: 'src/config.ts',
        line: 5,
        column: 3,
        message: 'Hardcoded API key',
        severity: 'critical',
        fix: 'Move to environment variable',
      }),
    ]
    const result = makeResult({ findings, summary: { critical: 1, warning: 0, info: 0 } })
    const sarif = JSON.parse(reportSarif(result))

    const sarifResult = sarif.runs[0].results[0]
    expect(sarifResult.ruleId).toBe('secrets')
    expect(sarifResult.level).toBe('error')
    expect(sarifResult.message.text).toBe('Hardcoded API key')
    expect(sarifResult.locations[0].physicalLocation.artifactLocation.uri).toBe('src/config.ts')
    expect(sarifResult.locations[0].physicalLocation.region.startLine).toBe(5)
    expect(sarifResult.locations[0].physicalLocation.region.startColumn).toBe(3)
  })

  // SARIF 2.1.0 requires every fix to carry artifactChanges (at least one); prodlint's fixes
  // are prose hints, not edits, so they go in the result's property bag instead
  it('emits no fixes without artifactChanges, and keeps the fix hint', () => {
    const findings = [makeFinding({ fix: 'Move to environment variable' })]
    const sarif = JSON.parse(reportSarif(makeResult({ findings })))

    const sarifResult = sarif.runs[0].results[0]
    for (const fix of sarifResult.fixes ?? []) {
      expect(fix.artifactChanges?.length).toBeGreaterThan(0)
    }
    expect(sarifResult.properties.fix).toBe('Move to environment variable')
  })

  it('maps severity levels correctly', () => {
    const findings = [
      makeFinding({ severity: 'critical', ruleId: 'a' }),
      makeFinding({ severity: 'warning', ruleId: 'b' }),
      makeFinding({ severity: 'info', ruleId: 'c' }),
    ]
    const result = makeResult({ findings })
    const sarif = JSON.parse(reportSarif(result))

    expect(sarif.runs[0].results[0].level).toBe('error')
    expect(sarif.runs[0].results[1].level).toBe('warning')
    expect(sarif.runs[0].results[2].level).toBe('note')
  })

  it('includes rule definitions for used rules', () => {
    const findings = [
      makeFinding({ ruleId: 'secrets' }),
      makeFinding({ ruleId: 'auth-checks' }),
    ]
    const result = makeResult({ findings })
    const sarif = JSON.parse(reportSarif(result))

    const ruleIds = sarif.runs[0].tool.driver.rules.map((r: { id: string }) => r.id)
    expect(ruleIds).toContain('secrets')
    expect(ruleIds).toContain('auth-checks')
    expect(sarif.runs[0].tool.driver.rules[0].helpUri).toContain('prodlint.com/rules/')
  })

  it('omits fixes field when finding has no fix', () => {
    const findings = [makeFinding({ fix: undefined })]
    const result = makeResult({ findings })
    const sarif = JSON.parse(reportSarif(result))

    expect(sarif.runs[0].results[0].fixes).toBeUndefined()
    expect(sarif.runs[0].results[0].properties).toBeUndefined()
  })

  it('normalizes backslashes in file paths', () => {
    const findings = [makeFinding({ file: 'src\\lib\\config.ts' })]
    const result = makeResult({ findings })
    const sarif = JSON.parse(reportSarif(result))

    expect(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri)
      .toBe('src/lib/config.ts')
  })
})

describe('a scan with nothing in it, or with something critical', () => {
  // A folder of Python with a key in it got 100/100, "No issues found!" and a green badge
  it("gives no score to a folder without JavaScript or TypeScript", () => {
    const empty = makeResult({ filesScanned: 0 })
    for (const report of [reportPretty(empty), reportSummary(empty)]) {
      expect(report).toContain('nothing to score')
      expect(report).not.toMatch(/100|PASS|No issues found|badge/)
    }
  })

  it('still shows findings where no source file was read', () => {
    const onlyConfig = makeResult({ filesScanned: 0, findings: [makeFinding({ severity: 'critical' })], summary: { critical: 1, warning: 0, info: 0 } })
    expect(reportPretty(onlyConfig)).toContain('Test finding')
    expect(reportSummary(onlyConfig)).toContain('FAIL')
  })

  it("doesn't offer a badge for a project with criticals", () => {
    expect(reportPretty(makeResult())).toContain('img.shields.io')
    const critical = makeResult({ overallScore: 90, findings: [makeFinding({ severity: 'critical' })], summary: { critical: 1, warning: 0, info: 0 } })
    expect(reportPretty(critical)).not.toContain('img.shields.io')
  })
})
