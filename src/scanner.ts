import { walkFiles, readFileContext, buildProjectContext } from './utils/file-walker.js'
import { isLineSuppressed } from './utils/patterns.js'
import { getVersion } from './utils/version.js'
import { calculateScores, summarizeFindings } from './scorer.js'
import { rules } from './rules/index.js'
import type { Finding, FileContext, Rule, ScanOptions, ScanResult } from './types.js'
import { resolve } from 'node:path'

/**
 * What's reported when a rule fails on a file. The other rules and files still count, and a file
 * nobody could check doesn't pass for a clean one
 */
function couldNotRead(rule: Rule, file: string, what = 'file'): Finding {
  return {
    ruleId: rule.id,
    file,
    line: 1,
    column: 1,
    message: `This check couldn't read the ${what}, so nothing it would report here is shown`,
    severity: 'warning',
    category: rule.category,
    fix: 'Usually one very long or deeply nested expression. Split it up, or move generated code out of the scan with --ignore',
  }
}

export async function scan(options: ScanOptions): Promise<ScanResult> {
  const start = performance.now()
  const root = resolve(options.path)

  const filePaths = await walkFiles(root, options.ignore)

  const findings: Finding[] = []
  const allFiles: FileContext[] = []

  // Every file is read before the project's context is built: the scanned packages a
  // package's files import are part of what that package is judged by
  for (const relativePath of filePaths) {
    const file = await readFileContext(root, relativePath)
    if (file) allFiles.push(file)
  }
  const project = await buildProjectContext(root, filePaths, allFiles)

  // Phase 1: Per-file rules
  for (const file of allFiles) {
    for (const rule of rules) {
      if (
        rule.fileExtensions.length > 0 &&
        !rule.fileExtensions.includes(file.ext)
      ) {
        continue
      }

      let ruleFindings: Finding[]
      try {
        ruleFindings = rule.check(file, project)
      } catch {
        ruleFindings = [couldNotRead(rule, file.relativePath)]
      }

      for (const finding of ruleFindings) {
        if (!isLineSuppressed(file.lines, finding.line - 1, finding.ruleId)) {
          findings.push(finding)
        }
      }
    }
  }

  // Phase 2: Project-level rules (cross-file analysis)
  const filesByPath = new Map(allFiles.map(file => [file.relativePath, file]))
  for (const rule of rules) {
    if (rule.checkProject) {
      let ruleFindings: Finding[]
      try {
        ruleFindings = rule.checkProject(allFiles, project)
      } catch {
        ruleFindings = [couldNotRead(rule, 'package.json', 'project')]
      }
      for (const finding of ruleFindings) {
        // A finding in a scanned file honors that file's prodlint-disable comments too
        const file = filesByPath.get(finding.file)
        if (!file || !isLineSuppressed(file.lines, finding.line - 1, finding.ruleId)) {
          findings.push(finding)
        }
      }
    }
  }

  const { overallScore, categoryScores } = calculateScores(findings)
  const summary = summarizeFindings(findings)

  return {
    version: getVersion(),
    scannedPath: options.path,
    filesScanned: filePaths.length,
    scanDurationMs: Math.round(performance.now() - start),
    findings,
    overallScore,
    categoryScores,
    summary,
  }
}
