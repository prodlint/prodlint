import { walkFiles, readFileContext, buildProjectContext } from './utils/file-walker.js'
import { isLineSuppressed } from './utils/patterns.js'
import { ruleUrl } from './utils/rule-url.js'
import { getVersion } from './utils/version.js'
import { limitEach, withLimit } from './utils/work.js'
import { calculateScores, summarizeFindings } from './scorer.js'
import { rules } from './rules/index.js'
import type { Finding, FileContext, Rule, ScanOptions, ScanResult } from './types.js'
import { resolve } from 'node:path'

// For one rule on one file, some seconds. Of 28,000 files of public packages none took over 4 million
const MAX_STEPS = 10_000_000

/** How the message starts of a finding that says a check couldn't run */
export const COULD_NOT_READ = "This check couldn't read the"

/**
 * What's reported when a rule fails on a file, or takes too long. The other rules and files still
 * count. A security check that couldn't run fails the build, as the whole scan did before it could go
 * on: a file written to stop one would hide what it finds there
 */
function couldNotRead(rule: Rule, file: string, what = 'file'): Finding {
  return {
    ruleId: rule.id,
    file,
    line: 1,
    column: 1,
    message: `${COULD_NOT_READ} ${what}, so nothing it would report here is shown`,
    severity: rule.category === 'security' ? 'critical' : 'warning',
    category: rule.category,
    fix: 'Generated code, or one very long expression, belongs outside the scan: --ignore. If the file is an ordinary one, please report it as a bug in prodlint',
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

  const limit = limitEach(MAX_STEPS, allFiles)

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
        ruleFindings = withLimit(limit(), () => rule.check(file, project))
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
        ruleFindings = withLimit(MAX_STEPS * 10, () => rule.checkProject!(allFiles, project))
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

  for (const finding of findings) finding.url = ruleUrl(finding.ruleId)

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
