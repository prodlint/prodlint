import type { Finding } from '../types.js'

export interface BaselineEntry {
  ruleId: string
  file: string
  line: number
  message: string
}

const FIELDS = { ruleId: 'string', file: 'string', line: 'number', message: 'string' } as const

/** The entries of a --baseline-save file, or null for one that isn't. */
export function readBaseline(text: string): BaselineEntry[] | null {
  try {
    const data: unknown = JSON.parse(text)
    const valid = Array.isArray(data) && data.every(e => e && Object.entries(FIELDS).every(([name, type]) => typeof e[name] === type))
    return valid ? data as BaselineEntry[] : null
  } catch {
    return null
  }
}

/**
 * The findings that the baseline doesn't have. They're matched by rule, file and message, not by
 * line: a comment added at the top of a file used to bring all of its findings back. And each entry
 * covers one finding: a rule that reports a file once, with the number of open routes in it, stayed
 * hidden at its old line however many more were added.
 */
export function newFindings(findings: Finding[], baseline: BaselineEntry[]): Finding[] {
  const key = (f: Finding | BaselineEntry) => JSON.stringify([f.ruleId, f.file, f.message])
  const lines = new Map<string, number[]>()
  for (const entry of baseline) lines.set(key(entry), [...(lines.get(key(entry)) ?? []), entry.line])

  // The ones that haven't moved first, so that of four alike, the one that's listed is the new one
  const known = new Set<Finding>()
  for (const sameLine of [true, false]) {
    for (const f of findings) {
      const left = known.has(f) ? undefined : lines.get(key(f))
      const at = !left?.length ? -1 : sameLine ? left.indexOf(f.line) : 0
      if (at < 0) continue
      left!.splice(at, 1)
      known.add(f)
    }
  }
  return findings.filter(f => !known.has(f))
}
