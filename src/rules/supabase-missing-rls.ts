import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { isTestFile } from '../utils/patterns.js'

// A table's name as SQL writes it, any part of it quoted or not: users, "User", public."User"
const TABLE_NAME = String.raw`(?:(?:"([^"\n]+)"|(\w+))\s*\.\s*)?(?:"([^"\n]+)"|(\w+))`
// A temporary table is gone with the session, and the API never serves it
const CREATE_TABLE = new RegExp(String.raw`\bCREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?${TABLE_NAME}(?!\w|\s*[.%])`, 'gi')
const ENABLE_RLS = new RegExp(String.raw`\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?${TABLE_NAME}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY`, 'gi')
// Enabled for a table whose name is worked out as it runs: format('ALTER TABLE %I ENABLE …', t)
const ENABLE_RLS_DYNAMIC = /(?:%[IsL]|\|\|\s*')\s*ENABLE\s+ROW\s+LEVEL\s+SECURITY/i
// What only a Supabase project's SQL has: its auth helpers and the roles its API runs as
const SUPABASE_SQL = /\bauth\s*\.\s*(?:uid|jwt|role|users)\b|\bstorage\s*\.\s*(?:objects|buckets)\b|\bTO\s+(?:anon|authenticated|service_role)\b/i

/** A table's schema and name out of a TABLE_NAME match */
function tableOf(match: RegExpMatchArray): { schema: string; name: string } {
  return { schema: (match[1] ?? match[2] ?? 'public').toLowerCase(), name: match[3] ?? match[4] }
}

/** The SQL with its comments blanked out, line breaks and offsets kept */
function withoutComments(sql: string): string {
  let out = ''
  let i = 0
  while (i < sql.length) {
    // A string, whole: '/*' in array['image/*'] starts no comment
    if (sql[i] === "'") {
      const end = sql.indexOf("'", i + 1)
      if (end !== -1) {
        out += sql.slice(i, end + 1)
        i = end + 1
        continue
      }
    }
    const close = sql.startsWith('--', i) ? '\n' : sql.startsWith('/*', i) ? '*/' : null
    if (!close) {
      out += sql[i++]
      continue
    }
    const at = sql.indexOf(close, i + 2)
    const end = at === -1 ? sql.length : close === '\n' ? at : at + 2
    out += sql.slice(i, end).replace(/[^\n]/g, ' ')
    i = end
  }
  return out
}

/** Only migration and schema files create the tables an app ships */
function isMigrationFile(file: FileContext): boolean {
  return file.ext === 'sql' && !isTestFile(file.relativePath) &&
    /migration|supabase|schema/i.test(file.relativePath)
}

/**
 * The project a SQL file belongs to, so that separate projects in one repo (a monorepo's
 * apps or examples) don't vouch for each other's tables: the path before the file's
 * nearest `supabase/` directory, else before its nearest `migrations/`, else its directory.
 */
function sqlProject(relativePath: string): string {
  const dirs = relativePath.split('/').slice(0, -1)
  const supabase = dirs.map(d => d.toLowerCase() === 'supabase').lastIndexOf(true)
  const migrations = dirs.map(d => /^migrations?$/i.test(d)).lastIndexOf(true)
  const end = supabase !== -1 ? supabase : migrations !== -1 ? migrations : dirs.length
  return dirs.slice(0, end).join('/')
}

/**
 * Whether these tables are behind Supabase's API. Without RLS a table is public there, and only
 * there: an app that reaches Postgres through its own server, as with Drizzle, doesn't need it.
 * A project with no package.json may be Supabase's with nothing else in it to say so
 */
function usesSupabase(sqlFiles: FileContext[], project: ProjectContext): boolean {
  if (!project.packageJson) return true
  return [...project.declaredDependencies].some(dep => dep === 'supabase' || dep.startsWith('@supabase/')) ||
    sqlFiles.some(file => /(?:^|\/)supabase\//i.test(file.relativePath) || SUPABASE_SQL.test(file.content))
}

export const supabaseMissingRlsRule: Rule = {
  id: 'supabase-missing-rls',
  name: 'Missing Row-Level Security',
  description: 'Detects SQL migrations that create tables without enabling Row-Level Security — all data is publicly accessible',
  category: 'security',
  severity: 'critical',
  fileExtensions: ['sql'],

  check(): Finding[] {
    // Project-level: RLS is often enabled in a later migration than the one creating the table
    return []
  },

  checkProject(files: FileContext[], project: ProjectContext): Finding[] {
    const findings: Finding[] = []
    const sqlFiles = files.filter(file => file.ext === 'sql' && !isTestFile(file.relativePath))
      .map(file => ({ file, sql: withoutComments(file.content), project: sqlProject(file.relativePath) }))
    if (!usesSupabase(sqlFiles.map(({ file }) => file), project)) return findings

    // Tables with RLS enabled in any SQL file, per project: "<project>::<table>"
    const rlsTables = new Set<string>()
    const dynamic = new Set<string>()
    for (const { sql, project } of sqlFiles) {
      for (const match of sql.matchAll(ENABLE_RLS)) {
        const { schema, name } = tableOf(match)
        if (schema === 'public') rlsTables.add(`${project}::${name.toLowerCase()}`)
      }
      if (ENABLE_RLS_DYNAMIC.test(sql)) dynamic.add(project)
    }

    for (const { file, sql, project } of sqlFiles) {
      if (!isMigrationFile(file)) continue

      for (const match of sql.matchAll(CREATE_TABLE)) {
        const { schema, name } = tableOf(match)
        // The API serves the public schema. Another one is out of its reach until it's added
        if (schema !== 'public') continue
        // Skip internal/system tables
        if (name.startsWith('_') || name === 'schema_migrations') continue
        if (rlsTables.has(`${project}::${name.toLowerCase()}`)) continue

        const quoted = /^[a-z_][a-z\d_]*$/.test(name) ? name : `"${name}"`
        findings.push({
          ruleId: 'supabase-missing-rls',
          file: file.relativePath,
          line: sql.slice(0, match.index).split('\n').length,
          column: 1,
          message: `Table "${name}" created without ENABLE ROW LEVEL SECURITY — all rows are publicly accessible via the Supabase API`,
          // A loop that enables it for a list of tables may cover this one
          severity: dynamic.has(project) ? 'warning' : 'critical',
          category: 'security',
          fix: `Add: ALTER TABLE ${quoted} ENABLE ROW LEVEL SECURITY; and create appropriate policies`,
        })
      }
    }

    return findings
  },
}
