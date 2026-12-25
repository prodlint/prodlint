import type { Rule, Finding, FileContext, ProjectContext, TsconfigScope } from '../types.js'
import { isCommentLine, NODE_BUILTINS, isTestFile, isScriptFile } from '../utils/patterns.js'
import { getImportSources } from '../utils/ast.js'
import { tsconfigOf, isBaseUrlImport } from '../utils/tsconfig.js'

// Packages that are commonly available without being in package.json
const IMPLICIT_PACKAGES = new Set([
  'react', 'react-dom', 'react/jsx-runtime', 'react/jsx-dev-runtime',
  'next', 'next/server', 'next/image', 'next/link', 'next/font',
  'next/navigation', 'next/headers', 'next/dynamic', 'next/script',
  'next/router', 'next/head', 'next/app', 'next/document',
])

// What npm takes as a package's name: lowercase in a scope, where @utils/filePath can only be an
// alias. Without one, old packages like JSONStream have capitals
const PACKAGE_NAME = /^(?:@[a-z\d][a-z\d._-]*\/[a-z\d._-]+|[A-Za-z\d][\w.-]*)$/

// Packages DefinitelyTyped has types for that have no code of that name, or that the host provides
const TYPES_ONLY = new Set(['aws-lambda', 'estree', 'geojson', 'hast', 'json-schema', 'mdast', 'nlcst', 'unist', 'vscode', 'xast'])

const NONE = new Set<string>()

// Packages that Next.js resolves itself, installed or not
const NEXT_PROVIDES = new Set(['server-only', 'client-only'])
// Nuxt's own dependencies, which it installs for an app and says to import from
const NUXT_PROVIDES = new Set([
  'vue', 'vue-router', 'h3', 'nitropack', 'nitro', 'ofetch', 'ufo', 'defu', 'destr', 'ohash', 'hookable', 'consola', 'pathe', 'scule',
  'unhead', '@unhead/vue', 'unstorage', 'cookie-es', 'klona', 'radix3', '@nuxt/kit', '@nuxt/schema', '@vue/runtime-core', '@vue/reactivity', '@vue/shared',
])

// Line-level patterns to capture import sources
const LINE_IMPORT_PATTERNS = [
  /from\s+['"]([^'"./][^'"]*)['"]/,
  /require\s*\(\s*['"]([^'"./][^'"]*)['"]\s*\)/,
  /import\s*\(\s*['"]([^'"./][^'"]*)['"]\s*\)/,
]

function getPackageName(importPath: string): string {
  if (importPath.startsWith('@')) {
    const parts = importPath.split('/')
    return parts.slice(0, 2).join('/')
  }
  return importPath.split('/')[0]
}

function isNodeBuiltin(name: string): boolean {
  if (name.startsWith('node:')) return true
  return NODE_BUILTINS.has(name)
}

function isPathAlias(importPath: string, tsconfigPaths: Set<string>): boolean {
  // Common convention aliases
  if (importPath.startsWith('@/') || importPath === '@') return true
  if (importPath.startsWith('~/') || importPath.startsWith('#/')) return true

  // Check against tsconfig.json paths
  for (const prefix of tsconfigPaths) {
    if (importPath === prefix || importPath.startsWith(prefix + '/')) return true
  }

  return false
}

/**
 * An import that names no npm package, so it can't be one that's missing: #db (the "imports" of
 * package.json), bun:sqlite, cloudflare:workers, virtual:pwa and other schemes, SvelteKit's $lib,
 * a template's {{name}}, and an alias npm wouldn't take as a name (@/x, ~x, @ui, @utils/filePath)
 */
function isNoPackage(pkgName: string): boolean {
  return !PACKAGE_NAME.test(pkgName)
}

/** @types/aws-lambda for aws-lambda, @types/babel__core for @babel/core */
function typesPackage(pkgName: string): string {
  return `@types/${pkgName.replace(/^@/, '').replace('/', '__')}`
}

/**
 * An import the file's own tsconfig.json resolves inside the project: by its `paths`, or
 * under its `baseUrl`, where `src/settings` is src/settings.ts and `main` is main.ts
 */
function isOwnModule(importPath: string, tsconfig: TsconfigScope | undefined): boolean {
  if (!tsconfig) return false
  return isPathAlias(importPath, tsconfig.paths) || isBaseUrlImport(importPath, tsconfig)
}

export const hallucinatedImportsRule: Rule = {
  id: 'hallucinated-imports',
  name: 'Hallucinated Imports',
  description: 'Detects imports of packages not declared in package.json and not Node.js built-ins',
  category: 'reliability',
  severity: 'critical',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'],

  check(file: FileContext, project: ProjectContext): Finding[] {
    if (!project.packageJson) return []

    const findings: Finding[] = []
    const seen = new Set<string>()
    const isNonProd = isTestFile(file.relativePath) || isScriptFile(file.relativePath)
    const tsconfig = tsconfigOf(project, file.relativePath)

    // Whether the project shows where an import comes from, declared in a package.json or not
    const isKnown = (importPath: string, pkgName: string): boolean =>
      isNoPackage(pkgName) ||
      isPathAlias(importPath, project.tsconfigPaths) ||
      isPathAlias(importPath, project.bundlerAliases ?? NONE) ||
      isOwnModule(importPath, tsconfig) ||
      isNodeBuiltin(pkgName) || pkgName === 'bun' ||
      IMPLICIT_PACKAGES.has(importPath) || IMPLICIT_PACKAGES.has(pkgName) ||
      project.declaredDependencies.has(pkgName) ||
      (NEXT_PROVIDES.has(pkgName) && project.declaredDependencies.has('next')) ||
      (NUXT_PROVIDES.has(pkgName) && project.declaredDependencies.has('nuxt')) ||
      // A package can import itself by name, through its own "exports"
      project.packageJson?.name === pkgName

    // AST-first path: precise import extraction (no template literal false positives)
    if (file.ast) {
      try {
        const imports = getImportSources(file.ast)
        // What's imported when the file runs. Its types may be imported first, and say less
        const run = new Set(imports.filter(i => !i.typeOnly).map(i => getPackageName(i.source)))
        for (const { source: importPath, line, typeOnly } of imports) {
          // Skip relative imports
          if (importPath.startsWith('.') || importPath.startsWith('/')) continue

          const pkgName = getPackageName(importPath)

          if (seen.has(pkgName) || (typeOnly && run.has(pkgName))) continue
          if (isKnown(importPath, pkgName)) {
            seen.add(pkgName)
            continue
          }

          // Its types are declared, so the package exists. Types are all `import type` takes, and
          // some packages (estree, aws-lambda) are nothing else
          const hasTypes = project.declaredDependencies.has(typesPackage(pkgName))
          if (hasTypes && (typeOnly || TYPES_ONLY.has(pkgName))) continue
          seen.add(pkgName)

          findings.push({
            ruleId: 'hallucinated-imports',
            file: file.relativePath,
            line,
            column: 1,
            message: `Package "${pkgName}" is imported but not in package.json`,
            // A missing type is the type checker's to report: nothing is imported when it runs
            severity: isNonProd || typeOnly || hasTypes || TYPES_ONLY.has(pkgName) ? 'warning' : 'critical',
            category: 'reliability',
            fix: 'Verify the package exists on npm. The AI may have invented this package name.',
          })
        }
        return findings
      } catch {
        // AST extraction failed, fall through to regex
      }
    }

    // Regex fallback when AST unavailable
    for (let i = 0; i < file.lines.length; i++) {
      // Skip comments
      if (isCommentLine(file.lines, i, file.commentMap)) continue

      const line = file.lines[i]

      for (const pattern of LINE_IMPORT_PATTERNS) {
        const match = pattern.exec(line)
        if (!match) continue

        const importPath = match[1]
        const pkgName = getPackageName(importPath)

        if (seen.has(pkgName)) continue
        seen.add(pkgName)

        if (isKnown(importPath, pkgName)) continue

        findings.push({
          ruleId: 'hallucinated-imports',
          file: file.relativePath,
          line: i + 1,
          column: match.index + 1,
          message: `Package "${pkgName}" is imported but not in package.json`,
          severity: isNonProd ? 'warning' : 'critical',
          category: 'reliability',
          fix: 'Verify the package exists on npm. The AI may have invented this package name.',
        })
      }
    }

    return findings
  },
}
