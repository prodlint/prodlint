import type { Servers } from './utils/server-routes.js'
export type Severity = 'critical' | 'warning' | 'info'

export type Category = 'security' | 'reliability' | 'performance' | 'ai-quality'

export interface Finding {
  ruleId: string
  file: string
  line: number
  column: number
  message: string
  severity: Severity
  category: Category
  fix?: string
  /** The rule's page, with an example and the fix. scan() sets it on every finding */
  url?: string
}

export interface FileContext {
  absolutePath: string
  relativePath: string
  content: string
  lines: string[]
  ext: string
  commentMap: boolean[]
  ast?: import('@babel/parser').ParseResult<import('@babel/types').File> | null
}

/** What the files of one package are judged by */
export interface PackageScope {
  /** Frameworks its package.json declares, with those of the packages above it, its workspace and the scanned packages it depends on */
  frameworks: Set<string>
  /** A rate-limiting package among those, or a rate limit in the root middleware */
  hasRateLimiting: boolean
}

export interface ProjectContext {
  root: string
  packageJson: Record<string, unknown> | null
  /** Every dependency and package name a package.json in the scanned tree declares */
  declaredDependencies: Set<string>
  tsconfigPaths: Set<string>
  /**
   * Each folder of the scanned tree that has a tsconfig.json ('' for the root, 'apps/web'),
   * or a jsconfig.json and no tsconfig.json, with what its files' imports are judged by.
   * A file's config is the nearest one above it. `tsconfigPaths` is the root
   * config's `paths`, which apply to every file
   */
  tsconfigs?: Map<string, TsconfigScope>
  /** The import prefixes a bundler's config gives a folder: resolve.alias of Vite or webpack */
  bundlerAliases?: Set<string>
  /** A package.json declares a server framework: Express, Hono, Fastify, Koa… */
  servesRoutes?: boolean
  /** What the project's files export, and what they put in front of each other's routers */
  servers?: Servers
  hasAuthMiddleware: boolean
  /** The auth middleware's `config.matcher` keeps it off /api, so it doesn't cover API routes */
  authMiddlewareExcludesApi?: boolean
  /** The auth middleware's `config.matcher` keeps it on /api, so it doesn't cover the pages server actions are posted to */
  authMiddlewareExcludesPages?: boolean
  /** The root package's. `packageScopes` has the one of each package */
  hasRateLimiting: boolean
  /** middleware.ts or proxy.ts calls a rate limit and its matcher reaches pages, not just a rate-limiting package in the dependencies */
  rateLimitsInMiddleware?: boolean
  /** The root package's. `packageScopes` has the one of each package */
  detectedFrameworks: Set<string>
  /**
   * Every package.json's folder in the scanned tree ('' for the root, 'apps/web'), with what
   * its files are judged by. A file's package is the nearest folder above it
   */
  packageScopes?: Map<string, PackageScope>
  gitignoreContent: string | null
  envInGitignore: boolean
  /** Whether the scanned folder is the top of a git repository, so a missing .gitignore is really missing */
  isGitRoot?: boolean
  allFiles: string[]
}

/** What the nearest tsconfig.json above a file says about the file's imports */
export interface TsconfigScope {
  /** The prefixes of its `paths`: `@components` for `@components/*` */
  paths: Set<string>
  /** The folder its `baseUrl` names, from the scanned root: '' for the root, 'apps/web/src'. null without one */
  baseUrl: string | null
  /** The folders directly under `baseUrl`: an import that starts with one is a path into it, not a package */
  baseUrlFolders: Set<string>
  /** What an import of one segment can name under `baseUrl`: a file, with or without its extension, or a folder with an index */
  baseUrlModules: Set<string>
}

export interface Rule {
  id: string
  name: string
  description: string
  category: Category
  severity: Severity
  fileExtensions: string[]
  check(file: FileContext, project: ProjectContext): Finding[]
  /** Optional project-level analysis after all per-file checks complete */
  checkProject?(files: FileContext[], project: ProjectContext): Finding[]
}

export interface CategoryScore {
  category: Category
  score: number
  findingCount: number
}

export interface ScanResult {
  version: string
  scannedPath: string
  filesScanned: number
  scanDurationMs: number
  findings: Finding[]
  overallScore: number
  categoryScores: CategoryScore[]
  summary: { critical: number; warning: number; info: number }
  /** Findings that a prodlint-disable comment left out of all of the above */
  suppressed?: number
}

export interface ScanOptions {
  path: string
  ignore?: string[]
}
