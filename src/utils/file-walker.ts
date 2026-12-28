import fg from 'fast-glob'
import { existsSync } from 'node:fs'
import { resolve, extname, basename, join } from 'node:path'
import { buildCommentMap, commentMapOf, blankOut } from './patterns.js'
import { readTsconfigs } from './tsconfig.js'
import { readBundlerAliases } from './bundler-aliases.js'
import { parseFile } from './ast.js'
import { readPackages, hasRateLimitPackage } from './package-scope.js'
import { matcherExcludesApi, matcherExcludesPages } from './middleware-matcher.js'
import { readProjectFile } from './project-files.js'
import { readModules } from './modules.js'
import { isServerPackage, readServers } from './server-routes.js'
import type { FileContext, PackageScope, ProjectContext } from '../types.js'

const DEFAULT_IGNORES = [
  '**/node_modules/**',
  '**/dist/**',
  '**/build/**',
  '**/.next/**',
  // What Nuxt, SvelteKit, Vercel's and Cloudflare's builds write
  '**/.nuxt/**',
  '**/.output/**',
  '**/.svelte-kit/**',
  '**/.vercel/**',
  '**/.open-next/**',
  '**/.wrangler/**',
  '**/.git/**',
  '**/coverage/**',
  '**/*.min.js',
  '**/*.min.css',
  '**/package-lock.json',
  '**/yarn.lock',
  '**/pnpm-lock.yaml',
  '**/bun.lockb',
  '**/*.map',
  '**/*.d.ts',
  '**/*.d.mts',
  '**/*.d.cts',
  // Yarn itself, and the file it writes in place of node_modules
  '**/.yarn/**',
  '**/.pnp.*',
]

const SCAN_EXTENSIONS = [
  'ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs', 'mts', 'cts',
  'json', 'sql',
]

const AST_EXTENSIONS = new Set(['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'])

// Next.js runs middleware from the app root or src/. Next.js 16 renamed the file to proxy.
const MIDDLEWARE_FILES = [
  'middleware.ts', 'middleware.js', 'src/middleware.ts', 'src/middleware.js',
  'proxy.ts', 'proxy.js', 'src/proxy.ts', 'src/proxy.js',
]

const MIDDLEWARE_AUTH_PATTERNS = [
  /getSession/i, /getUser/i, /auth\(\)/, /withAuth/i,
  /clerkMiddleware/i, /authMiddleware/i, /NextAuth/i,
  /supabase.*auth/i, /createMiddlewareClient/i,
  /getToken/i, /verifyToken/i, /jwt/i, /updateSession/i,
  // Auth.js: export { auth as proxy } from '@/auth', export default auth((req) => …)
  /\bauth\s+as\s+(?:proxy|middleware|default)\b/, /\bauth\(/,
  // NextAuth v4: export { default } from 'next-auth/middleware'
  /['"]next-auth\/middleware['"]/,
]

const MIDDLEWARE_RATE_LIMIT_PATTERNS = [/rateLimit/i, /throttle/i]
// Calling one, which is more than a word in the file can say: a comment says nothing, and throttle()
// usually paces something
const MIDDLEWARE_RATE_LIMIT_CALL = /(?:(?:\br|R|[-_]r)ate[-_]?[lL]imit|(?:\bl|L)imiter)\w*(?:\s*\.\s*\w+)?\s*\(/

export async function walkFiles(
  root: string,
  extraIgnores: string[] = [],
): Promise<string[]> {
  const patterns = SCAN_EXTENSIONS.map(ext => `**/*.${ext}`)
  // Also grab .env files (dotfiles)
  patterns.push('**/.env', '**/.env.*')
  // Also grab .gitignore
  patterns.push('**/.gitignore')

  const files = await fg(patterns, {
    cwd: root,
    ignore: [...DEFAULT_IGNORES, ...extraIgnores],
    absolute: false,
    dot: true,
    followSymbolicLinks: false,
  })

  return files.sort()
}

export async function readFileContext(
  root: string,
  relativePath: string,
): Promise<FileContext | null> {
  try {
    const absolutePath = resolve(root, relativePath)
    // Skips a file over 1MB, and one that a link puts outside the project
    const content = await readProjectFile(root, relativePath)
    // Every line end JavaScript knows, or the tree's line numbers drift from these after a U+2028
    const lines = content.split(/\r\n|[\n\r\u2028\u2029]/)
    // .mts and .cts are TypeScript by another name, and no rule has to know them
    const rawExt = extname(relativePath).slice(1).replace(/^[mc]ts$/, 'ts')
    // Dotenv files (.env, .env.local, ...) have no real extension: extname() gives '' or 'local'
    const ext = /^\.env(?:\.|$)/.test(basename(relativePath)) && !SCAN_EXTENSIONS.includes(rawExt) ? 'env' : rawExt

    // Parse AST for JS/TS files (non-fatal on failure)
    let ast: FileContext['ast'] = undefined
    if (AST_EXTENSIONS.has(ext)) {
      try {
        ast = parseFile(content, relativePath)
      } catch {
        ast = null
      }
    }

    return {
      absolutePath,
      relativePath,
      content,
      lines,
      ext,
      commentMap: ast?.comments ? commentMapOf(lines, ast.comments) : buildCommentMap(lines),
      ast,
    }
  } catch {
    return null
  }
}

/**
 * @param files every scanned path
 * @param sources the scanned files once read: what they import links one package to another
 */
export async function buildProjectContext(
  root: string,
  files: string[],
  sources: FileContext[] = [],
): Promise<ProjectContext> {
  let packageJson: Record<string, unknown> | null = null
  let tsconfigPaths = new Set<string>()
  let tsconfigs: ProjectContext['tsconfigs']
  let hasAuthMiddleware = false
  let authMiddlewareExcludesApi = false
  let authMiddlewareExcludesPages = false
  let rateLimitsInMiddleware = false
  let gitignoreContent: string | null = null
  let envInGitignore = false

  // Read package.json
  try {
    packageJson = JSON.parse(await readProjectFile(root, 'package.json'))
  } catch {
    // No package.json or invalid JSON
  }

  // Every package.json in the tree. Any of them can declare what a file imports, but a
  // file's frameworks are its own package's: an example app's ORM says nothing about the
  // code next to it. The root's are the project's
  const { declaredDependencies, frameworks } = await readPackages(root, sources)
  const detectedFrameworks = frameworks.get('') ?? new Set<string>()
  // Centralized rate limiting: a package for it, or the middleware below
  let rateLimitMiddleware = false

  // Read tsconfig.json to extract path aliases
  try {
    // The root's and every nested one: a file is judged by the config nearest above it. The
    // root's `paths` stay good for every file, as they were
    tsconfigs = await readTsconfigs(root, files)
    tsconfigPaths = tsconfigs.get('')?.paths ?? tsconfigPaths
  } catch {
    // No tsconfig.json
  }

  // Check the middleware for auth and rate limiting that cover every route
  for (const name of MIDDLEWARE_FILES) {
    let content: string
    try {
      content = await readProjectFile(root, name)
    } catch {
      continue // File doesn't exist
    }
    // Clerk's protects no route until it's told to: https://clerk.com/docs/reference/nextjs/clerk-middleware
    const code = blankOut(content, true)
    const attachesOnly = /\bclerkMiddleware\s*\(/.test(code) && !/\bprotect\b|\bredirectToSign(?:In|Up)\b|\b(?:user|session)Id\b|\bisAuthenticated\b/.test(code)
    // Without its comments: // TODO: add auth here, e.g. a jwt
    if (!attachesOnly && MIDDLEWARE_AUTH_PATTERNS.some(p => p.test(blankOut(content, false)))) {
      // Its matcher may keep it off /api, or on /api alone; with two auth files, both must agree
      authMiddlewareExcludesApi = (!hasAuthMiddleware || authMiddlewareExcludesApi) && matcherExcludesApi(content, name)
      authMiddlewareExcludesPages = (!hasAuthMiddleware || authMiddlewareExcludesPages) && matcherExcludesPages(content, name)
      hasAuthMiddleware = true
    }
    if (MIDDLEWARE_RATE_LIMIT_PATTERNS.some(p => p.test(content))) rateLimitMiddleware = true
    // A matcher that keeps it on /api never runs on an action's POST
    if (MIDDLEWARE_RATE_LIMIT_CALL.test(blankOut(content, true)) && !matcherExcludesPages(content, name)) rateLimitsInMiddleware = true
  }

  // Read .gitignore
  try {
    gitignoreContent = await readProjectFile(root, '.gitignore')
    envInGitignore = /^\.env$/m.test(gitignoreContent) ||
      /^\.env\*$/m.test(gitignoreContent) ||
      /^\.env\.\*$/m.test(gitignoreContent) ||
      /^\.env\.local$/m.test(gitignoreContent)
  } catch {
    // No .gitignore
  }

  // One scope per set of frameworks: the packages of a workspace share theirs
  const scopes = new Map<Set<string>, PackageScope>()
  const packageScopes = new Map<string, PackageScope>()
  for (const [folder, own] of frameworks) {
    if (!scopes.has(own)) scopes.set(own, { frameworks: own, hasRateLimiting: rateLimitMiddleware || hasRateLimitPackage(own) })
    packageScopes.set(folder, scopes.get(own)!)
  }

  return {
    root,
    packageJson,
    declaredDependencies,
    tsconfigPaths,
    tsconfigs,
    bundlerAliases: readBundlerAliases(sources),
    servesRoutes: [...declaredDependencies].some(isServerPackage),
    // Read when a rule first asks: what a router's file doesn't show is where it's mounted
    servers: readServers(sources, readModules(sources), { packageScopes }),
    hasAuthMiddleware,
    authMiddlewareExcludesApi,
    authMiddlewareExcludesPages,
    hasRateLimiting: rateLimitMiddleware || hasRateLimitPackage(detectedFrameworks),
    rateLimitsInMiddleware,
    detectedFrameworks,
    packageScopes,
    gitignoreContent,
    envInGitignore,
    isGitRoot: existsSync(join(root, '.git')),
    allFiles: files,
  }
}
