# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
npm run build        # tsup → dist/cli.js, dist/mcp.js, dist/index.js, then scripts/notices.cjs
npm run dev          # tsup --watch
npm run test         # vitest run (vitest 5 needs Node >= 22.12)
npm run test:watch   # vitest
npm run lint         # self-scan via node dist/cli.js .
```

Run a single test file: `npx vitest run tests/rules/secrets.test.ts`

`tests/cli-features.test.ts` and `tests/mcp-server.test.ts` run the built `dist/`
(the MCP one talks JSON-RPC to `dist/mcp.js` over stdio), so build before testing.

## Architecture

Prodlint is a production readiness tool for vibe-coded apps — a static analysis CLI that checks whether AI-generated JS/TS code is ready to ship. Three entry points built by tsup:

- **`src/cli.ts`** → `dist/cli.js` (shebang) — CLI via `npx prodlint`
- **`src/mcp.ts`** → `dist/mcp.js` (shebang) — MCP server via `npx prodlint-mcp`
- **`src/index.ts`** → `dist/index.js` + `.d.ts` — public API (`import { scan } from 'prodlint'`)

### Scan Flow

```
cli.ts (parseArgs) → scanner.ts (scan)
  → file-walker.ts (fast-glob + default ignores)
  → readFileContext() per file (content, lines, commentMap, AST)
  → buildProjectContext() once, after every file is read (every package.json's deps, each package's frameworks, tsconfig paths, middleware)
  → for each file × each rule: rule.check(file, project) → Finding[], 20 s a file by the clock (utils/deadline.ts)
  → isLineSuppressed() filters suppressed findings
  → scorer.ts (per-rule caps + diminishing returns, overall = average)
  → reporter.ts (pretty terminal or JSON)
```

### Bundling

The published package has no dependencies: `tsup.config.ts` bundles them (`noExternal`), so everything in
`package.json` is a devDependency, and a security fix in one of them needs a release of prodlint.
`scripts/notices.cjs` writes the licence of each bundled package to `THIRD-PARTY-NOTICES.md` (in the npm
package, not in git) and fails on a licence it doesn't allow. `tests/package.test.ts` checks the built files.

### Rule Interface

Each rule in `src/rules/` implements:

```typescript
{
  id, name, description, category, severity, fileExtensions,
  check(file: FileContext, project: ProjectContext): Finding[],
  checkProject?(files: FileContext[], project: ProjectContext): Finding[]  // optional, for cross-file analysis
}
```

Rules are registered in `src/rules/index.ts`. Currently 52 rules across all 4 categories (security: 27, reliability: 11, performance: 6, ai-quality: 8).

**v0.5.0 new rules**: `insecure-cookie` (security), `leaked-env-in-logs` (security), `insecure-random` (security), `next-server-action-validation` (security, critical), `missing-transaction` (reliability)

**v0.7.0 AST migration**: 9 rules upgraded from regex to AST analysis with regex fallback: `shallow-catch`, `open-redirect`, `ssrf-risk`, `path-traversal`, `jwt-no-expiry`, `unsafe-html`, `hydration-mismatch`, `missing-transaction`, `leaked-env-in-logs`. Total AST-based rules: 18 (`eval-injection` and `env-exposure` check a line the text matched against the tree; the rest include `sql-injection`, `no-n-plus-one` and `hallucinated-imports`, plus four migrated later: `redirect-in-try-catch`, `auth-checks` for route handler exports and their auth wrappers, `server-action-auth` for the client each exported action is built on and what its calls are made on, and `hallucinated-api` for what each call is made on).

### Two-Phase Scanning

- **Phase 1**: Per-file rules — `rule.check(file, project)` called for each file
- **Phase 2**: Project-level rules — `rule.checkProject(allFiles, project)` called once with all FileContexts

`supabase-missing-rls` runs only where Supabase is used (`usesSupabase`: a dependency, a `supabase/` folder, or SQL with its auth helpers or roles), and only for the `public` schema, which is what its API serves.

Project-level rules: `codebase-consistency`, `dead-exports`, `phantom-dependency`, `supabase-missing-rls` (RLS is often enabled in a later migration than the `CREATE TABLE`). A phase-2 finding that points into a scanned file honors that file's `prodlint-disable` comments, like phase 1.

### Shared Utilities

**`src/utils/patterns.ts`** — regex-based helpers:
- `isApiRoute(path)`, `isClientComponent(content)`, `isServerComponent(content)`
- `buildCommentMap(lines)` / `isCommentLine()` — comment handling
- `isLineSuppressed()` — prodlint-disable support
- `isTestFile(path)`, `isScriptFile(path)` (matches `scripts/` dir + standalone names like `seed.ts`, `migrate.ts`), `isConfigFile(path)`
- `findLoopBodies(lines, commentMap)` — loop body extraction via brace counting (fallback)
- `blankOut(source, strings)` / `closingBrace(code, open)` — regex fallbacks: blank out comments (and string contents) keeping offsets, then match braces (`shallow-catch`, `redirect-in-try-catch`)
- `nameWords(name)`, `saysAuth(name)`, `saysNoAuth(name)` — whether a name or module path has an auth or session word ("Author" isn't one), or a word that says the opposite (`auth-checks`' wrappers, `server-action-auth`'s clients)

**`src/utils/ast.ts`** — Babel AST utilities (v0.4.0+, expanded v0.7.0):
- `parseFile(content, fileName)` — parses JS/TS/JSX/TSX into Babel AST, returns null on failure. `a?.b` and `a?.()` come out as a plain `MemberExpression` and `CallExpression` (with `optional` kept), so no rule has to list the two other types: `if (!account?.id)` once read as no check at all
- `walkAST(ast, visitor)` — simple recursive depth-first walker (no @babel/traverse dependency)
- `isTaggedTemplateSql(node)` — detects `sql\`...\`` and `Prisma.sql\`...\`` tags, and Prisma's `$queryRaw\`...\`` and `$executeRaw\`...\`` on any receiver
- `findLoopsAST(ast)` — accurate loop body ranges using AST (replaces brace counting)
- `getImportSources(ast)` — extracts import/require/dynamic-import sources as `{ source, line }[]`
- `isUserInputNode(node)` — detects `req.query.x`, `searchParams.get()`, `formData.get()` (v0.7.0)
- `isStaticString(node)` — detects StringLiteral and zero-expression TemplateLiteral (v0.7.0)
- `findUseEffectRanges(ast)` — precise useEffect callback body line ranges (v0.7.0)
- `subtreeContains(node, predicate)` — recursive subtree search helper (v0.7.0)
- `unwrapExpression(node)` — strips `as`, `satisfies`, `!`, `<T>`, parentheses and `await`

**`src/utils/scopes.ts`** — which declaration a name is:
- `bindNames(program)` — for each Identifier node of the tree, the declaration it refers to where it stands, with every value the file sets that declaration to (`{ node, append }` for each initializer and assignment, `append` for a `+=`) and whether a `const` declares it (`constant`: nothing sets it again, so its one value is all it holds; a loop's `const` and a destructured one have the flag and no value). Names are looked up as JavaScript does (block, function, module; a `var` lifted to its function), and a parameter, an import, a loop's variable, a catch parameter, a destructured value, a function and a class are declared with no value, so they hide an outer name. A name the file doesn't declare isn't in the result. A property and a label are Identifier nodes too and are looked up like any other, so ask the result about a name only where it's read as a value or declared. The order statements run in isn't read. It walks the tree twice: call it for a file that needs it (`sql-injection` does at the first name a raw call's query takes in or is handed)

**`src/utils/frameworks.ts`** — framework detection + whitelists:
- `DEPENDENCY_TO_FRAMEWORK` — maps npm packages to framework identifiers
- `FRAMEWORK_SAFE_METHODS` — methods safe per framework (e.g., Prisma `.contains()`). Obsidian's is `contains` alone: it adds that to every array and string a plugin sees (`obsidian.d.ts` declares it on `Array<T>` and `String`) and none of the other methods `hallucinated-api` reports, so read the type file before adding one. A plugin is a package that lists `obsidian`. One with no `package.json`, or with one that doesn't list it, isn't covered: plugins written in plain JavaScript, 64 of the 635 repositories of a sample found by code search
- `isFrameworkSafeMethod(method, frameworks)` — whitelist check
- `SQL_SAFE_ORMS`, `RATE_LIMIT_FRAMEWORKS` — categorized framework sets

**`src/utils/package-scope.ts`** — which package a file is in, and what that package is judged by:
- `readPackages(root, files)` — reads every `package.json` and `pnpm-workspace.yaml` in the tree, and what the scanned files import. Returns what the manifests declare together (`ProjectContext.declaredDependencies`) and each package folder's frameworks (`ProjectContext.packageScopes`)
- `packageOf(project, relativePath)` — the `PackageScope` (`frameworks`, `hasRateLimiting`) of the nearest `package.json` above a file. A hand-built context with no `packageScopes` gives the project's own

**`src/utils/values.ts`** — what a value in a file can hold, for rules that would otherwise see a `${}` and guess:
- `readValues(program)` — `isConstant` (literals all through, `const`s followed; not a list something could add to), `isNumber` (every value the file sets a name to has to be one, a parameter's by the calls that hand it over), `isRequest` (`req.query.x`, or a name set to it or taken out of it), `isTyped` (the same and `body.sort`, as sent, so not what a schema's `.parse()` gives), `importOf`, `importedAs`, `bindingOf`, `functionOf`, `itemsOf` (what's pushed on a list). Each name and each expression is read once: names made of names double the work at every step otherwise
- `comesFromRequest(node)` — looser than `isRequest`, for where a schema doesn't help (a URL, a path): what `.parse()` returns, a page's `searchParams`, `file.name`, a template with one in it. A parameter that's just called `params` isn't one
- `isConstantName(node)` — `TABLE_NAME`, `TABLES.users`, `process.env.X`. Not `row.ID`: a property in capitals is the row's

**`src/utils/auth-calls.ts`** — whether code asks who's calling:
- `asksOf(file, modules, more)` — a function that answers it for one handler or action, itself or through the functions it calls, in the file or in another of the project's, comments left out. The answer is `yes`, `likely` (it answers 401 somewhere, and looks somewhere at what says who's calling, by `identifies()`: a cookie, a session, an Authorization header, what a function makes of the request; not what was sent, a server setting, a header anyone can write, an error), `maybe` (only a name or a word says so) or `no`: a finding is lowered for the middle two, never dropped. `AUTH_PATTERNS` count in the handler itself, only `FOLLOWED_PATTERNS` in the functions it calls: there `getSession(id)` is a chat's and `sequelize.authenticate()` the database's. Never test a whole file's text for this: `// TODO: add auth()` and the handler next door both pass
- What isn't a check: hashing a password (it keeps one, for whatever user), a secret that's read and never compared, two things someone sent compared with each other (`password !== confirmPassword`), a look-up by an ID (`getUser(params.id)`), an `ensureUser(email)` that makes one, and a `validate…()` of what was sent
- `guards(middleware)` — what middleware in front of a route does, by its name alone: `checks`, `attaches` (finds out who, stops no one; `server-routes.ts` takes a session store or Clerk's by its package for `nothing`, since the handler has to ask and is read), `nothing` (`authLimiter`, `authRoutes`) or `unknown`

**`src/utils/modules.ts`** — `readModules(sources)`: what the project's files export, followed through barrels, CommonJS and path aliases, so that middleware called `protectRoute` or `gate` is judged by its code. `ProjectContext.servers.modules`; read lazily, when a rule asks

**`src/utils/server-routes.ts`** — `serverRoutesOf(file, project)`: the routes of an Express, Hono, Fastify, Koa or similar app with the guard in front of each. A check covers what's added to the same app after it, under its path. `ProjectContext.servers` (`readServers`) knows where each file's routers are mounted, so a guard counts for a router by the route's full path and the order, and one place that mounts it with none leaves it open. A router no file is seen to mount is info where its package has a check for every route, or has no app at all (a library's). `mayServe(content)` is the cheap test to run first. An API client's `api.post('/users', data)` isn't a route: the receiver has to come from a server package, or be a parameter called `app`

**`src/utils/sql.ts`** — `readSqlStrings(program)` says what the SQL on a line takes in: a `value` (critical), a `name` or piece of SQL (warning) or `nothing`. The line patterns still decide what's looked at, so it can only lower a finding. `tests/utils/sql.test.ts` lists injections that must stay a `value`: add to it before widening what counts as harmless. `q` was once taken for a list of placeholders, and it's what a search box is called. A name is followed to everything the file sets it to, and a helper to its body: `sanitize` in a name says nothing about SQL. A look-up (`SORTS.includes(sort)`, a regex) counts for the variable it looks at, by its declaration, and a regex only if no quote gets through it

**`src/utils/bundler-aliases.ts`** — `readBundlerAliases(files)`: import prefixes from `resolve.alias` in a bundler's config and from Deno's import map (`ProjectContext.bundlerAliases`)

**`src/utils/project-files.ts`** — the scanned project may be hostile, so nothing in it picks what's read outside it:
- `readProjectFile(root, path)` — read every project file through this, never `readFile`: it refuses a link out of the project, anything but a regular file, and over 1MB
- `staysInProject(glob)` — drops workspace globs that leave the project. It can't spot every way to write `..` (`{x,..}`, `.{.,x}`), so a glob that comes from the project also runs on `projectOnly(root)`, a file system with nothing outside the root, links followed. Every `fg()` call also needs `followSymbolicLinks: false`: two links to their own folder never finish without it
- `isProjectFolder(root, path)` — before listing a folder a config names: it may be a link out
- `isInside(folder, path)` — whether a path is in a folder; also the MCP server's limit, on real paths

**`src/utils/printable.ts`** — `printable()` / `printablePath()` / `clip()`: any text from a repo or a site that a report prints (file names, messages, fixes, headers) goes through these, so a newline can't start a `::error` line in CI and an escape code can't reach the terminal. JSON and SARIF escape it themselves

**`src/utils/middleware-matcher.ts`** — Next.js middleware `config.matcher`:
- Its regex and the paths it's tried on both come from the repo, so `matchesNone` runs it under `node:vm`'s timeout, the only thing that interrupts a regex. One that runs out counts as unreadable
- `matcherExcludesApi(content, fileName)` — reads a literal `export const config = { matcher }` and compiles each source as Next.js does (a port of path-to-regexp 6.3.0). True only when no source can reach a path under /api; no matcher or an unreadable one is false. Sets `ProjectContext.authMiddlewareExcludesApi`, which auth-checks uses to stop downgrading `app/api/**` and `pages/api/**`
- `matcherExcludesPages(content, fileName)` — the mirror: true only when no source can reach a path outside /api, which only a literal start (`/api/…`) can pin; no matcher or an unreadable one is false. Sets `ProjectContext.authMiddlewareExcludesPages`, which server-action-auth uses to keep its warning, since an action is posted to the page that calls it

**`src/utils/tsconfig.ts`** — what a file's tsconfig says about its imports:
- `readTsconfigs(root, files)` — reads the root's `tsconfig.json` and every nested one the walk lists, or a folder's `jsconfig.json` where it has no `tsconfig.json`. Follows a relative `extends` inside the scanned root (a config from a package, like `@tsconfig/node20`, isn't followed). Returns `ProjectContext.tsconfigs`: per config folder a `TsconfigScope` with the `paths` prefixes, the `baseUrl` folder, and what's directly under that folder on disk (`baseUrlFolders`, `baseUrlModules`)
- `tsconfigOf(project, path)` — the config nearest above a file
- `isBaseUrlImport(importPath, scope)` — whether TypeScript finds the import under `baseUrl` before it looks in node_modules
- `parseJsonc(text)` — JSON as TypeScript reads a tsconfig: comments, trailing commas, a byte order mark. `tsc --init` writes block comments, so stripping `//` alone left about a quarter of sampled configs unread

### Key Patterns

- **Comment skipping**: All rules use `file.commentMap` (precomputed block comment map) + `isCommentLine()` to skip comments
- **Suppression**: `// prodlint-disable <ruleId>` (file-level) and `// prodlint-disable-next-line <ruleId>` (line-level), checked in `src/utils/patterns.ts`
- **Critical means shown**: a critical fails a user's CI, so the code has to show the problem. What only may be one is a warning. When a rule is loosened, pin both sides in its test: what it now leaves, and the real problem next to it that must stay critical. `tests/holes.test.ts` has whole projects for both
- **A name clears nothing the file can show**: `sanitizeInput()` that only trims, a handler called `webhookHandler`, `workout-sessions` and `validateUser(body)` all once hid real holes. Read the function, the binding or the module; where it's out of sight, lower the finding and don't drop it
- **A scanned repo can be written to make a check slow or stop it**: no recursion on the tree's depth (`walkAST` and `subtreeContains` loop), memoise by node or binding, bound every quantifier of a regex that runs on a file (`\w{0,40}`, not `\w*…\w*`), and cap what names multiply to. What that misses, `src/utils/work.ts` stops: whatever follows a name or walks a tree calls `work()`, and `scanner.ts` gives each rule 10 million steps a file (28,000 files of public packages took 4 million at most) and the whole scan an allowance that grows with its files and their size (`limitEach`). Not counted, so read once and kept: regexes, joins, and anything done again for each route, line or mention. For a regex that runs away there's `withDeadline()` (`utils/deadline.ts`): vm's timeout, the only thing that interrupts one, for all rules on a file together. It skips `finally` blocks, hence `forgetLimit()`
- **A rule that throws or runs out is reported on the file**, as critical if it's a security rule: a check that couldn't run mustn't pass. `withLimit()` throws when its steps ran out even if the rule caught that error, since most rules fall back to the lines when the tree can't be read. A file that's too much for `readServers()` is reported by `auth-checks` (`Servers.failed`), because the other files' routes are judged without it. So don't catch an error to go on as if nothing was found, and delete a memo's provisional answer when what computes it throws, or the next to ask gets it. `calledName(node)` sees through an `await` and a cast: unwrap the node before reading its `.arguments`. `tests/hostile.test.ts` has the inputs that hung, crashed or hid something, and every call form in every wrapping
- **A session that's only looked up is no check** (`idleMentions` in `auth-calls.ts`): `const session = await auth()` whose names never come back, and what's only logged, are read as if they weren't there. `jwt.decode()` verifies nothing, so an Authorization header next to it alone is a doubt. `clerkMiddleware()` counts as auth only with something in it that protects (`protect`, `userId`, `redirectToSignIn`)
- **Baselines** (`src/utils/baseline.ts`): matched by rule, file and message, counted, without the line. So a rule that reports a file once has to say in its message what it covers, and changing a message brings its findings back for everyone with a baseline: say so in the changelog
- **Hydration (hydration-mismatch)**: only a client component can mismatch, and only by a value that reaches its HTML. `renderedChanges` follows `Math.random()`, `Date.now()` and `new Date()` to text, to an attribute of a plain element, or into one variable that goes there. A handler, an effect, a ref, a key, a comparison, the year and a prop of another component aren't reported. In a server component the rule only reports browser globals. On 267 npm packages this dropped 76 findings and added none
- **Context-aware severity**: Some rules downgrade severity based on project context (e.g., auth-checks and server-action-auth → info, not cleared, if auth middleware is detected)
- **Middleware detection**: `hasAuthMiddleware` / the middleware half of `hasRateLimiting` come from `middleware.(ts|js)` or Next.js 16's `proxy.(ts|js)`, at the scanned root or in `src/` only. A monorepo app's own middleware (`apps/web/proxy.ts`) isn't read, so it can't vouch for the rest of the repo. `authMiddlewareExcludesApi` and `authMiddlewareExcludesPages` come from the same files' `config.matcher`; when two of them do auth, both matchers must agree. `rateLimitsInMiddleware` is stricter than `hasRateLimiting`: a rate-limit call in the code, not a word in a comment or `throttle()`, and a matcher that reaches pages
- **Threshold aggregation**: Rules like ai-smells count occurrences across a file, report once at line 1 if threshold exceeded
- **Deduplication**: hallucinated-imports uses a `seen` Set to avoid reporting the same missing package twice per file
- **Package scopes**: a rule that judges a file by a framework asks `packageOf(project, file.relativePath)`, not `project.detectedFrameworks` or `project.hasRateLimiting`, which are the root package's. Four do: `sql-injection` (the ORM downgrade), `hallucinated-api` (the method whitelists), `missing-transaction` (the Prisma gate) and `rate-limiting` (a rate-limiting package; the middleware half still covers every package). A file's package is the nearest `package.json` above it, and it's judged by the frameworks of that package, of the packages above it up to the scanned root, of its workspace (npm/yarn `workspaces` or a `pnpm-workspace.yaml`, at the root or below it: a workspace root and its members share everything, as they always did), and of the scanned packages any of those depends on. A dependency is one its `package.json` lists (`"@acme/db": "workspace:*"`, `file:../db`), or a package its files import under a scoped name (`@acme/db`): a hoisted workspace allows that with nothing in `package.json`, and it's all a scan that starts below the workspace's root can see. So an example app or a test fixture with its own `package.json` changes nothing outside its folder: every `package.json` in the tree once counted for every file, and a fixture that listed Prisma lowered every `sql-injection` finding in the repo. Two limits keep it that way, since test fixtures are named `x`, `foo` and `app` and fixture code imports any name. A package reached by a dependency brings what it declares, not what's above it: a first version took that too, and on a validation clone a fixture named `x` under a fixture root brought the leak back. And an unscoped import isn't followed: `app`, `server` and `utils` are also what folders and path aliases are called
- **Receivers (hallucinated-api)**: `.contains()` and `.flatten()` are made up on an array or a string and real on much else, so each member call is read for what it's made on, and the first answer stands: a feature check or a polyfill in the file; then what the file shows the receiver is (`kindOf`: a literal, a declared type or cast, a variable's value, a class field, `useState`), so a known array or string is reported whatever it's handed; then the call's shape (two arguments, an object or a regex, a `flatten()` handed anything but a depth); then a library's chain (`cy`, `expect()`, lodash), a DOM node (`isNode`) or a zod error; then a `contains()` the file defines itself. A receiver nothing is known about is still reported. The name lists only count where the file says nothing: a name that a node often has (`el`, `target`, `root`) clears a call only when the argument has one too, since `visited.contains(target)` is a graph search. A census of 13,416 `.contains(` calls in a sample of real code backs each list; read what a new one clears before adding it. Two of these steps cost true positives, as read on that sample: a string handed two arguments reads as another API's, and the fallback to the file's own `contains()` cleared a string or an array in 4 of the 56 files it decided. Obsidian's API adds `contains()` to `Array` and `String`, so most of what's still reported in plugins is real there; that wants a framework whitelist, not a receiver rule. The line-by-line regex is kept for a file Babel can't parse. One finding a line per method, as before, at the dot before the name
- **Monorepo support**: `declaredDependencies` is still every `package.json` in the tree together, workspace or not, with each nested package's name: it's what `hallucinated-imports` accepts and what `dead-exports` takes for an external package
- **Import resolution (dead-exports)**: imports are resolved to the scanned modules they load (relative path, alias by path suffix, workspace package from the walked `package.json` names), and re-exports pass a use on. An import from a declared dependency, a Node built-in or a URL uses no project export; only an import that matches no scanned file still counts by name everywhere. Keep that fallback: it covers aliases and layouts the resolver can't follow
- **tsconfig (hallucinated-imports)**: a file is judged by the `tsconfig.json` nearest above it (`tsconfigOf()`): an import that matches its `paths`, or that TypeScript finds under its `baseUrl`, isn't a package. Under `baseUrl`, an import of several segments needs its first one to be a folder there (`src/settings`; what it names inside isn't checked, since that may be generated, or a file the scan doesn't walk). An import of one segment needs a file (`main` for main.ts) or a folder with an index: TypeScript goes on to node_modules for a folder without one, so `import config from 'config'` next to a `config/` folder is still reported. What's under `baseUrl` is read from disk, not from the scanned paths, which have no stylesheets, images or `.d.ts` files; a symbolic link there counts as a folder. The root config's `paths` (`tsconfigPaths`) still clear an import in any file, as they did before nested configs were read. A nested config gets the `baseUrl` and `paths` of another only by `extends`. The check sits after the `seen` dedupe, where the root's `paths` are checked, so a file's first import of a name still decides and the change can only remove findings: after `config/database`, a bare `config` in the same file isn't looked at. Not read: a config a package provides, `references`, a `paths` key of `*`, a `baseUrl` with `${configDir}` in it
- **Action clients (server-action-auth)**: an exported action counts as checked when its builder chain says so, by the client's name (`authActionClient`, `protectedAction`, and `userActionClient` or `adminActionClient` as a whole name, so `withSupabaseAdmin` and `adminClient`, which are about a service-role client, stay out) or an auth `.use()`. An imported client is judged by its name alone; one defined in the same file is read, and its name counts only once it has a `.use()`. Each export counts on its own, so a plain function exported next to a checked action is still reported. A `.use()` that turns signed-in users away (`throwIfAuthenticated`, by the whole name) marks the action public by design and counts too. A helper in the file that only such actions can reach counts as their code (`helpersOf`); one an open export or the module itself reaches doesn't. A file Babel can't parse stays with the text check
- **Writes (server-action-auth)**: three tiers, in `readCalls`. (1) What's a write by itself: a method in `WRITE_METHOD`, a Firestore function or a SQL statement in one string, unless what it's called on stays local: a hash, a stream or AI state, the `set()` and `delete()` of a `Map`, `Headers` or `URLSearchParams` (a real `Response` has no `save()`), or a cookie, which changes only the caller's own browser. That's read from what the file binds the receiver to, so a name defined out of sight, or that also stands for something else, counts as a write: flagging one is the safe direction. `push()` counts only on a Firebase reference, a named event or a module-level array. (2) What only keeps a finding: the old text check (`WRITE_CALL`, `SQL_WORD`) finds what might be a write, and it stands unless every other call in the file is shown harmless (`isOutward`, `isHarmless`): a read by its first word, a question, the language's, the framework's or a query builder's own, a call from a package that only reads or builds, or a helper whose body is in the file. An HTTP method string or a command that writes keeps it too. None of these counts alone, and this tier can't add a finding, so it can afford to be broad: a name missing from its lists costs what the text check always did. Don't go back to listing write verbs here: a write can be called anything (`clearCart`, `transferFunds`). (3) Model calls get their own message, read per action through the file's own helpers (`reachesUnlimitedModel`), and a rate limit on that path clears them. Middleware that rate-limits (`ProjectContext.rateLimitsInMiddleware`) lowers them to info; a package in the dependencies (`hasRateLimiting`) says nothing about the action. The message says a write first, then what goes out and stays out (below), then a model call, then a helper named like a write, then what's kept; only a model call with nothing else is lowered by middleware. A call named like a read that also writes can still be lost
- **Outward writes (server-action-auth)**: what goes out and stays out counts by itself when the file shows it (`effectOf`, `outwardWrite`), read per action through the file's own helpers: a request (`fetch()`, `axios`, `ky`, `got`, a client the file makes of them), a file write from `fs`, mail, an AWS command that writes, a KV or bucket `put()`, `@vercel/blob`, or a helper imported from the project and named like a write (`deletePhoto`). Each `Effect` reads as a write (`writes: true`), not one (`false`, which neither counts nor keeps a finding: a GraphQL query, a token exchange, a captcha check, a login proxy, the caller's token in the request, a cached or read-named URL, analytics, a public form, mail to one fixed address, an account's own mail, a temp file, a log, a cache; a PUT, a PATCH or a DELETE only by the caller's token, `carriesToken`, since its URL names what it changes (`HttpRequest.changes`), and never by a `credentials` option, since a server's request has none of the caller's cookies) or out of sight (`null`, which only keeps a finding: a request through an imported client, since 16 of the 28 read on a sample forward a token, and a helper it won't count, since `resetPassword()` is still a write). An action named for something public, or that calls `requireAdmin()` or a bare `getCurrentUser()` (`checksUser`, not `getAdmin()` or `ensureAdminInitialized()`), is left alone. `CHECKS_USER` reads how a name ends, so `checkUserInput()`, `ensureUserExists()` and `ensureUsersTable()` aren't checks. Making sure a user or a membership exists is about whoever it's handed (`OF_A_USER`): `ensureUser(authorId)` is an upsert. What a `require` or an `assert` is handed is a role, a client or the caller's id on a sample (`assertUser('SUPER_ADMIN')`, `requireUser(supabase)`), so those still count. What it keeps is left alone only if it's named for a login, a sign-up or a public form: `updatePassword` still keeps a finding. A `delete()` through a client the file shows is a write in tier (1), as it was, unless the caller's token goes with it. A value a helper returns reads as the caller's, so a request with a server's token from a helper isn't reported, and a helper that checks the user itself is: 4 of the 89 modules searched on a sample show a check. When tightening these, list every call in what it clears: `{ ...feature }` once read as a token, and `/capture` as analytics when it was a payment
- **Public-form words (server-action-auth)**: a form word (`PUBLIC_FORM_WORDS`: contact, newsletter, waitlist, feedback, leads) in an action's name or the file's path leaves the action alone, as above. If the name also says it manages what the form took in (`manages`: `updateFeedback()`, `bulkDeleteLeads()`, `setLeadStatus()`), the action is still read for what the file shows it write (`leftAlone`'s `shown`, `outwardWrite`'s `shownOnly`): a request, a file write, mail or a cloud write, with no token and no check. `MANAGES` verbs count anywhere in a name. `STARTS_MANAGING` verbs are as often nouns, so they count only where it starts: `createContactLink` isn't one. `create`, `save`, `add` and `upsert` are in neither list, since a form does those too. A helper's name and a kept finding stay as the form word has them: a variant that read those too reported 9 more files on a sample of 5,430, of which 4 check the user in a way the rule can't see (`requireProfile()`, `requireTrainerOrThrow()`, `requireAdminCapability()`, a token from `getAuthHeaders()`) and 5 can't be called from the file. The form word in a POST's URL is untouched too: switching that clause off changes no verdict on the sample. A path's form word is judged action by action (`formPath`), while an auth word in a path (`saysAuthFlow`) still leaves the whole file out. `PUBLIC_ACTION_NAMES`, the older path list, is as it was: a path with `contact`, `subscribe`, `newsletter`, `feedback`, `signup`, `login` or `register` in it clears every tier, DB writes included
- **Prisma raw queries (sql-injection)**: the line patterns can't tell `` prisma.$queryRaw`... ${id}` ``, a tagged template that sends its values as parameters, from a string built for `$queryRawUnsafe()`, so these are read from the syntax tree (`readTree`). A safe tag (`isTaggedTemplateSql`) skips every line of its template. A string built as the first argument of `$queryRawUnsafe()`, `$executeRawUnsafe()`, `$queryRaw()`, `$executeRaw()` or `Prisma.raw()` (a template with a `${}` or a `+`, in either branch of a `?:`: `branches()`, `howBuilt()`; one that takes in nothing but constants isn't built, see Constants below) is reported once, on the line the string starts on, whatever its SQL says, and the patterns don't run on its lines; a constant first argument makes its lines safe. Its severity is the call's, not `usesORM`'s, since the call is Prisma's whether or not a `package.json` lists it: critical when the string starts with a statement that takes values (`takesValues()`, read from its text, a constant's included, up to the first thing it takes in) and nothing is passed after it, a warning otherwise (values passed, `TRUNCATE`, `SET`, a string that starts with a `${}`, a `Prisma.raw()` piece, `$queryRaw()` or `$executeRaw()` called with a string, `TAG_CALLED`, which Prisma 3 and later throw on, and a query that takes in nothing but quoted names, `takesNamesOnly()`, which no parameter can carry). `Prisma.raw()` given the request's own text (`isRequestText()`; `requestTextEnd()` without a tree) is critical though nothing is built, since the tag's lines are otherwise safe and would hide it: a warning in a `?:`, which may have checked it, and nothing when the input only picks from a list (`SORTS[req.query.sort]`) or goes through a function. A name set to request input isn't followed: most are checked in between. `takesValues()` skips leading comments with a loop: a regex for it backtracked exponentially on a line of dashes. A quoted name is one between backticks, anywhere, or between double quotes where a table's name goes (`isTableName()`: after `FROM`, `JOIN`, `INTO` or `UPDATE`, or in a dotted name), because anywhere else MySQL and SQLite can read double quotes as a string. On a sample of 2,500 public files, quotes alone would have lowered 66 critical queries, 4 of them values (`VALUES ("${id}")`, `WHERE email = "${email}"`); by place it's 58, each one a table's name, which leaves 352 of 956 built queries critical. Of 60 read by hand while all were critical, 29 put a value in the text, 21 a table or column name (16 of them warnings now), 6 a piece of SQL and 4 a constant. Don't widen it to brackets (`ARRAY[${ids}]` holds values), to a column's place (`SELECT "${column}"` is a string in MySQL), or to a name the query doesn't quote. Without a tree `readText` reads the same from the text: a method, a type argument, then a template or a call, with the call's later arguments found by `passesMore()`. It reads each line once, however many matches it has. It doesn't read a `?:` argument, a constant one, or a string whose interpolation holds a regex literal with a quote in it, it doesn't tell a quoted name from a value, and it leaves the `sql`, `db.sql` and `db.query` tags to `TAGGED_TEMPLATE_PREFIX`, a line at a time. Every call that isn't Prisma's (`knex.raw()`, `db.query()`) stays with the patterns and the ORM downgrade
- **Queries handed over by name (sql-injection)**: `` const query = `... ${id}`; prisma.$queryRawUnsafe(query) ``, as Prisma's docs write their unsafe example, is followed from the call to the string (`readName`), for the same five calls. `bindNames()` gives the declaration the name refers to where the call stands and every value the file sets it to. Each string among them is a query of its own, judged as if it were written in the call (`addQuery`): reported on the line it starts on with the call's message and severity, its lines skipped by the patterns, a constant's lines safe. The order statements run in isn't read: both sides of an `if` count, a name used for one query after another gets each, and so does a string set below the call. A name handed to several calls passes its values if one of them does, as in `params.length ? run(sql, ...params) : run(sql)`, the one name on the sample whose calls differ. `+=` appends: a query is built by concatenation unless every piece is a constant, and it's one finding, where it starts, with the pieces' lines skipped. What the pieces take in is read after the string's own (`addQuery`'s `pieces`), in source order, so a value in a piece keeps a query of quoted names critical and a quote that a piece closes is closed. One that starts as `''` is a warning, since which piece comes first isn't read for the statement. If the file doesn't show a string the name starts as (a parameter, a call's result), nothing is reported and the pieces stay with the patterns. Not followed: a parameter, an import, a loop's variable, a destructured value, a property (`this.sql`), what a call returns (`build()`, `` `…`.trim() ``, `parts.join()`) and a name set to another name that holds no constant; `sql = sql + …` reads as a new string that starts with a value, so a warning. `readText` doesn't follow names: without a tree there are no scopes. On the sample of 2,500 public files, 1,029 raw calls are handed a name and 562 built strings are followed, 555 of them to the unsafe pair. The patterns reported 108 of those: 269 of the rest aren't in capitals and 155 span lines. 467 are critical, in 93 files. The first of each file was read by hand: 73 put a value in the text, 13 a piece of SQL the file builds with values in it, 5 a constant and 2 a table or column name. The seven clones hand a raw call a name 45 times, none of them a built string, so their scans don't change: measure this on a sample. `bindNames()` was checked against TypeScript's own binder on every name read as a value or declared where the rule can ask about it (an argument, a `${}`, an operand, a branch of a `?:`, an element of a list, what a loop goes over, what a name is set to): 303,194 in the sample and 842,896 in the clones, for the declaration, its values and whether it's a `const`. 91 and 44 differ, none on the `const`: in JavaScript files where TypeScript counts a CommonJS `exports` or `module`, a property set on a global (`console.warn = …`), or a `var` and a function of one name in a minified function, and once for a `var` in a `declare global` block. Repeat that check when changing it
- **Constants (sql-injection)**: `` const TABLE = 'users'; prisma.$queryRawUnsafe(`SELECT * FROM ${TABLE} WHERE active = true`) `` takes in nothing. `textsOf()` gives every text a string can be, with a NUL for each thing it takes in, and a constant is what has none: a string or number literal; a name declared with `const` whose value is a constant (`Names.constantOf`, by `bindNames()`'s `constant` flag, so by real scoping: a parameter called `table` isn't the module's `table`); a template or a `+` of constants; a `?:` between two, which is either text; and the `const` of a `for…of` loop over a list of constants (`elementsOf`): an array written in the loop, or one a `const` holds, with something in it, that the file names only to declare it, loop over it, read it (`LIST_READ`: `.length`, `.includes()`, `.map()`…) or make a type of it, and doesn't export (`namesNotOnlyRead()`). That check goes by the name alone, whichever declaration a mention is of, so a `push()` to anything called that says no: the safe direction. Constants are used twice. (a) A string that's all constants isn't built: not reported and its lines safe, in the call, in one branch of a `?:` argument, or by name (`readName`, where a name set to a constant's name now counts as a string the file shows). So are the lines that declare a constant a query takes in (`Names.constants`): the patterns reported `` const recent = `SELECT ... ${DAYS}` `` where it's declared. (b) In a string that takes in something else, a constant is its text: `takesValues()` reads the statement from the string's own text, across the pieces of a `+`, a constant and a leading comment, up to the first NUL, and `takesNamesOnly()` reads the quotes of the whole. So `` `${BASE} WHERE id = ${id}` `` is critical where a string that starts with a `${}` was a warning, and `` `SELECT * FROM "${table}" LIMIT ${PAGE}` `` is a warning. A query that can be several texts is critical if one starts with a statement that takes values and one takes in more than quoted names. Texts go together in step (`joined` for a `+`, the same in a template): the first of each, then the second of each, so `${quote}${table}${quote}`, with `quote` a `?:` between a backtick and a double quote, never reads as one quote of each. Every-way products did, and made that query critical. A name is read in its first `MAX_TEXTS` texts: without that, 26 names that are each a `?:` between the one before and itself make 2^27. What isn't a constant is one NUL, as before: a `${}` whatever it holds, a name that holds a built string, and a `?:` with a branch that takes something in, whose branches aren't read, in a `+` either. Not read: a `let` or a `var` (on the sample none that a query takes in is set once to a literal; 8 are set two or three times, each time to one); an import, whose text is out of sight (40 in capitals); a property of a `const` object (11) or of a class, a member of an enum (2); a callback's parameter over a list of constants (6); a list taken apart by its loop; and what a call returns, the `.join()` of a list of literals included (9 of the 180 lists joined into a query). Reading the first five kinds would leave 18 more critical queries of the sample with nothing but constants, 13 of them for imports in capitals. `readText` doesn't read names. On the sample of 2,500 public files, 176 of 1,920 findings go (62 critical, 114 warnings) and 13 warnings become critical; where no ORM is listed the same findings move (2 of the 176 are the patterns', so critical there). Each was read from the lines that declare what its query takes in: the 176 take in constants only, 11 of the 13 put a value in the text through a `const` the file builds from a parameter or a list of conditions it joins, 2 a number that a helper of the file coerces to an integer, read as any call's result. Switched off one at a time in a build of the final code: without the `?:`, 16 of the 176 stay; without loops, 59; with only a literal behind a `const` (no template of constants, no `?:`), 25; without the lines that declare a constant, 2; without (b), the 13. The list checks keep 2 findings: an exported list, and a list that starts as `[]`, is pushed table names read from the database and is then looped over, which an analysis written before the rule called a list of literals (`[].every()` is true). Reading a list through `.map()`, `.includes()` and `.length` clears 3 critical queries, and not taking a property or a key of the same name for the list, 1 warning. No verdict on the sample depends on how several texts go together: first text only, in step and every way give the same findings, so that part rests on its tests. Of the 198 queries the earlier readings pinned, 20 are no longer reported: 6 of the 14 labelled a constant, 8 labelled a name, 5 a value and 1 a piece of SQL, each a constant of the file in that place (a hard-coded id in a script, a fixed list of tables). The other 8 labelled a constant hold an import, a property or a call's result. The clones don't change (82 roots identical): measure this on a sample. The tests of the "a constant of the file" block append a canary, a query only the tree reads right, because a crash in `readTree` is caught and the file read from its text instead, which reports the same line for most of those tests
- **Line/column numbering**: 1-indexed throughout

### Scoring (v0.5.0)

Per-category scoring with three protections against false-positive damage:
1. **Per-rule cap**: Max 1 critical, 2 warning, 3 info deductions per rule
2. **Adjusted deductions**: critical -8, warning -2, info -0.5
3. **Diminishing returns**: After 30 points deducted in a category, halved; after 50, quartered

Overall = **weighted** average: security 40%, reliability 30%, performance 15%, ai-quality 15%. Floor at 0.

### README and AGENTS.md

The README's sample output is what prodlint prints for `tests/fixtures/readme-demo`, and its
rule tables list the registry's rules in order. `tests/readme.test.ts` checks both, so a change
to a message, a score or the rule list fails there until the README is updated: paste the
output of `node dist/cli.js tests/fixtures/readme-demo`. The fixture has no server action on
purpose, to keep it clear of the rule that changes most.

### Finding Interface (v0.5.0)

`Finding` has an optional `fix?: string` field for actionable remediation hints. All 52 rules include fix suggestions (v0.9.1).
`scan()` sets `url` on every finding (`ruleUrl()`): the rule's page on prodlint.com, so a new rule needs its page there before a release. The website's `npm run verify` checks that there's one for each.

### CLI Flags

- `--json` — Output results as JSON (ScanResult object)
- `--sarif` — Output results as SARIF 2.1.0 (for GitHub Code Scanning)
- `--summary` — Quick pass/fail verdict with top 3 critical/warning findings
- `--min-severity <level>` — Filter findings to only show critical, warning, or info and above
- `--profile <name>` — Preset: `startup` (criticals only), `balanced` (warnings+), `strict` (all including info)
- `--baseline <file>` — Only show findings not present in the baseline file
- `--baseline-save <file>` — Save current findings as a baseline snapshot (for use with `--baseline`)
- `--ignore <pattern>` — Glob patterns to ignore (repeatable)
- `--quiet` — Suppress the README badge output
- `--web` — Run site score scan (14 AI agent checks)

### Exit Codes

- 0: no critical findings among the ones shown
- 1: critical findings exist
- 2: the scan couldn't run: the path isn't a directory, an unknown `--profile`, a missing baseline file, a bad `--web` URL, or a runtime error

`--min-severity`, `--profile` and `--baseline` filter what's listed, never the scores. The pretty
and `--summary` reports say how many findings were left out (`ReportOptions.hidden`), so a
filtered scan with nothing to list doesn't read as "No issues found!".

### Site Score (`src/web-scanner/`)

`--web` and the MCP `scan-web` tool run the 14 checks in `checks.ts`: 95 points, 62 of them for
established standards, scaled to 100. prodlint.com runs a copy of that file
(`app/lib/web-scanner/checks.ts` in the website repo), and the two have to stay the same apart
from module syntax and the result type's name, or the site and the CLI score one URL
differently. `tests/web-scanner-checks.test.ts` pins the weights; change them in both repos.
A regex over fetched HTML has up to 5 MB of a stranger's text to run on, so keep it linear:
`countJsonLd` finds each tag first because one regex for the whole tag took minutes. A redirect is
closed before the next hop, since the deadline and size cap only cover the hop in progress.
The README's Site Score sample is a real run of `node dist/cli.js --web example.com`. Nothing
checks it, since it needs the network, so regenerate it when a check's name, weight or
message changes.

### GitHub Action (`action.yml`)

Composite action: installs Node 22, runs `npx -y prodlint@<this release> --json`, parses JSON, posts PR comment via `marocchino/sticky-pull-request-comment`, then fails on critical findings (`fail-on-critical`, default `true`), on a score below `threshold`, or when the scan produced no result. Both third-party actions are SHA-pinned.

- **`npx` runs from an empty folder, never from the scanned repo**, whose `.npmrc` and `node_modules` it would obey: a pull request could run code there or fake a pass. `tests/action-check.test.ts` runs the step's script with a stand-in `npx`.
- **Pass/fail is decided by `scripts/action-check.cjs`**, which also writes the `score`/`critical` outputs. Tests: `tests/action-check.test.ts`.
- **The comment never decides the check.** The comment step has `continue-on-error`: a token that can't write to pull requests (no `pull-requests: write`, or a PR from a fork) used to fail the job there and skip "Check results". When it can't post, the report goes to the job summary with a warning.

- **The scanner version is pinned, never `@latest`.** `sync-versions.cjs` bumps the pin and `verify-release.cjs` fails on drift, so pinning the action (`@v1`, a tag, a SHA) pins the code that runs in users' CI.
- **The comment is built by `scripts/action-comment.cjs`**, not inline `node -e "..."` — bash's double-quote processing once silently stripped the escaper's backslash. File paths and messages come from the scanned repo: they're flattened to one line and rendered as inline code (no autolinks, @-mentions or HTML there). Tests: `tests/action-comment.test.ts`.
- **CI doesn't run the Action**, so a change to `action.yml` is first exercised by whoever uses it. To try one, add a temporary workflow to a pull request that uses the Action once with `pull-requests: write` and once without. 0.10.8's comment step was checked that way at `@v1`.

### Adding a New Rule

1. Create `src/rules/<rule-id>.ts` implementing the `Rule` interface
2. Add to the array in `src/rules/index.ts`
3. Create `tests/rules/<rule-id>.test.ts`
4. Run `npm test` and `npm run build`

### Version Bump Checklist

A release in this repo is two commands:

```bash
npm version patch    # or minor/major
git push --follow-tags
```

From a worktree or any branch but master, push with `git push origin HEAD:master --follow-tags`.
The push's "Bypassed rule violations" notice is normal. Redirect `npm version`'s output to a
file rather than piping it: a filter that exits early kills it mid-run.

`npm version` first runs `scripts/release-notes.cjs Unreleased` (`preversion`), which stops
the bump if `CHANGELOG.md` has nothing under `[Unreleased]`. Then it fires the `version`
lifecycle hook, which runs `scripts/sync-versions.cjs` to propagate the new version into
`server.json` (both fields), `packages/prodlint-mcp/package.json` (its `version` and its `^`
range on `prodlint`), the `README.md` sample output and `--json` example, the
`tests/reporter.test.ts` fixture, and the scanner pin in `action.yml`, and to move the
`[Unreleased]` entries under the new version's heading in `CHANGELOG.md` (don't move them by
hand) — then stages them into the version commit. The script **fails loudly** if a text anchor
no longer matches exactly once, rather than silently skipping a file.
`tests/release-notes.test.ts` runs these scripts on a copy of the repo, so a moved anchor fails
its own PR instead of a release.

`verify-release.cjs` also counts how often `README.md`, `AGENTS.md`, `CONTRIBUTING.md` and the
launcher's README state the current version, and fails on a mention the sync script doesn't
bump. npm freezes a version's README, so a number written by hand is right until the next bump
and then wrong until the release after. A new mention needs an anchor in `sync-versions.cjs`
and its count in `verify-release.cjs`; 0.10.8's `--json` example was bumped by hand for want of
one.

Pushing the `vX.Y.Z` tag runs `.github/workflows/release.yml`, which verifies metadata,
builds, tests, self-scans, publishes **both** `prodlint` and the `prodlint-mcp` launcher
to npm with provenance, publishes to the **MCP registry**, then force-updates the
rolling `v1` tag, and creates the GitHub Release from the version's CHANGELOG section.

The `build` job refuses a tag whose commit isn't on master. That catches slips only, since a tag
push runs the workflow file of the tagged commit. What limits who can release is a repository
ruleset on `v*.*.*` tags. Don't make it `v*`: that would also block the job that moves `v1`.

It is four jobs, split by privilege — keep it that way:
- **`build`** (read-only token, no OIDC) runs everything that executes third-party code —
  `npm ci`, build, tests, self-scan — then `npm pack`s both packages into an artifact.
- **`publish`** (`id-token: write`) only downloads the tarballs and publishes them, plus
  the MCP registry step. Tarball publishes run no lifecycle scripts. npm is pinned, not `@latest`.
  It ends by waiting for npm to serve `prodlint`'s tarball, which can lag the version's listing
  by minutes, so `v1` never points at a scanner `npx` can't download yet.
- **`update-v1-tag`** (`contents: write`) runs nothing but git.
- **`github-release`** (`contents: write`) reads the notes with `scripts/release-notes.cjs`, in a
  step with no token, then runs nothing but `gh`. It's last, so a failure can't hurt a release
  that's already out, and `verify-release.cjs` checks the notes exist before anything publishes.
  A resume skips it if the Release exists.

**If a release run fails after npm** (MCP registry, `v1`), don't re-run it: a re-run
reuses the tagged commit's workflow file and retries the npm publishes, which npm refuses.
Resume it from master instead — the npm steps skip versions that are already published:

```bash
gh workflow run release.yml --ref master -f tag=vX.Y.Z
```

A resume only accepts the newest `vX.Y.Z` tag; resuming an older one (e.g. `v0.10.1`, which
never reached npm) would publish that old version and move `v1` backwards, so the workflow
refuses it. Only `vX.Y.Z` tags trigger a release; pushing `v1` by hand doesn't.

Every credential is OIDC — there is no `NPM_TOKEN` and no stored registry JWT:
- **npm**: trusted publishing. Both `prodlint` and `prodlint-mcp` have
  `prodlint/prodlint` + `release.yml` registered as a trusted publisher on npmjs.com.
- **MCP registry**: `mcp-publisher login github-oidc`. The pinned publisher tarball is
  SHA256-verified before it runs; bump `MCP_PUBLISHER_VERSION`/`MCP_PUBLISHER_SHA256`
  together (get the digest from the release asset's `digest` field).

**Still manual — the website repo only** (prodlint-website). If that repo's `CLAUDE.md` has a
"Version bump" section, follow it: the site then reads the version from the `prodlint` package
it depends on, and the bump is `npm install prodlint@<version>`, `npm run verify`,
`npm run build`. If it has no such section yet, the version is still typed into four files:
`app/components/animated-terminal.tsx`, `app/layout.tsx` JSON-LD `softwareVersion`,
`public/.well-known/agent-card.json` → `"version"`, and the sample output in
`app/blog/data.ts`.

**Pushing the website repo doesn't deploy it**: Vercel's Hobby plan refuses push-triggered builds
from a private org repo, so its commit status goes red. Deployment in that repo's `CLAUDE.md`
gives the route that works, a Vercel connector deployment from the Git source. Check the live
`/.well-known/agent-card.json` afterwards.

Tip: sweep the website repo with `grep -rn "<old-version>"` (excluding
node_modules/dist/package-lock/CHANGELOG). `npm run verify:release` checks this repo's
set at any time; CI runs it on every PR.

**`master` branch protection requires a check named exactly `build`.** The CI matrices
emit `build-and-test (22|24)` and `build-and-scan (18|20)`, so `ci.yml` carries a
dependent aggregator job named `build` purely to satisfy it. Removing that job silently
makes every PR unmergeable without an admin override.

**CI runs the test suite on Node 22 and 24 only; 18 and 20 build and self-scan.** vitest 5
needs Node >= 22.12, but `package.json` `engines` still promises Node >= 18 at runtime, and
the `build-and-scan` legs keep that promise exercised. Keep them while `engines` says `>=18`.

**Do not re-add `@rollup/rollup-win32-x64-msvc` as an explicit dependency.** It was a
workaround for an `os=linux` line in the machine's global `~/.npmrc`, which made npm skip
win32 native bindings on Windows. That line is gone; rollup declares all 26 platform
bindings itself at its exact version, and pinning one separately reintroduces version skew.

### npm Package

`files` includes `dist/**/*.js`, `dist/**/*.d.ts`, `action.yml` and `THIRD-PARTY-NOTICES.md`. Source maps are built but excluded from the published tarball (about 1.1 MB, 5 MB unpacked).
