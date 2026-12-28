# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

## [0.12.0] - 2026-12-28

**Scan results will change.** Mostly fewer findings; a few that were wrongly let off are back. A baseline
matches by message now, and two messages changed, so save it again after updating.

### Fixed
- **Correct code that failed CI.**
  - Supabase's `getClaims()`, Clerk's `auth.protect()`, Stack Auth's `getUser({ or })` and QStash's wrapper
    count as authentication checks.
  - Webhooks verified with Clerk's `verifyWebhook()`, `webhooks.unwrap()` (OpenAI, Mux, Dodo),
    `webhooks.unmarshal()` (Paddle) and Polar's `validateEvent()` aren't reported as unverified.
  - `env-exposure` failed a brand new Vite or Expo app for not listing `.env`, with no `.env` there. It
    reports a `.env` file that `.gitignore` doesn't cover, and reads the patterns as git does.
  - `next-server-action-validation` is a warning, as `input-validation` is for the same in an API route.
  - `server-action-auth` follows a helper of the project's to its check: `await requireUser()`.
- **Open code that passed.**
  - `clerkMiddleware()` protects no route until it's told to, so a bare one no longer lowers an open
    route's finding to info.
  - `const session = await auth()` that's never used again, and an `Authorization` header that's only
    logged, were taken for a check. So was a token read with `jwt.decode()`, which verifies nothing: that's a warning.
  - A `.env` in a repository with no `.gitignore` at all scored 100. It's critical.
  - `cors-config` had it backwards: a mirrored origin with credentials lets any site read a signed-in
    user's data, and is critical. `*` with credentials is refused by browsers, and is a warning.
  - A comment in `middleware.ts` that says to add auth lowered every open route to info.
  - A route in a folder called `test`, like `app/api/test/route.ts`, was skipped by eight security rules.
- **Files that lost their findings with nothing said.** One octal escape (`"\033[0m"`), or a NestJS
  parameter decorator, made the parser give up on a file, and with it on open Express routes and injections.
  So did an invisible line separator, and a comment that ends before the code on its line. A file over 1 MB
  gets a warning that it wasn't scanned. `.mts` and `.cts` files are read.
- **Small files that held a scan up for good**, the MCP server's too: 200 bytes were enough, by a regex of
  prodlint's own that took exponential time. That and three other slow ones are fixed, and all rules
  together have 20 seconds for a file. What runs out is reported, as critical for a security rule.
- **`--baseline` hid new problems and brought back old ones.** Findings are matched by rule, file and
  message, and counted. Before, two open routes added to a file with a known one passed, and a comment at
  the top of a file made all of its findings new.
- **Advice that did harm when followed.** `hydration-mismatch` told people to add `"use client"`, which
  causes the mismatch. It reads client components now, where it happens, and leaves a time or a random
  number in a server component alone. In Clerk, Supabase and Better Auth projects the check to paste is
  that library's. The path check includes the separator, without which `../files-private` got through.
- **False alarms.** `shallow-catch` leaves a catch alone that hands its error to a function,
  `hallucinated-api` no longer reports `.hasOwnProperty()`, which exists, and `env-fallback-secret` an
  empty string.
- A folder without JavaScript or TypeScript got 100/100, "No issues found!" and a green badge. It says
  that there's nothing to score.
- `--web` and `scan-web` gave a site that was down, or that turned the scanner away, 0/100 and an F.
  They say that it didn't answer, and exit with 2.
- `prodlint-disable` for a whole file works in SQL (`--`), in `.env` files (`#`) and under a `#!` line.
- An unknown `--min-severity`, a second path and a file that isn't a baseline are errors (exit code 2).

### Added
- The report and the Action's comment say how many findings `prodlint-disable` comments silenced, since a
  pull request can bring the comment along with the problem. `suppressed` in `--json`.
- The MCP `scan` answer tells the assistant to read names and comments from the project as data. It lists
  200 criticals at most: a generated file made an answer of 11 MB.

### Changed
- **prodlint installs alone.** It brought 118 other packages, at whatever versions their ranges allowed
  that day. On 24 December one of them stopped supporting Node 18 and 20, and `yarn add prodlint` failed
  there. They're in the bundle now, with their licences in `THIRD-PARTY-NOTICES.md`: 5 MB instead of 37.
- `require('prodlint')` works on Node 20.19 and later. It type-checked before, and then failed.
- No badge is offered for a project with critical findings.

### GitHub Action
- The report is in the job summary on a push and with `comment: false`. A failed check only gave a count.
- The comment has no green tick over critical findings, lists the warnings when there are no criticals,
  and names files from the root of the repository. Two uses with different paths each have their comment.
- A `threshold` that isn't a number from 0 to 100 fails the check. `eighty` was taken for 0.
- `ignore` takes patterns with a comma inside braces, and with quotes.

## [0.11.1] - 2026-12-25

### Added
- **Every finding links to its rule's page**: `url` in `--json`, in the MCP `scan` tool's result and in
  the API's findings. The page has why it matters, code it flags and the same code fixed, and with
  `.md` added it's Markdown for an agent to read. The Action's comment links each critical finding too.

## [0.11.0] - 2026-12-25

### Added
- **Express, Hono, Fastify and Koa apps are checked.** Only Next.js routes were: an Express app with
  an open `DELETE /api/users/:id` and an unverified Stripe webhook scored 100. `auth-checks`,
  `missing-webhook-verification`, `input-validation`, `ssrf-risk` and `verbose-error-response` now
  read a server's routes in whatever file they are, `.mjs` and `.cjs` included. A check counts in
  front of a route, in an `app.use()` or a hook before it, in a plugin's options or in the handler.
  - **What a check does counts before its name.** Middleware, helpers and controllers in other files
    of the project are read, and a router is judged by where it's mounted. Where the code of a
    `requireUser()` shows no check, the finding is a warning.
  - An open route that changes something is **critical**. It's a warning where the code shows no
    effect, where it turns people away with a 401 by a check that can't be read, and where it's
    often open on purpose: `POST /users`, a checkout, a code to sign in with. It's info where a check
    may be out of sight: middleware that can't be read, a library's router.
  - `// prodlint-disable-next-line auth-checks` above a public route leaves the file's others checked.

### Fixed
- **Problems that went unseen.** **Scan results will change:** these add findings, some of them
  critical.
  - **`auth-checks`** took `// TODO: add auth()` for a check, and a check in `GET` for one in
    `DELETE`. Each handler is read on its own now, without its comments. A route was exempt when
    its path had certain letters in it: "ping" in `api/shipping`, "auth" in `api/authors`. It
    takes the whole word now, in the URL and not in the folders above it. `api/stripe/refund`,
    `portal`, `cancel` and the like aren't exempt.
  - **`server-action-auth`** took the check of one action for all of the file's. An action that
    changes something with none, next to ones that have one, is reported: `assignGroupToUser(userId,
    groupId)` in a file where another action calls `auth()`.
  - **`missing-webhook-verification`** and **`input-validation`** took a comment for the check too.
  - **`ssrf-risk`**, **`open-redirect`** and **`path-traversal`** follow request input under any name:
    `fetch(imageUrl!)` after `const { imageUrl } = await req.json()`, `res.redirect(req.query.url)`,
    `` NextResponse.redirect(`${origin}${next}`) ``, `path.join(dir, file.name)`. One that only picks
    a path on a fixed host isn't reported, nor is one in a file that checks where it goes.
  - **`insecure-cookie`** reads `(await cookies()).set()`, a store under a name, `setCookie()` and
    `document.cookie`, and names like `access_token`. `secure: process.env.NODE_ENV === 'production'`
    counts as secure.
  - **`next-public-sensitive`** knows the prefixes of Vite, Expo, Create React App, Nuxt, Gatsby and
    SvelteKit, and the keys of AI and mail services: `NEXT_PUBLIC_OPENAI_API_KEY`. Firebase's
    database URL is public by design and isn't reported.
  - **`secrets`** knows OpenRouter, Resend, xAI, webhook and restricted Stripe keys, and a generated
    value under a name like `apiKey` or `JWT_SECRET`. It reads `.env.example`, not your own `.env`.
  - **`env-fallback-secret`** reads a fallback on the next line, in a `?:` and in
    `const { JWT_SECRET = 'dev' } = process.env`. **`leaked-env-in-logs`** knows
    `console.log(process.env)`. **`verbose-error-response`** knows `err`, and an error sent whole, and
    leaves what's logged.
- **Critical findings on code that's fine.** A critical fails CI, and most of them were wrong:
  rules matched the text of a line where what matters is what the code does. On 36,104 files from
  356 npm packages, criticals went from 5,102 to 2,793 with everything in this release, and
  packages with at least one from 172 to 117. In a sample read by hand, out of 439 packages picked
  without looking at what they'd show, the wrong ones went from 194 to 77 and the real ones from 28
  to 44, missing imports left out.
  **Scan results will change:** far fewer criticals, some of them warnings now, and higher scores.
  - **`hallucinated-imports`** reported names that can't be packages: `#db`, `bun:sqlite`,
    `cloudflare:workers`, `astro:content`, `virtual:…`, `jsr:…`, `$lib`, `@utils/filePath`. It now
    also knows `server-only` in a Next.js app, `optionalDependencies`, a package importing itself,
    aliases in Vite's or webpack's config, `babel.config.js` and `deno.json`, and what Nuxt installs
    for an app (`h3`, `ufo`). A package only its `@types/…` is declared for is a warning, and so is
    a missing `import type`: nothing is imported at run time.
  - **`supabase-missing-rls`** read `CREATE TABLE IF NOT EXISTS "User"` as a table called "IF",
    RLS or not. It reads quoted names now, **so it finds quoted tables it used to miss**. It only
    runs where Supabase is used, and leaves schemas its API doesn't serve.
  - **`sql-injection`** reads what goes into a query. A constant, a number, an escaped value or a
    list of placeholders isn't reported, nor is `views = views + 1` or a regex with `DROP` in it. A
    table, a column or a piece of SQL from a variable is a warning, since no parameter can carry
    it. A value, and request input anywhere, is critical as before, also where it's put together in
    a variable, a list of conditions or a `.map()` first. A helper is read for what it does:
    `sanitizeInput()` that only trims doesn't count as escaping.
  - **`auth-checks`** knows more ways to check who's calling: `currentUser()`, `requireUser()`,
    `verifySession(req)`, `getCurrentUser()`, `checkAuth(req)` and the like, in the handler or in a
    function of the project it calls, and a secret in a header or the query that's compared. Where
    only a name says so, or a 401, the finding is lowered and not dropped. Hashing a password isn't
    a check. Each handler counts on its own. A `POST` to a public form's route (`api/contact`) is info.
  - **`unsafe-html`** leaves fixed text, constants, numbers, escaped text and an imported image's
    address. CSS the code puts together for a `<style>`, as in shadcn's chart, is info. A script
    snippet, and what a library the file imports draws (mermaid, shiki, a QR code), is a warning.
  - **`secrets`** leaves databases on `localhost`, placeholders (`[YOUR-PASSWORD]`), the examples of
    a vendor's docs and code that only names a key's header. A docs password such as
    `postgres:postgres` on another host is a warning, as is a test's own `sk_test_` key. On a
    hosted database (`….rds.amazonaws.com`, `….mongodb.net`) it's critical.
  - **`eval-injection`** leaves `redis.eval()`, puppeteer's `$eval()`, `eval()` in a string and SST's
    `new Function(stack, …)`. Code that's all in the source is a warning.
  - **`redirect-in-try-catch`** leaves a `redirect()` that returns, as Astro's, Remix's and React
    Router's do. **`env-exposure`** leaves `NODE_ENV` and examples shown in a page.
    **`client-side-auth-only`** leaves `password === ''`. **`missing-webhook-verification`** leaves
    a library's handler and a user's own webhook settings, and **`next-server-action-validation`**
    is lower for an action that checks its own input by hand.
- **Code with `?.` in it went unseen in many places.** Every rule reads `a?.b` like `a.b` now, so
  `if (!account?.id) return res.status(401)` is a check and `fetch(body?.url)` goes where
  someone sent it.
- **One file could end the whole scan.** A rule that failed on one, on an expression of thousands of
  strings for one, ended it with exit code 2 and no report. The rest is scanned now, and the rule that
  failed is reported on that file: a critical for a security rule, so a check that couldn't run still
  fails CI. That goes for a rule that needs too much work on one file, too, and `--baseline` doesn't
  hide it.
- **`--json` and `--sarif` were cut off after 64 KB in a pipe** when there were criticals.
- **A `package.json` anywhere in the scanned tree changed how every file was judged.** Framework
  detection merged the dependencies of every nested `package.json`, in a workspace or not. So an
  example app, a test fixture or an `e2e/` folder that listed an ORM lowered every
  `sql-injection` finding in the project from critical to warning, and could turn a failing
  exit code into a passing one. Its Prisma, Supabase, Lodash or Mongoose hid `hallucinated-api`
  findings everywhere, its Prisma turned `missing-transaction` on for the whole tree, and its
  rate-limiting package switched `rate-limiting` off for every API route. A file is now judged
  by the frameworks of its own package: the nearest `package.json` above it, with the packages
  above that one, its workspace, and the scanned packages it depends on.
  - **A declared workspace still shares everything**, as before: npm's and yarn's `workspaces`
    or a `pnpm-workspace.yaml`, now read below the scanned root too.
  - **A dependency on a package in the scan counts**, so where no workspace is declared, an app
    that queries through its `db` package is still judged with that package's ORM. It's a
    dependency when the app's `package.json` lists it (`"@acme/db": "workspace:*"`,
    `file:../db`), or when the app's files import it by a scoped name (`@acme/db`), as a
    hoisted workspace allows. An unscoped import isn't followed: `app`, `server` and `utils`
    are also what folders are called.
  - **A rate-limiting package covers the package that lists it**, by the same rule. A rate
    limit in the root `middleware.ts` or `proxy.ts` still covers every package.
  - **Unchanged:** what `hallucinated-imports` accepts. Any `package.json` in the tree still
    declares a package for every file.
  - **Scan results may change** for a repo with a `package.json` outside its workspace, or with
    several and no workspace: an example, a fixture, a `client/` next to a `server/`. There,
    `sql-injection` findings in code whose package lists no ORM go back to critical, the
    `hallucinated-api` and `rate-limiting` findings the other package was hiding come back, and
    `missing-transaction` stops reporting in packages that don't list Prisma. A single package,
    or a workspace scanned from its root, scans as it did. A scan that starts below a
    workspace's root sees no workspace: there, a sibling's ORM counts only through a listed
    dependency or a scoped import.
  - **For API users:** `ProjectContext.detectedFrameworks` and `hasRateLimiting` are now the
    root package's. `ProjectContext.packageScopes` is new, with the exported `PackageScope`
    type. A context built without it goes by those two, so `missing-transaction` needs
    `detectedFrameworks` to name Prisma.
- **`hallucinated-imports` reported a project's own folders as missing packages when its
  tsconfig sets `baseUrl`.** With `"baseUrl": "."`, TypeScript finds `import { Settings } from
  'src/settings'` in `./src/settings.ts` and `import Plugin from 'main'` in `./main.ts` before
  it looks in node_modules. The rule knew a tsconfig's `paths` but not its `baseUrl`, so it
  said `Package "src" is imported but not in package.json`, a critical finding that fails the
  scan. An import is now checked against what is in the `baseUrl` folder:
  - **A path** (`src/settings`, `components/Button`, `styles/global.css`) isn't a package when
    its first segment is a folder there. What it names inside that folder isn't checked: it
    can be generated, or a file the scan doesn't read.
  - **A single name** (`main`, `hooks`, `data.json`) isn't a package when it's a file there,
    with or without its extension, or a folder with an index. A folder without one isn't a
    module, and TypeScript goes on to node_modules for it, so `import config from 'config'`
    next to a `config/` folder is still reported.
  - **Anything else is reported as before.** `import x from 'lodahs'` is a missing package in
    a project that sets `baseUrl` too.
- **`hallucinated-imports` read only the root `tsconfig.json`.** In a monorepo scanned from its
  root, `apps/web/tsconfig.json` counted for nothing, and that app's `components/…` and
  `@lib/…` imports were reported. Each file is now judged by the `tsconfig.json` nearest above
  it: its `baseUrl` and its `paths`, or those of the config it `extends` by a relative path. A
  folder with a `jsconfig.json` and no `tsconfig.json` goes by that. The root config's `paths`
  still clear an import in every file, as they did.
- **A tsconfig with block comments, trailing commas or a URL wasn't read at all.** The scanner
  stripped `//` comments and parsed the rest as JSON. The file `tsc --init` writes has block
  comments, `"$schema": "https://json.schemastore.org/tsconfig"` was cut at its `//`, and a
  trailing comma isn't JSON, so such a project had no `paths` as far as the rule knew, and
  every aliased import in it was reported. A tsconfig is now read the way TypeScript reads it.
  - **Not read:** a config a package provides (`"extends": "@tsconfig/node20/tsconfig.json"`),
    `references`, and a `paths` key of `*`.
  - **Scan results may change:** fewer `hallucinated-imports` findings and a higher
    reliability score for a project with a `baseUrl`, with a tsconfig below its root, or with
    a tsconfig the scanner couldn't parse. Nothing new is reported.
  - **For API users:** `ProjectContext.tsconfigs` is new, with the exported `TsconfigScope`
    type; a context built without it is judged as before. `tsconfigPaths` is still the root
    config's `paths`.
- **`sql-injection` couldn't tell Prisma's safe raw query from its unsafe one.**
  `` prisma.$queryRaw`... WHERE id = ${id}` `` is a tagged template, and Prisma sends what it
  interpolates as parameters. `prisma.$queryRawUnsafe()` runs the string it's given. The rule
  reported both with one message, and in a project that lists Prisma it lowered both to
  warnings. It now reads Prisma's raw queries for what they are.
  - **`$queryRaw` and `$executeRaw` as a tag aren't reported**: on any receiver (`prisma`,
    `tx`, `ctx.prisma`), with or without a type argument, on one line or spread over several
    (`prisma.$queryRaw<Row[]>` with the template below it), and on every line of the template,
    where `SET views = views + 1` used to read as a concatenation. `Prisma.sql`, `Prisma.join()`
    and `Prisma.empty` inside one keep it parameterized.
  - **A string built for `$queryRawUnsafe()` or `$executeRawUnsafe()` is read from the call**:
    a template that interpolates or a `+` that isn't all literals, whatever its SQL says and
    however many lines it spans. The line patterns needed a SQL keyword in capitals on the line
    of the `${}` or the `+`, and on a sample of public code they reported 452 of 956 such
    strings. A query is reported once, on the line its string starts on, with a message that
    names the call and says what to use instead.
  - **What the call is given decides the severity, not the ORM downgrade.** Critical: a
    statement that takes values (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `WITH`, `MERGE`,
    `REPLACE`, `CALL`, `EXEC`) with none passed after it, so they can only be in its text. A
    warning: one that passes its values as parameters, where what's interpolated is a table
    name or a piece of SQL; any other statement (`TRUNCATE`, `SET`, `SAVEPOINT`, `DROP`); a
    string that starts with a value; and a query that takes in nothing but quoted names, which
    no parameter can carry (`` SELECT * FROM "${table}" ``). Whether a `package.json` lists
    Prisma changes none of it: the call is Prisma's.
  - **A quoted name is told from a value by where it is.** Between backticks it's a name
    anywhere. Between double quotes it's one where a table's name goes: after `FROM`, `JOIN`,
    `INTO` or `UPDATE`, or in a dotted name (`"public"."${table}"`). Anywhere else MySQL and
    SQLite can read double quotes as a string, so `VALUES ("${id}")` and
    `WHERE email = "${email}"` stay critical, and so does a column's name between double
    quotes (`SELECT "${column}"`). The warning still says to check the name against a fixed
    list.
  - **`$queryRaw()` and `$executeRaw()` called as a function with a built string** are
    reported too, as warnings: Prisma 3 and later throw on a string ("`$queryRaw` is a tag
    function"), and Prisma 2 ran it as written. Only the tagged template parameterizes.
  - **`Prisma.raw()` given a built string is reported wherever it is**, a tagged template
    included, whose lines are otherwise skipped. It's a warning unless it holds a whole
    statement. `Prisma.raw()` given what a call returns isn't reported, in a tagged template or
    out. Given a name, it's read as any query handed over by name is: the next entry.
  - **`Prisma.raw()` given request input is critical**, in a tagged template too:
    `Prisma.raw(req.query.sort)`, `Prisma.raw(searchParams.get('sort') ?? 'id')`. In a `?:` that
    may have checked it, it's a warning. What only looks something up by it
    (`SORTS[req.query.sort]`) isn't reported.
  - A constant handed to one of these calls is no longer reported for a `+` in its SQL.
  - **Unchanged:** which lines the patterns look at in everything that isn't Prisma's (`db.query()`,
    `knex.raw()`, `sequelize.query()`), and that an ORM lowers them. What's said of them is above. A
    file Babel can't parse is read from its text instead, which leaves an argument that's a
    `?:` or a constant, or that holds a regex literal with a quote in it, to the line patterns,
    and doesn't tell a quoted name from a value.
  - **Scan results may change for a project that uses Prisma's raw queries.** Fewer findings:
    the tagged templates. More: built strings the patterns missed, most of them warnings. In a
    project that lists Prisma, a string built for `$queryRawUnsafe()` that was a warning can be
    critical now, so a scan that exited 0 can exit 1. In one that doesn't, a built string that
    passes its values, isn't a statement that takes them, or is handed to `$queryRaw()`, goes
    from critical to a warning. A
    `--baseline` saved before this sees a query that spans lines as new where its finding moved
    to the line the string starts on.
- **`sql-injection` read a query built in a Prisma raw call, not one built on the line above
  it.** `` const query = `SELECT ... WHERE name = '${input}'` `` and then
  `await prisma.$queryRawUnsafe(query)` is how Prisma's documentation writes its example of
  what not to do. A string built into a variable was left to the line patterns, which need
  its statement in capitals on the line of the `${}`, and whose finding is a warning in a
  project that lists Prisma. On a sample of public code they reported 108 of 555 such
  strings. The rule now follows the name from the call to the string.
  - **A name is looked up as JavaScript does**: a `const`, a `let` or a `var` declared in the
    same function, in a function around it or in the module, read through a cast or
    parentheses at the call. Two functions' `query` are two names, and a parameter called
    `sql` isn't the module's `sql`. All five calls are followed: `$queryRawUnsafe()`,
    `$executeRawUnsafe()`, `$queryRaw()` and `$executeRaw()` called as functions, and
    `Prisma.raw()`.
  - **Every string the file sets the name to is a query**, reported on the line it starts on
    with the call's message, as if it were written in the call: both sides of an `if`, and
    each query of a name used for one after another. The order statements run in isn't read.
  - **A query appended to with `+=` is one query, built by concatenation** unless every piece
    is a literal. It's reported once, where it starts, and not again piece by piece.
  - **The severity is the call's, as for a string built in it**: critical for a statement
    that takes values when nothing is passed after the name, a warning otherwise, whatever
    `package.json` lists. A query that takes in nothing but quoted names is a warning here
    too, and what's appended to it counts: a value in a piece keeps it critical. A name
    handed to several calls passes its values if one of them does, as in
    `params.length ? run(sql, ...params) : run(sql)`.
  - A constant handed over by name is no longer reported for a `+` in its SQL.
  - **Not followed:** a parameter, an import, a loop's variable, a destructured value, a
    property (`this.sql`, `queries.byId`), what a call returns (`buildQuery()`,
    `parts.join(' ')`, `` `...`.trim() ``) and a name set to another name, unless that
    one holds a constant (the next entry). Nor is a query whose start the file doesn't
    show, such as a parameter with pieces appended, or anything in a file Babel can't
    parse: without a syntax tree there are no scopes to read. These stay with the line
    patterns, as before.
  - **Scan results may change for a project that hands Prisma's raw calls a query by name.**
    More findings: on the sample, 447 of those 555 strings weren't reported, 269 of them
    because their SQL isn't in capitals and 155 because it spans lines. And more critical
    ones: 467 of the 555, in 93 files. In a project that lists Prisma each was a warning or
    not reported, so a scan that exited 0 can exit 1. The first of them in each of those
    files was read by hand: 73 put a value in the query's text, 13 a piece of SQL the file
    builds with values in it, 5 a constant and 2 a table or column name. In a project that
    lists no ORM, a string handed over by name that passes its values, or isn't a statement
    that takes them, goes from critical to a warning. A `--baseline` saved before this sees
    a query that spans lines as new where its finding moved to the line the string starts
    on.
- **`sql-injection` read a constant in a query as something the query takes in.**
  `` const TABLE = 'users' `` and then
  `` prisma.$queryRawUnsafe(`SELECT * FROM ${TABLE} WHERE active = true`) `` was a critical
  finding: every `${}` and every operand of a `+` counted as taken in, whatever it held. A
  name that holds a constant is now read as its text, in a string built in one of Prisma's
  raw calls or handed to one by name.
  - **What a constant is**: a string or a number written out; a name declared with `const`
    whose value is a constant, looked up as JavaScript does, so a parameter called `table`
    isn't the module's `table`; a template or a `+` of constants (`` `${SCHEMA}.users` ``);
    a `?:` between two constants, which is either text (`${descending ? 'DESC' : 'ASC'}`);
    and the `const` of a `for…of` loop over a list of constants,
    `for (const table of ['sessions', 'tokens'])`.
  - **A query that takes in nothing but constants isn't reported**, in the call or by name,
    and the line patterns don't run on its lines. Of a `?:` argument with one such branch,
    the other branch is reported. Nor do the patterns run on the lines that declare a
    constant one of these queries takes in: `` const recent = `SELECT ... ${DAYS}` `` was
    reported where it's declared, as a query built with a `${}`.
  - **Next to something the query does take in, a constant is read as its text.** So the
    statement of `` `${BASE} WHERE id = ${id}` `` can be seen: with
    `const BASE = 'SELECT * FROM users'` it's critical, where a string that starts with a
    `${}` was a warning. And `` `SELECT * FROM "${table}" LIMIT ${PAGE}` `` takes in only a
    quoted name, so it's a warning, where `${PAGE}` counted as a value next to the name. The
    statement is read across the pieces of a `+` too, and past a comment whatever the
    comment holds, up to the first thing taken in:
    `'(' + 'SELECT id FROM users WHERE id = ' + id + ')'` and
    `` `/* for ${tenant} */ SELECT * FROM users WHERE id = ${id}` `` are critical, where
    each was a warning. A query that a `?:` makes one of two texts is critical if either
    is.
  - **A list held by a `const` counts only if the file can't add to it**: it isn't empty
    where it's declared, the file names it only to loop over it, to read it (`.length`,
    `.includes()`, `.map()` and the like) or to make a type of it, and it isn't exported. So
    `const tables = []`, `tables.push(row.name)` and a loop over `tables` is reported as
    before. The check goes by the name alone: a `push()` to anything called `tables` says
    no.
  - **Not read, and reported as before:** a `let` or a `var`, even one set once; an import,
    whatever its case, since its text is in another file; a property (`TABLES.users`,
    `config.schema`) and a member of an enum; what a call returns (`columns.join(', ')`,
    `Number(id)`); a parameter, with a default or of a `.map()` callback; a list taken
    apart by its loop (`for (const [table, column] of pairs)`); and anything in a file
    Babel can't parse, where there are no scopes to read.
  - **Scan results may change for a project that builds the queries it hands Prisma's raw
    calls from constants.** Fewer findings: on a sample of 2,500 public files that use those
    calls, 176 of 1,920 findings go, 62 of them critical, and a scan that exited 1 for such
    queries alone exits 0. Each of the 176 was read: all its query takes in is constants, a
    table from a fixed list, a lock's id, a timeout, the hard-coded id of a test. And 13
    warnings become critical, so a scan that exited 0 can exit 1: queries that start with a
    constant holding their statement and take in something else, in 11 of them a value in
    the query's text. What `package.json` lists changes none of it.
- **`hallucinated-api` reported real methods as made up.** It matched `.contains(` and
  `.flatten(` in the text of a line, so it flagged a DOM node's `.contains(node)` on any receiver
  it had no name for, IndexedDB's `objectStoreNames.contains()`, Cypress's
  `cy.get('h1').contains('About')`, zod's `parsed.error.flatten()`, a spread `...flatten(x)`
  that calls a function, and a class's own `.contains()`, such as a Bloom filter's. It now reads
  each call from the syntax tree, and leaves a call alone when the file shows the method is
  real there:
  - **by what it's made on**: a DOM node (an event's target, a ref, `querySelector()`, a value
    declared or cast as `HTMLElement`, a name like `menuEl` or `outerNode`), a DOM token or
    string list, a test runner's chain, a lodash or underscore chain, a zod error, a class
    instance, `this`, or a value of a type the project or a library declares;
  - **by its shape**: two arguments (Supabase's `.contains('tags', [tag])`, `_.contains(list, x)`),
    an object, a regex or an element handed to `.contains()`, or anything but a depth handed to
    `.flatten()` (`StyleSheet.flatten(style)`, sharp's `.flatten({ background })`);
  - **by the file**: a method the file adds to arrays or strings itself (`String.prototype.contains
    = …`), a `contains()` it defines when nothing says what the call is made on, and a call the
    code checks for first (`a.contains?.(b)`, `'contains' in a ? a.contains(b) : …`).
  - **Still reported:** an array or a string given `.contains()` or `.flatten()`, and a receiver
    nothing in the file says anything about. A value the file shows is an array or a string is
    reported whatever it's handed (`str.contains('a', 1)`).
  - **Newly reported:** a second call on a line whose first was real
    (`el.classList.contains('open') && name.contains('x')`), which the line-by-line check never
    looked at, and a deprecated `.substr()`, `.trimLeft()`, `.trimRight()` or
    `.hasOwnProperty()` on a line that starts with the `*/` of a comment, which it took for part of
    the comment. Text in strings, comments and regexes no longer counts as a call.
  - A file Babel can't parse is still checked line by line, now also leaving alone a spread,
    a Cypress or `expect()` chain, a zod error and a `.flatten()` handed something.
  - **Scan results may change:** fewer `hallucinated-api` warnings for front-end code (DOM and
    IndexedDB), Cypress specs, apps that validate with zod, Supabase queries, React Native, and
    code using lodash or underscore; a few more where a line holds two of these calls, or in
    vendored bundles whose code follows a license comment on the same line.
- **`hallucinated-api` told Obsidian plugins to replace `.contains()` with `.includes()`.**
  Obsidian adds `contains()` to arrays and strings, and its type file, `obsidian.d.ts`, declares
  it on `Array<T>` and `String`. So `tags.contains(tag)` and `path.contains('/')` work in a
  plugin, and the hint was noise. A project whose `package.json` lists `obsidian` is no longer
  told about `.contains()`, the way one that lists Lodash or Prisma isn't.
  - **Still reported there:** `.flatten()`, `.substr()`, `.trimLeft()`, `.trimRight()` and the
    rule's other methods. Obsidian adds none of them.
  - **Not covered:** a plugin with no `package.json`, or with one that doesn't list `obsidian`,
    which is mostly plugins written in plain JavaScript. `.contains()` is reported there as
    before.
  - **Scan results may change:** fewer `hallucinated-api` warnings in Obsidian plugins.
- **`sql-injection` slowed to a crawl on a long line** of SQL keywords and spaces: 13 seconds for 8 KB. Its search
  for a `+` after a statement is linear in the line now.

## [0.10.9] - 2026-12-25

### Security
- **A scanned repo could run its own code in the GitHub Action.** The Action ran `npx` inside the
  repo it scans, and npm obeys that folder's `.npmrc` and `node_modules`. A pull request could use
  either to run code on the runner, or to hand back a clean result and pass the check. The token a
  fork gets under `pull_request` is read-only, but under `pull_request_target`, or in a job with
  secrets, this was serious. The scanner now runs from an empty folder. **If npm gets its registry
  from the repo's `.npmrc`,** set `NPM_CONFIG_REGISTRY` on the job, or use the user-level `.npmrc`.
  - **`npx prodlint` by hand** has the same problem inside a repo you don't trust, and so does the
    MCP server. The README says how to run it from elsewhere, and its SARIF example now does.
- **A repo could hang the scan.** Two links to their own folder made the search for nested
  `package.json` files endless, and a `matcher` in `middleware.ts` could hold a regex that never
  finishes. Links aren't followed there now, and a matcher that takes over 250 ms counts as one
  that can't be read. A session check in `server-action-auth` that slowed to a crawl on a long
  line is linear too.
- **A repo's links and workspace globs could reach outside it.** `package.json`, `tsconfig.json`,
  the middleware and the workspaces' manifests are now read like source files: not through a link
  that leaves the project, not over 1 MB. A workspace glob like `../*` or `/usr/**` is ignored.
- **A website could hang or crash `--web` and the `scan-web` tool.** A 50 KB page that repeats an
  unclosed `<script type="application/ld+json"` took 41 seconds in one regex, and a page may be
  5 MB. A redirect to `http://%ff@host/` ended the process, and with it the MCP server. A redirect
  whose own body never ends kept downloading after the report and kept the CLI from exiting.
- **Text from a repo or a site is printed on one line, as text.** File names, import names and
  headers could carry newlines and escape codes into the terminal, a CI log, where a line that
  starts with `::error` is a command, or an AI agent's context. The pretty and `--summary` reports
  and the text the MCP tools return now write them out (`\n`, `\u001b`). `scan-web` cuts a quoted header at 200
  characters. `--json` and `--sarif` are unchanged: they always escaped them.
- **The MCP `scan` tool followed a link out of the folder it's limited to.** It now checks where
  the path really leads.
- **Dependencies:** updated `package-lock.json`, which clears every advisory against it
  (in `cross-spawn`, `hono`, `@hono/node-server` and `vite`). A fresh install already got the fixed
  versions, and prodlint doesn't load the affected code.

### Changed
- **A release needs its tag's commit to be on master.** `release.yml` checks before it builds.

## [0.10.8] - 2026-11-10

### Changed
- **The README's sample output is prodlint's output.** The block at the top was written by hand:
  its two summary lines disagreed, and it showed text the CLI doesn't print. It's now what the
  CLI prints for a six-file demo app kept in `tests/fixtures/readme-demo`, and a test fails when
  the two differ. The same test checks the rule tables against the rule registry.
- **README corrections.** `env-exposure` and `phantom-dependency` were described as different
  rules, and several other rows said more or less than the rule does. Syntax-tree analysis covers
  15 rules, not 14. New: exit codes, the shape of `--json`, `permissions` in the workflow
  example, and MCP setup for VS Code.
- **`prodlint-mcp`'s README on npm** covers setup for each client and what both tools take and
  return.
- **The MCP registry description** mentions the site-score tool as well as the code scan. The
  registry picks it up at the next release.
- **`AGENTS.md`** marked `--profile balanced` as the default. The default shows every finding.
  It also has a section for agents working on this repository.
- Dropped the `eslint-alternative` npm keyword: prodlint runs next to ESLint, not instead of it.

### Fixed
- **`server-action-auth` took `updateFeedback()` for a public form.** A form word in an action's
  name (contact, newsletter, waitlist, feedback, leads) leaves it alone, and 0.10.7 applied that
  to what goes out and stays out whatever the name's verb. So an `updateFeedback(id, …)` that
  sends a PUT with no token went unreported. An action whose name says it manages what the form
  took in is now read for what the file shows it write: a request, a file write, mail or a cloud
  write, with no token from the caller and no check before it. The verbs are `update`, `edit`,
  `delete`, `remove`, `archive`, `approve`, `assign` and the like anywhere in the name
  (`bulkDeleteLeads()`, `leadDelete()`), and `set`, `mark`, `move`, `change`, `toggle`, `bulk`,
  `import` and a few more where the name starts (`setLeadStatus()`, not `createContactLink()`).
  A form word in the file's path is read the same way, action by action: in
  `app/leads/actions.ts`, `submit()` is left alone and `remove()` isn't.
  - **Unchanged:** `createLead()`, `saveContact()` and `addSubscriber()`, since a form does those
    too. A helper named like a write and a finding that's only kept are also left as the form
    word has them: on a sample, reading those too reported more actions that do check the user,
    in ways the rule can't see, than ones that don't. A POST such an action sends to a URL with a
    form word still reads as the form's, and a file whose path has `contact`, `subscribe`,
    `newsletter` or `feedback` in it is still left out whole.
  - **Scan results may change:** a few more findings.
- **A path that isn't a directory is an error.** `prodlint ./typo` scanned nothing, printed
  100/100 and exited 0, so a mistyped path in CI passed. It now says so and exits 2.
- **`--summary` lists critical findings first.** It took the first three findings in file
  order, so three warnings in an early file pushed every critical finding out of a summary
  that said FAIL.
- **`--web` and the `scan-web` tool score a site the way prodlint.com does.** The CLI's checks
  had older weights than the site's, so the two gave one URL different scores: prodlint.com
  itself came out 86 from the CLI and 92 on the site. They share one set now, 14 checks worth
  95 points, 62 of them for established standards. **Scores from `--web` will change.** The
  checks also know the crawler names their operators document today (`OAI-SearchBot`,
  `Claude-User`, `Claude-SearchBot`, `Applebot-Extended` and more), see WebMCP tools
  registered on `document.modelContext`, and don't count an llms.txt's headings as content.
  Each check in a `scan-web` result says whether it's for an `established` standard or an
  `emerging` one.
- **The GitHub Action no longer fails because it couldn't comment.** With a token that can't
  write to pull requests (a workflow without `pull-requests: write`, or any pull request from
  a fork) the comment step failed the job, and the real pass or fail was never worked out. The
  report now goes to the job summary with a warning, and the check result stands.
- **The MCP server works when it's started in a filesystem root.** Its `scan` tool refused
  every path there.
- **A filtered scan with nothing to list no longer says "No issues found!".** When
  `--min-severity`, `--profile` or `--baseline` hides findings, the report says how many
  aren't shown. The scores always counted them.
- Counts read "1 warning" and "(1 issue)", not "1 warnings" and "(1 issues)". The site-score
  rows line up when a check's name is long. `--help` lists the exit codes.

## [0.10.7] - 2026-11-10

### Added
- **`server-action-auth` counts what goes out and stays out as a write.** A POST with no auth
  check was reported only when something unrelated in its file, like an `array.push()`, got the
  old text check's attention, so the verdict flipped on trivia. These now count by themselves,
  read per action: a request the file shows all of (`fetch()`, `axios`, `ky`, `got`, or a client
  the file makes of them), a file write from `fs`, mail to an address the caller can set
  (`sendMail()`, `resend.emails.send()`), an AWS command that writes, a key-value store's or a
  bucket's `put()`, `@vercel/blob`, and a helper imported from the project and named like a write
  (`deletePhoto()`). The message says which it read, and the fix says to remove `'use server'`
  if only server code calls it.
  - **What the file shows isn't a write doesn't count, and doesn't keep a finding next to a
    `push()` either:** a GraphQL query over POST (a `mutation` counts), a token exchange, a captcha
    check, a login or register proxy, a request carrying the caller's token, a POST that `fetch()`
    is told to cache or whose URL says it reads, analytics, a public form (contact, newsletter,
    waitlist, leads), mail to one fixed address, an account's own mail, temp files, logs and caches.
    A PUT, a PATCH or a DELETE is read by the caller's token alone: its URL names what it
    changes, so an `axios.put()` of `/contacts/:id` is reported, and an `axios.delete()` of one
    still is. A `credentials` or `withCredentials` option isn't a token, since a request the
    server makes has none of the caller's cookies to send.
  - **Left alone:** an action that calls something like `requireAdmin()` or a bare
    `getCurrentUser()`, which `AUTH_PATTERNS` doesn't know, and one named for a login, a sign-up or
    a public form. A helper that checks something else isn't a check, by how its name ends
    (`checkUserInput()`, `checkUserExists()`, `ensureUsersTable()`), and neither is making sure
    someone else exists (`ensureUser(authorId)`). One with only another auth word in its name,
    like `updatePassword()`, isn't reported for these new kinds of write, but keeps a finding it
    had before.
  - **Still only keeps a finding:** a request through an imported client (`api.post()`), since
    most of those read on a sample forward the caller's token, and a helper it doesn't count.
  - **A request to a model's host** (`api.openai.com`, `/chat/completions`) is reported as a model
    call, with a rate limit as the fix.
  - **Scan results may change:** more `server-action-auth` findings, mostly for apps with a mail or
    upload helper marked `'use server'`, or thin actions over the project's own helpers. A few
    fewer for login proxies and apps that forward a token, which were reported through something
    else. Some findings say more than `performs mutations`.
- **`server-action-auth` reports a model call with no auth check.** It spends the app's
  credits on whatever the caller sends. These count, wherever an action reaches them through
  the file's own helpers: an AI SDK function imported from the SDK (`generateText`,
  `streamText`, `streamUI`, `embed` and the like); a model client the file makes (`new GoogleGenerativeAI(key)`, `new ChatOpenAI()`); `.create()`,
  `.stream()` or `.parse()` on `*.chat.completions`, on a client the file makes, or on one
  named `openai`, `anthropic` or the like. A rate limit clears it, since that bounds the bill:
  a call on the action's path (`rateLimit(ip)`, `limiter.consume(ip)`), not the word in a
  comment or `OpenAI.RateLimitError`, and not what reads a limit or reacts to one
  (`logRateLimit()`, `isRateLimited(e)` in a catch) or a cap on concurrency (`pLimit()`).
  Middleware that calls a rate limit, and whose matcher reaches pages, lowers it to info; a
  rate-limiting package in the dependencies doesn't. An action that's public by design, on a public-named path or behind a guest guard, is told to
  add a limit, not an auth check. Many of these actions were reported before only because a
  `stream.update()` or a `.create()` read as a write, so they keep a finding, with a message that
  says what it is. Others are new: **scan results may change** for apps that call a model from a
  server action.
- **`server-action-auth` reads writes the text check never could:** Prisma's `createMany`,
  `updateMany` and `deleteMany`, Mongo's `insertOne`, `updateOne`, `deleteOne` and
  `findOneAndUpdate`, Firestore's `setDoc`, `addDoc`, `updateDoc` and `deleteDoc`, Redis's
  `hset`, `sadd`, `lpush`, `incr` and `del`, and any write with a generic
  (`kv.set<number>(key, value)`). **Scan results may change:** a few more findings.

### Fixed
- **`server-action-auth` read anything with a `.set()` or an `.update()` as a database
  write.** The check was a regex over the file's text, so `stream.update()`, a hash's
  `update()`, `array.push()`, `map.set()`, `url.searchParams.set()`, `headers.set()`,
  `axios.create()` and commented-out code all counted as mutations, and the fix told agents to
  add an auth check to them. It now reads the calls off the AST and asks what each is called
  on, from what the file defines it as. These don't count: hashes and ciphers from `crypto`;
  the `set()` and `delete()` of a `Map`, `Set`, `Headers`, `URLSearchParams`, `FormData`, `URL`
  or typed array made in the action or typed as a parameter, unless the file imports or declares
  a type of that name; a `.headers`, `.cookies` or `.searchParams` on a request,
  response or URL; `Object.create()` and `axios.create()`. A `push()` counts only on a Firebase
  reference, on a named event (`hatchet.events.push('order:created', order)`), or on an array at
  module level. So does a `Map` or `Set` at module level, where it holds the app's data, unless
  it's a cache or a rate limiter's own, by the whole word: `memories`, `attempts` and `banned`
  count. Anything else still counts, including a name defined
  out of sight or that also stands for something else, so `prisma.hash.update()` and a bare
  `stream.update()` are still reported. A word like `UPDATE` now needs to be a statement
  in one string (`UPDATE items SET`) to count by itself, so `type Op = 'INSERT' | 'UPDATE' | 'SET'`
  doesn't. A file Babel
  can't parse stays with the text check. **Scan results may change** for any app with server
  actions: mostly fewer `server-action-auth` findings.
- **Tightening that check keeps what the old one caught.** A write can be called anything:
  `clearCart()`, `bank.transferFunds()`, `guardarUsuario()`, or a POST, a file write or an
  email. So many of these aren't writes (a GraphQL read over POST, a token exchange) that none is
  reported alone, but a file the old check reported stays reported unless everything else in it
  is shown harmless: a read by its first word (`getUser`, `parseInput`, but not
  `getOrCreateUser`), a question (`canDelete`), the language's, the framework's or a query
  builder's own, or a helper whose body is in the file. A signed POST that places an order was
  only ever reported for its hash's `update()`. A call named like a read that also writes can
  still be lost.
- **A cookie write no longer counts as a mutation in `server-action-auth`.** It changes only
  the caller's own browser, and they can send any cookie they like. It's usually a locale or
  theme switch, a logout, a login or a password gate, where the fix (add an auth check) does
  nothing or breaks the action. The cost: an action that signs a session for whoever asks was
  reported only by accident before, and now isn't.
- **`server-action-auth` reported actions behind `.use(throwIfAuthenticated)`.** A `.use()`
  that turns signed-in users away marks an action for people with no session, like sending a
  sign-up code, so there's no user to check and the fix would lock out the only people who can
  call it. `throwIf` or `redirectIf` plus `Authenticated`, `LoggedIn` or `SignedIn` count, by
  the whole name (`throwIfAuthenticatedApiError` doesn't). A plain function exported next to
  such an action is still reported, and so is a model call in one. A helper in the file that only
  such an action can reach counts as its code, and so does one only an action on an auth-checking
  client can reach.
- **`server-action-auth` took a comment for an auth check, and `authorId` for one.**
  `// const session = await auth()` cleared the file, and so did `cookies().set(...)` before a
  `create({ data: { authorId } })`, or `authorName`, `authorEmail` and the like. **Scan results may change:** a few more findings.
- **The GitHub Action's `v1` tag could point at a scanner npm wasn't serving yet.** A release
  moved `v1` right after publishing, but npm lists a new version before it serves the tarball:
  0.10.6's still returned 404 over three minutes after it was listed. A run on `@v1` in that gap failed
  with "prodlint didn't finish the scan". The release now waits for the tarball before moving `v1`.

## [0.10.6] - 2026-11-01

### Fixed
- **`server-action-auth` reported actions whose auth check runs in their action client.**
  With next-safe-action, `authActionClient.inputSchema(schema).action(fn)` is checked by the
  client's `.use()` middleware, usually defined in another file, but the rule only looked
  for auth calls in the action's own file. An exported action now counts as checked when
  it's built on a client or wrapper whose name says so: an auth or session word
  (`authActionClient`, `actionWithSession`, read the way `auth-checks` reads auth wrappers),
  `protected` (`protectedAction`), or a whole name that says who may call it
  (`userActionClient`, `adminAction`, `superAdminActionClient`). So does one with an auth
  `.use()` in its own chain (`actionClient.use(authMiddleware)`). A plain `actionClient`, a
  name that says the opposite (`publicActionClient`, `optionalUserActionClient`,
  `unprotectedActionClient`) and a condition like `.use(throwIfAuthenticated)`, which turns
  signed-in users away, are still reported. So are `withSupabaseAdmin` and `adminClient`,
  which are about a service-role client. A client defined in the same file is read, so
  `createSafeActionClient()` with no `.use()` doesn't count, whatever it's called. An
  imported client can only be judged by its name: one called `authActionClient` that checks
  nothing is missed. Each export counts on its own, so a plain function exported next to a
  checked action is still reported, and a checked action's code no longer counts as a
  mutation against a read-only one. **Scan results may change** for apps that build actions
  on such clients: fewer `server-action-auth` findings.

## [0.10.5] - 2026-11-01

### Fixed
- **A Next.js 16 `proxy.ts` wasn't read as middleware, and neither was Auth.js's `auth`.**
  Next.js 16 renamed `middleware.ts` to `proxy.ts`, but prodlint only looked for auth and
  rate limiting in `middleware.(ts|js)` and `src/middleware.(ts|js)`. It now reads
  `proxy.(ts|js)` and `src/proxy.(ts|js)` the same way. In either file, Auth.js counts as
  auth now: `export { auth as proxy } from '@/auth'` (or `as middleware`, `as default`),
  `export default auth((req) => …)`, and NextAuth v4's `export { default } from
  'next-auth/middleware'`. When one of these files does auth, `auth-checks` rates unchecked
  routes info, not critical (unless its matcher leaves out /api; see below), and
  `server-action-auth` rates unchecked actions info, not warning (unless its matcher
  reaches only /api); when it rate-limits, `rate-limiting` doesn't report. That's what a
  `middleware.ts` does. Only the scanned folder's own proxy or middleware is read (at its
  root or in `src/`), so in a monorepo, scan the app's folder (`apps/web`) to have its
  proxy read. **Scan results may change** for Next.js 16 apps and apps with Auth.js
  middleware.
- **`auth-checks` downgraded API routes that the auth middleware never runs on.** When
  `middleware.ts` did auth, every unchecked route was rated info ("middleware auth detected
  — verify coverage"), whatever the middleware's `config.matcher` said. Many matchers
  leave out /api: Auth.js's documented `/((?!api|_next/static|_next/image|favicon.ico).*)`,
  dub's `/((?!api/|_next/|…).*)`, or a list of the pages the middleware guards
  (`['/dashboard/:path*']`). prodlint now reads a literal `export const config = { matcher }`
  in `middleware.ts` or `proxy.ts` and compiles it the way Next.js does. When no part of
  the matcher can reach a path under /api/, the routes there (`app/api/**/route.ts`,
  `pages/api/**`) are rated as they would be with no middleware: an unchecked mutation is
  critical again, and the message says the matcher excludes /api. Route handlers elsewhere
  keep the downgrade. A matcher that reaches any of /api (`/api/:path*`, Clerk's
  `/(api|trpc)(.*)`), one that isn't a literal, and middleware with no matcher keep
  today's rating. `ProjectContext` has a new optional field, `authMiddlewareExcludesApi`.
  **Scan results may change** for apps whose auth middleware skips /api.
- **`server-action-auth` went silent for the whole project once it found auth middleware.**
  A `middleware.ts` that mentions an auth library (`clerkMiddleware()`, Supabase's
  `updateSession`, `getToken`) turned the rule off, but that doesn't show the middleware
  guards the pages an action is posted to: `clerkMiddleware()` makes no route private by
  default, and middleware lets public pages through. Next.js's authentication guide says
  not to rely on middleware alone, and to treat server actions like public API endpoints
  that check the user themselves. So when auth middleware is detected, a mutating server
  action with no auth check of its own is now reported at info ("middleware auth detected —
  verify coverage"), the way `auth-checks` already treats API routes. Without auth
  middleware, or when its matcher reaches only /api (see below), it's still a warning.
  **Scan results may change** for apps with auth middleware: new info findings.
- **`server-action-auth` let auth middleware vouch for actions it never runs on.** An
  action is posted to the page that calls it, never to /api, so middleware whose
  `config.matcher` reaches only /api (`['/api/:path*']`, `'/api/(.*)'`) doesn't run on it.
  prodlint now reads that matcher in `middleware.ts` or `proxy.ts`, as it does for
  `auth-checks`. When no part of it can reach a path outside /api, an unchecked mutating
  action is a warning, as with no middleware, and the message says the matcher doesn't
  cover pages. A matcher that reaches any page (Auth.js's documented
  `/((?!api|_next/static|_next/image|favicon.ico).*)`, Clerk's `/(api|trpc)(.*)` next to
  a page pattern), one that isn't a literal, and middleware with no matcher keep the info
  rating above. `ProjectContext` has a new optional field, `authMiddlewareExcludesPages`.
  **Scan results may change** for apps whose auth middleware runs only on /api: new
  warnings.
- **`dead-exports` counted a Next.js 16 `proxy.ts`'s exports as dead.** Next.js 16 renamed
  `middleware.ts` to `proxy.ts`. The rule skips Next.js's special files by name, but it
  didn't know the new one, so a proxy's `proxy` and `config` exports counted toward the
  rule's threshold even though Next.js itself uses them. `proxy.(ts|tsx|js|jsx)` is now
  skipped where Next.js runs it: the scanned root, a folder with its own `package.json`
  (an app in a monorepo), or either one's `src/`. Anywhere else `proxy` is an ordinary
  module name, so a file like Supabase's `lib/supabase/proxy.ts` session helper is still
  checked.
- **`dead-exports` counted an export as used when anything anywhere imported its name.**
  Its fallback read `import { proxy } from 'valtio'`, or any `import { config } from
  './config'`, as a use of every export named `proxy` or `config` in the project, so in
  big repos it hid most dead exports. Imports are now resolved to the modules they load:
  a relative import to its file (`./utils.js` and `./utils` load `utils.ts`, `../lib` loads
  `lib/index.ts`), an alias by its path (`@/lib/utils` loads the modules whose path ends in
  `lib/utils`), and a workspace package to its module or, failing that, its folder. An npm
  package, a Node built-in or a URL uses none of the project's exports. Only when an
  import matches no scanned file does its name still count wherever it's exported.
  Re-exports are followed (`export { a } from`, `export { a as b } from`, `export * from`,
  `export * as ns from`), so what a barrel re-exports counts once something imports it
  through the barrel. Also read now: `import()` and `require()`, which may use any export
  of the module, and only `a` for `import('./x').a` or `const { a } = await import('./x')`
  (`typeof import('./x')` uses none); a template-literal ``import(`./icons/${name}`)``,
  which may load every module that fits; what a Next.js route or page re-exports, which
  Next.js imports; and a published package's entry points (`main`, `module`, `exports`,
  `bin`, read back from `dist/` to `src/`), whose exports are its API. **Scan results will
  change:** `dead-exports` counts go up where a same-named import hid dead exports, and
  down where exports are used through `import()` or a published package's entry point.
- **`dead-exports` counted the exports of Pages Router and SvelteKit routes.** Next.js
  reads a Pages Router route's exports itself (`getServerSideProps`, `getStaticProps`, an
  API route's `config`), but only the App Router's special files were skipped. Every module
  under `pages/` or `src/pages/` at an app root (the scanned root, or a folder with its own
  `package.json`) is now skipped, and so are SvelteKit's `+page`, `+layout` and `+server`
  files. A `pages/` folder anywhere else, like `components/pages/`, is still checked.
  **Scan results may change** for apps that use either.
- **`dead-exports` skipped any file named `middleware.*` or `instrumentation.*`.** Next.js
  runs them only from an app root or its `src/`, as with a Next.js 16 `proxy.ts`, so the
  names are now skipped only there, and a module like dub's
  `packages/utils/src/constants/middleware.ts` is checked. Next.js 15.3's
  `instrumentation-client.*` is skipped in the same places.
- **`dead-exports` counted the exports of Storybook stories and React Router routes.**
  Storybook reads a story file's exports itself (the default export is the meta, and each
  named export a story), and React Router reads a route module's: `loader`, `action`,
  `meta`, `links`, `ErrorBoundary` and the rest. Nothing imports either, so their exports
  counted as dead. Now `*.stories.(ts|tsx|js|jsx|mjs)` files are skipped, and so is what
  React Router's framework mode (or Remix) loads in an app: `app/root.tsx`,
  `app/entry.server.tsx`, every module under `app/routes/`, and any other module that React
  Router 7's route config, `app/routes.ts`, names (`route('about', './about.tsx')`). An app
  here is an app root (the scanned root, or a folder with its own `package.json`) that has
  `app/root.tsx`, the root route every such app has. So a Next.js app's `app/routes/`
  segment, or a server's `routes/` folder, is still checked. **Scan results may change** for
  projects with stories or React Router routes.
- **Codemod fixtures and `__mocks__` folders were checked as app code.** `isTestFile()`,
  which most rules use to skip test code, knew `__tests__/`, `test(s)/`, `fixture(s)/` and
  `mock(s)/` folders, but not jscodeshift's `__testfixtures__/` or the `__fixtures__/` and
  `__mocks__/` folders that Jest and Vitest projects keep next to their code. So a
  codemod's input and output fixtures counted toward `dead-exports` (they export `config`,
  `middleware` and `metadata` like the apps they rewrite), packages they import that the
  repo doesn't depend on were critical `hallucinated-imports`, and mock data was reported
  by `placeholder-content`. Files in those three folders are test files now: rules that
  skip test code skip them, and `hallucinated-imports` rates their unlisted packages
  warning, not critical. **Scan results may change** for repos with these folders: fewer
  findings in them, fewer criticals, and a lower `dead-exports` total.

## [0.10.4] - 2026-10-26

### Added
- The MCP `scan` tool takes `minSeverity`, `categories` and `maxFindings` (default 30), so
  an agent can ask for just the criticals, one category, or a longer list.
- Both MCP tools return structured output (`structuredContent` matching a declared
  `outputSchema`) alongside the Markdown, and declare `readOnlyHint` (`scan-web` also
  `openWorldHint`). GitHub Copilot code review only calls MCP tools marked read-only, so it
  skipped prodlint's tools before. They're now registered with the SDK's `registerTool`.

### Changed
- **Behavior change: the GitHub Action now fails when the scan finds critical issues.**
  It ignored prodlint's exit code, and `threshold` defaults to `0`, so with default inputs
  it never failed, even on criticals. The new `fail-on-critical` input defaults to `true`;
  set it to `false` to post results without failing. The Action also fails when prodlint
  doesn't produce a result, which it used to read as a score of 0 and pass. Workflows on
  `prodlint/prodlint@v1` get this when the next release moves `v1`.
- The README and AGENTS.md set up the MCP server with `npx -y prodlint-mcp`, the same
  command prodlint.com and the MCP registry entry use. It runs the same server as the old
  `npx -y -p prodlint prodlint-mcp`; the launcher ships with every release.

### Fixed
- **`auth-checks` didn't recognize auth wrappers, and rated `export const POST =` handlers
  as read-only.** A handler exported as a call to an auth helper now counts as checked: a
  helper whose name has an auth or session word (`auth(handler)`, `withApiAuthRequired`),
  or a `with*` helper imported from a module whose path has one (dub's `withWorkspace`
  from `@/lib/auth`). Other wrappers, like `withAxiom` or a generic `withMiddleware`, still
  don't. Each exported handler is checked on its own, and `OPTIONS` (CORS preflight) needs
  no check. `export const POST = async (req) => …`, bare or in a non-auth wrapper, is now a
  mutation like `export async function POST`, so with no auth and no middleware it's
  critical, not info. A handler imported from another file stays info, and so does a tRPC
  route, whose router checks auth per procedure (one written as `export async function
  POST` was critical before). Findings point at the first unchecked handler, not line 1.
  **Scan results may change**: wrapped routes are no longer reported, some info findings
  become critical, and line numbers move, so findings saved in a `--baseline` show up again.
- **The MCP `scan` tool could leave out every critical finding.** It listed the first 30
  findings in file order, so a folder of info findings that sorted first (say, `aaa/`
  full of placeholder text) pushed the criticals out of the response; the summary
  counted them, but the agent never saw where they were. Findings are now listed most
  severe first, and every critical is listed even past `maxFindings`.
- **`hallucinated-api` told agents to replace DOM `.contains()` with `.includes()`.**
  `classList.contains('open')` and `ref.current.contains(event.target)` are real DOM calls,
  and `DOMTokenList` and `Node` have no `.includes()`, so the hint broke working code.
  Token lists, React refs, the document and node arguments like event targets are now
  recognized, and the hint for the rest says `.includes()` is for arrays and strings.
- **`unsafe-html` flagged HTML sanitized with `DOMPurify.sanitize()`, its own fix.** An
  `__html` value or `innerHTML` assignment that is a sanitizer call (`DOMPurify.sanitize`,
  `sanitizeHtml`, `xss`), or a variable set from one, is no longer reported. HTML that is
  only partly sanitized still is.
- **`secrets` reported Supabase anon keys as service role keys (critical).** It now reads
  the JWT's `role` claim. The anon key is public by design, so it isn't reported; a
  `service_role` key still is, and any other HS256 JWT is reported as a hardcoded JWT.
- **`redirect-in-try-catch` flagged Express `res.redirect()`, and redirects in catch
  blocks.** Only a bare `redirect()` in a try block whose catch swallows it is reported now.
  `res.redirect()` and `NextResponse.redirect()` return rather than throw; a redirect in a
  catch block or a try/finally propagates; and a catch that re-throws redirect errors
  (`unstable_rethrow(e)`, a `NEXT_REDIRECT` check, `throw e`) lets it through. The rule now
  reads try/catch blocks from the AST, so a one-line catch no longer leaves the rest of
  the file "inside" the try.
- **`phantom-dependency` flagged real packages.** Every name on its hallucinated-package
  list was checked against the npm registry, and `gpt-tokenizer`, a maintained package,
  is gone. `crypto-js`, `fast-glob` and other established packages no longer trip the
  `-js` and vanity-prefix name checks. A listed package now gets the package usually meant
  ("did you mean `@supabase/supabase-js`?"), not a hint to add a package already declared.
- **`dead-exports` reported exports that are imported.** Imports were read line by line, so
  a multi-line `import { … } from` didn't count, and neither did `import D, { a } from` or
  `import * as ns from`.
- **`next-public-sensitive` never checked `.env` files.** The scanner gave `.env` no
  extension and `.env.local` the extension `local`, neither of which the rule listed.
  Dotenv files now get the extension `env`, and `#` comments in them are skipped. **Scan
  results may change**: `NEXT_PUBLIC_*SECRET*`-style names in env files are now critical.
- **`supabase-missing-rls` ignored RLS enabled in another migration.** Its cross-file
  check was a no-op, so a table created in one migration and protected in a later one got
  a critical. RLS statements are now collected from every SQL file, including the quoted
  (`"public"."profiles"`), `IF EXISTS` and `ONLY` forms. Project-level findings in a
  scanned file now honor its `prodlint-disable` comments, so these can still be suppressed.
- **Unrelated text satisfied `input-validation`, `next-server-action-validation`,
  `auth-checks` and `server-action-auth`.** `JSON.parse()` (or `Date.parse()`,
  `URL.parse()`) no longer counts as validation. An outgoing `Authorization` header, such
  as one sent to OpenAI, no longer counts as an auth check; reading the request's own
  header still does. "session" anywhere in a server action, such as a `sessionId` form
  field, no longer counts as auth; a session lookup (`verifySession()`,
  `getIronSession()`), a session cookie read or a session guard does. The two server
  action rules also take `'use server'` as a directive only where it starts a line, so a
  file that just mentions it (React's compiled server bundles do, in an error message)
  isn't a server action. **Scan results may change** for routes and actions that only
  passed this way.
- **SARIF output didn't validate against the 2.1.0 schema.** Each result's `fixes` lacked
  the required `artifactChanges`. prodlint's fix hints are prose, not edits, so they now go
  in the result's `properties.fix`.

## [0.10.3] - 2026-10-26

### Added
- An end-to-end test that drives the built MCP server over stdio, the way a client
  does: the handshake, the tool list, a real scan, input validation, and the
  working-directory and private-host refusals (702 tests total).

### Changed
- The GitHub Action sets up Node with `actions/setup-node` v7.1.0, still pinned by
  commit SHA. Also routine updates: `@babel/parser` 7.29.9 and `@types/node` 26.6.5.

### Fixed
- **0.10.2's first release run didn't reach the MCP registry.** It registered the server
  seconds after `npm publish`, while npm was still processing the new version. The
  release workflow now waits until npm serves the version and retries the registry, and
  a run that failed after npm can be resumed for its tag.
- **`shallow-catch` flagged catch blocks that return an error over several lines.** It
  only saw a returned error when `return` and the error were on the same line, so a
  server action's multi-line `return { success: false, error: e.message }`, or an MCP
  tool's `{ content, isError: true }` result, was reported as "Empty catch block". The
  whole returned value is now read, and it counts when it carries an error (`error`,
  `isError`, `Error: ...`), a `status`, a `Response`, or the caught error itself
  (`Promise.reject(e)`). `err` has to start a word, so `dateOverrides` doesn't count.
- **`shallow-catch` said "Empty catch block" about blocks that weren't empty.** A block
  that swallows its error, like `catch { return null }`, now gets "Catch block swallows
  the error"; "Empty catch block" is kept for blocks with no statements. Commented-out
  code no longer counts as handling, so `catch (e) { /* console.error(e) */ }` is
  reported as empty, and a single-line catch is judged on its own body, not the whole line.

## [0.10.2] - 2026-10-26

### Fixed
- **0.10.1 never reached npm or the MCP registry.** The release workflow passed its
  tarball to `npm publish` as `release/prodlint-0.10.1.tgz`, which npm read as the GitHub
  repo `release/prodlint-0.10.1.tgz`. It now passes `./release/...`. 0.10.2 ships
  everything listed under 0.10.1 below.

### Changed
- Dependencies refreshed to clear all 13 `npm audit` findings (`npm audit`: 0
  vulnerabilities): `@modelcontextprotocol/sdk` 1.32.2, `zod` 4.6.7, transitive
  dependencies of the SDK and the build tools, and vitest 3 → 5 (dev-only).
- CI runs the test suite on Node 22 and 24, since vitest 5 needs Node 22.12 or later.
  Node 18 and 20, which prodlint still supports at runtime, build and self-scan.

## [0.10.1] - 2026-10-25

_Tagged but never published: the release workflow failed before `npm publish`
succeeded, so 0.10.1 is not on npm or the MCP registry, and the GitHub Action's
`v0.10.1` tag runs a version that doesn't exist. Use 0.10.2 (or the Action's `v1`)._

### Security
- **`--web` and the MCP `scan-web` tool could be pointed at private hosts.** The guard
  only compared the hostname string, so IPv4-mapped IPv6 (`[::ffff:127.0.0.1]`,
  `[::ffff:169.254.169.254]`), NAT64, `localhost.`, `*.localhost` and hostnames that
  resolve to private addresses all got through, and redirects were followed before the
  final URL was checked. Every resolved address is now checked at connect time (which
  also covers DNS rebinding), and redirects are followed by hand with each hop re-checked.
- **The GitHub Action always ran `prodlint@latest`**, so pinning the action to a tag or
  commit SHA didn't pin the scanner that ran in your CI. Each action release now runs its
  matching prodlint version, and `setup-node` and `sticky-pull-request-comment` are
  pinned by commit SHA.
- **PR comment markdown injection.** A crafted import name or file path in a pull request
  could add headings, @-mentions or HTML to the bot's comment: newlines weren't stripped,
  and bash quoting had dropped the backslash from the escaper. The comment is now built by
  `scripts/action-comment.cjs`, which flattens untrusted text to one line and renders it
  as inline code.
- **Release workflow split by privilege.** `npm ci` and the test suite ran in the same job
  that held the npm publishing (OIDC) token and repo write access. They now run in a
  read-only `build` job; publishing only sees the packed tarballs, and npm is pinned
  instead of `@latest`.

### Fixed
- **`--web` refused legitimate sites whose names start with "fc" or "fd"** (fdic.gov,
  fcc.gov, fd.io) as private hosts. The IPv6 unique-local check ran against every
  hostname, not just IP literals.
- **`--web` could hang indefinitely.** The request timeout was cleared before the body was
  read, so a server that trickled its response stalled the scan, or an MCP tool call,
  forever. One deadline now covers connect, redirects and body, and bodies are capped at 5 MB.

### Changed
- The GitHub Action runs on Node 22 (Node 20 is end-of-life).
- The Action's PR comment shows finding messages as inline code.
- `--web` fetches the homepage once instead of twice.

## [0.10.0] - 2026-08-09

### Fixed
- **`prodlint-mcp` served a months-old scanner.** The launcher package was published
  once as 0.3.1 depending on `prodlint@^0.3.1`, a range that capped installs at 0.3.x.
  Since the documented MCP setup was `npx -y prodlint-mcp`, everyone following the docs
  ran a February build. The launcher now lives in `packages/prodlint-mcp`, is versioned
  in lockstep with the scanner, and publishes from the same release workflow.
- **`server.json` built an invalid command.** It passed `prodlint-mcp` as a
  `packageArgument`, but those are arguments to the *server*, not the runtime — producing
  `npx prodlint prodlint-mcp`, i.e. the CLI trying to scan a directory named
  `prodlint-mcp`. The package identifier now points at the launcher.
- **False-positive `hallucinated-imports` in nested packages.** `buildProjectContext`
  only merged nested manifests when a `workspaces` field declared them, so a plain
  nested package had every import flagged critical. Nested manifests are now always
  collected (node_modules excluded, unparseable files skipped). **Scan results may
  change**: projects with non-workspace subpackages will lose spurious criticals.

### Changed
- MCP setup docs now use `npx -y -p prodlint prodlint-mcp`, which resolves the server
  straight from the scanner package.
- Releases publish via **npm trusted publishing (OIDC)** with provenance attestation —
  no `NPM_TOKEN`. The MCP registry publish is automated the same way. Previously no
  published version carried provenance, because the release workflow had never
  succeeded.
- Dependencies updated to clear all advisories (`npm audit`: 0 vulnerabilities).
- Dropped the `@rollup/rollup-win32-x64-msvc` pin; rollup declares its own platform
  bindings at matching versions, and the explicit pin forced a version mismatch.

### Added
- `scripts/verify-release.cjs` — validates version and `mcpName`/`server.json`
  consistency; runs in CI on every PR and before publish.
- `scripts/sync-versions.cjs` — wired to the `version` lifecycle hook so
  `npm version <bump>` propagates every hardcoded version string in the repo.
- 5 tests covering nested-package dependency discovery (623 total).

## [0.9.5] - 2026-06-29

### Changed
- MCP registry namespace moved from the personal `io.github.Anthony-Marcovecchio/prodlint`
  to the org `io.github.prodlint/prodlint`.

## [0.9.4] - 2026-06-29

### Added
- Secrets detection expanded from 12 to 24 patterns: Anthropic (`sk-ant-api`/`admin`),
  Google API keys and OAuth, Slack tokens and webhooks, GitLab, npm, Hugging Face,
  Groq, Supabase `sb_secret_`, PEM private keys, and database connection strings.

## [0.9.3] - 2026-06-29

### Changed
- Dependency security fixes.

### Added
- `npm run audit:supply-chain` — flags non-npmjs registry URLs and missing integrity
  hashes in the lockfile.

## [0.9.2] - 2026-02-27

### Added
- **`--sarif`** flag — SARIF 2.1.0 output for GitHub Code Scanning integration
- **`--summary`** flag — quick pass/fail verdict with top 3 critical/warning findings
- **`--profile <name>`** flag — presets: `startup` (criticals only), `balanced` (warnings+), `strict` (all)
- **`--baseline <file>`** flag — only show findings not present in a saved baseline
- **`--baseline-save <file>`** flag — save current findings as a baseline snapshot
- `reportSummary()` and `reportSarif()` exported from programmatic API
- MCP `scan` tool now includes fix hints in output
- 17 new tests: 10 reporter unit tests + 7 CLI integration tests (597 total)

## [0.9.1] - 2026-02-26

### Changed
- Improved detection for secrets, env fallbacks, and `console.log`.

## [0.9.0] - 2026-02-21

### Added
- **Fix hints on all 52 rules** — every finding now includes an actionable `fix` field with remediation guidance
- CLA (Contributor License Agreement)

### Changed
- `cors-config`: wildcard origin (`*`) combined with `credentials: true` escalated to critical severity
- `missing-abort-controller`: now detects axios calls without timeout configuration
- CI hardening and dependency updates
- MCP server path boundary validation strengthened

## [0.8.1] - 2026-02-21

### Fixed
- `hydration-mismatch`: reduced false positives
- `dead-exports`: reduced false positives

## [0.8.0] - 2026-02-20

### Added
- **Site Score** (`--web` flag) — scan any deployed website for AI agent-readiness, 14 checks scored 0-100
- Checks: robots.txt AI directives, llms.txt, ai.txt, TDMRep, A2A AgentCard, WebMCP tools, HTTP Signatures (RFC 9421), AI-Disclosure header, Content-Usage directives, structured data, OpenGraph, sitemap, page speed
- `npx prodlint --web example.com` and `--web --json` for JSON output
- `secrets` rule: OpenAI API key detection
- Pretty terminal report for site score results (`reportWebPretty`)
- Site Score grades: A+ (95-100) through F (0-29)

## [0.7.1] - 2026-02-20

### Fixed
- CI: suppress `eval-injection` self-detection in rule source (failing since v0.6.0)
- `shallow-catch`: single-line catch bodies (`catch { toast.error(...) }`) no longer falsely flagged as empty

## [0.7.0] - 2026-02-19

### Changed
- Migrated 9 rules from regex-only to AST analysis with regex fallback: `shallow-catch`, `open-redirect`, `ssrf-risk`, `path-traversal`, `jwt-no-expiry`, `unsafe-html`, `hydration-mismatch`, `missing-transaction`, `leaked-env-in-logs`
- `hallucinated-imports`: AST-first code path eliminates template literal false positives; regex fallback when AST unavailable
- `getImportSources()` return type changed from `string[]` to `{ source: string, line: number }[]`; now handles dynamic `import()` calls
- Total AST-based rules: 12 of 52

### Added
- **Monorepo workspace support**: `buildProjectContext()` detects npm/yarn `workspaces` field and `pnpm-workspace.yaml`, merges workspace package names and deps into `declaredDependencies` — eliminates ~20k false positives in monorepos
- `shallow-catch`: recognizes toast notifications (`toast.error()`, `toast({...}`), Sentry (`captureException()`, `captureMessage()`), structured loggers (`logger.error()`, `log.error()`), error utilities (`handleError()`, `reportError()`, etc.), Express middleware (`next(err)`), and Next.js `notFound()` as proper error handling
- `isScriptFile()`: now matches standalone script filenames (`seed.ts`, `migrate.ts`, `setup.ts`, `deploy.ts`, etc.) regardless of directory
- 4 new AST helpers: `isUserInputNode()`, `isStaticString()`, `findUseEffectRanges()`, `subtreeContains()`
- 37 new tests (562 total)

### Fixed
- `hallucinated-imports`: import-like text inside template literals no longer flagged (AST path)
- `shallow-catch`: single-line catch bodies (`catch { toast.error(...) }`) no longer incorrectly detected as empty
- `shallow-catch`: `}` inside template literal expressions no longer breaks catch body detection
- `open-redirect`: `redirect("/dashboard")` no longer flagged (static string is safe)
- `ssrf-risk`: `fetch("https://api.example.com")` no longer flagged; "allowlist" in comments no longer suppresses direct user input findings
- `path-traversal`: "sanitize" in comments no longer suppresses direct user input findings
- `jwt-no-expiry`: multi-line options beyond 5-line window now correctly detected
- `unsafe-html`: multi-line `JSON.stringify` beyond 2-line window now detected; `dangerouslySetInnerHTML` in object literals now detected
- `hydration-mismatch`: complex nested useEffect callbacks now precisely excluded via AST ranges
- `missing-transaction`: writes in separate functions no longer flagged (scoped by enclosing function)
- `leaked-env-in-logs`: `console.log("process.env.FOO is set")` no longer flagged (string literal, not actual env access)

## [0.2.2] - 2026-02-16

### Changed
- Set homepage to prodlint.com
- Expand npm keywords for better discoverability (cursor, copilot, cli, scanner)
- Exclude source maps from npm package (tarball 65KB → ~35KB)
- Add GitHub Action, MCP server, and example output to README
- Add SECURITY.md, CODE_OF_CONDUCT.md, CHANGELOG.md, PR template

## [0.2.1] - 2026-02-15

### Security
- Fix GitHub Action script injection via `${{ inputs }}` interpolation
- Fix symlink traversal allowing reads outside project root
- Fix markdown injection in PR comments via file paths
- Fix GITHUB_OUTPUT injection via unsanitized score values
- Sanitize error output to prevent stack trace leakage
- Add path containment check using realpath

### Fixed
- Add `zod` as explicit dependency (was phantom dependency via MCP SDK)
- Handle `\r`-only line endings correctly
- Use `mktemp` for temp files in GitHub Action

## [0.2.0] - 2026-02-15

### Added
- MCP server (`prodlint-mcp`) for Cursor, Claude Code, Windsurf
- GitHub Action with PR comments, threshold enforcement, and score output
- `unsafe-html` rule (dangerouslySetInnerHTML, innerHTML)
- `sql-injection` rule (template literal SQL queries)
- `// prodlint-disable` and `// prodlint-disable-next-line` suppression
- Block comment awareness across all rules
- Middleware auth detection (Clerk, NextAuth, Supabase)
- TypeScript path alias support
- Route exemptions (auth, webhook, health, cron)
- Programmatic API (`import { scan } from 'prodlint'`)

## [0.1.0] - 2026-02-15

### Added
- Initial release
- 9 rules: secrets, hallucinated-imports, error-handling, input-validation, rate-limiting, env-exposure, auth-checks, cors-config, ai-smells
- CLI with `--json`, `--ignore`, `--help`, `--version`
- 0-100 scoring across 4 categories
- Pretty terminal output with colored bar charts
