import { describe, it, expect } from 'vitest'
import { createRequire } from 'node:module'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'

interface Inputs {
  exitCode: number
  threshold: number | null
  failOnCritical: boolean
}

const require = createRequire(import.meta.url)
const SCRIPT = join(__dirname, '..', 'scripts', 'action-check.cjs')
const { failures, ignorePatterns, readInputs } = require(SCRIPT) as {
  ignorePatterns: (input: string | undefined) => string[]
  failures: (result: unknown, inputs: Inputs) => string[]
  readInputs: (env: Record<string, string | undefined>) => Inputs
}
const ACTION = readFileSync(join(__dirname, '..', 'action.yml'), 'utf8').replace(/\r\n/g, '\n')

function result(score: number, critical: number) {
  return { overallScore: score, summary: { critical, warning: 0, info: 0 } }
}

describe("the Action's inputs", () => {
  it('keeps a comma inside braces, quotes and backslashes in a pattern', () => {
    expect(ignorePatterns('**/*.{gen,spec}.js, src/it\'s.js ,, a\\b/**')).toEqual(['**/*.{gen,spec}.js', "src/it's.js", 'a\\b/**'])
    expect(ignorePatterns('')).toEqual([])
    expect(ignorePatterns(undefined)).toEqual([])
    expect(ignorePatterns('dist/**\nbuild/**')).toEqual(['dist/**', 'build/**'])
  })

  it("fails on a threshold that isn't a number from 0 to 100, instead of taking it for 0", () => {
    for (const typo of ['eighty', '80%', '-1', '101', '0x', 'NaN']) {
      expect(failures(result(100, 0), readInputs({ SCAN_EXIT_CODE: '0', INPUT_THRESHOLD: typo })), typo)
        .toEqual([expect.stringContaining('number from 0 to 100')])
    }
    expect(failures(result(100, 0), readInputs({ SCAN_EXIT_CODE: '0', INPUT_THRESHOLD: ' 80 ' }))).toEqual([])
  })
})

describe('action check', () => {
  it('fails on critical findings with the default inputs', () => {
    const inputs = readInputs({ SCAN_EXIT_CODE: '1' })
    expect(inputs).toEqual({ exitCode: 1, threshold: 0, failOnCritical: true })
    expect(failures(result(88, 2), inputs)).toEqual([expect.stringContaining('2 critical issues')])
  })

  it('passes a scan without criticals', () => {
    const inputs = readInputs({ SCAN_EXIT_CODE: '0', INPUT_THRESHOLD: '0', INPUT_FAIL_ON_CRITICAL: 'true' })
    expect(failures(result(100, 0), inputs)).toEqual([])
  })

  it('reports criticals without failing when fail-on-critical is false', () => {
    const inputs = readInputs({ SCAN_EXIT_CODE: '1', INPUT_FAIL_ON_CRITICAL: 'false' })
    expect(failures(result(88, 2), inputs)).toEqual([])
  })

  it('fails when the score is below the threshold', () => {
    const inputs = readInputs({ SCAN_EXIT_CODE: '0', INPUT_THRESHOLD: '90', INPUT_FAIL_ON_CRITICAL: 'false' })
    expect(failures(result(85, 0), inputs)).toEqual(['Prodlint score (85) is below threshold (90)'])
  })

  // It used to read as a score of 0 with no criticals, which passed by default
  it('fails when prodlint did not produce a result', () => {
    expect(failures(null, readInputs({ SCAN_EXIT_CODE: '2' }))).toEqual([expect.stringContaining('exit code 2')])
    // npx exits 1 when it can't install the package; with no result, that isn't "criticals found"
    expect(failures(null, readInputs({ SCAN_EXIT_CODE: '1' }))).toEqual([expect.stringContaining('exit code 1')])
  })

  it('is wired into action.yml, with fail-on-critical on by default', () => {
    expect(ACTION).toMatch(/^ {2}fail-on-critical:\n(?: {4}.*\n)*? {4}default: 'true'$/m)
    expect(ACTION).not.toMatch(/\|\|\s*true/)
    expect(ACTION).toContain('scripts/action-check.cjs" check')
  })

  // A token that can't write to pull requests (no `pull-requests: write`, or a fork's PR) makes
  // the comment step fail. That used to fail the check and skip "Check results".
  it("doesn't let a comment that can't be posted decide the check", () => {
    const post = /- name: Post PR comment\n((?: {6}.*\n)+)/.exec(ACTION)?.[1] ?? ''
    expect(post).toContain('id: post-comment')
    expect(post).toContain('continue-on-error: true')
    expect(ACTION).toContain("steps.post-comment.outcome != 'success'")
    expect(ACTION).toContain('>> "$GITHUB_STEP_SUMMARY"')
    // "Check results" still runs last, with no condition of its own
    const check = /- name: Check results\n((?: {6}.*\n)+)/.exec(ACTION)?.[1] ?? ''
    expect(check).not.toMatch(/^ {6}if:/m)
    expect(ACTION.indexOf('- name: Check results')).toBeGreaterThan(ACTION.indexOf('- name: Post PR comment'))
  })
})

// npx obeys the .npmrc, package.json and node_modules of the folder it runs in. The Action used to
// run it in the scanned repo, where a pull request's `node-options=--require ./evil.js` ran.
describe.skipIf(process.platform === 'win32')("the Action's scan step", () => {
  const step = /- name: Run prodlint\n(?: {6}.*\n)*? {6}run: \|\n((?: {8}.*\n|\n)+)/.exec(ACTION)?.[1].replace(/^ {8}/gm, '') ?? ''

  function runStep(inputs: { path: string; ignore?: string }) {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'prodlint-action-')))
    try {
      for (const name of ['repo/sub dir', 'temp', 'bin']) mkdirSync(join(dir, name), { recursive: true })
      const repo = join(dir, 'repo')
      writeFileSync(join(repo, '.npmrc'), 'node-options=--require ./evil.js\n')
      // Stands in for npx: records where it ran, what was there and what it was asked to do
      const npx = join(dir, 'bin', 'npx')
      writeFileSync(npx, [
        '#!/usr/bin/env bash',
        `{ pwd; ls -A | tr '\\n' ' '; echo; printf '%s\\n' "$@"; } > "${join(dir, 'log')}"`,
        `echo '{"overallScore":88,"summary":{"critical":2,"warning":0,"info":0}}'`,
        'exit 1',
      ].join('\n'))
      chmodSync(npx, 0o755)
      const run = spawnSync('bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', step], {
        cwd: repo,
        encoding: 'utf8',
        env: {
          ...process.env,
          PATH: join(dir, 'bin') + delimiter + process.env.PATH,
          INPUT_PATH: inputs.path,
          INPUT_IGNORE: inputs.ignore ?? '',
          RUNNER_TEMP: join(dir, 'temp'),
          GITHUB_OUTPUT: join(dir, 'output'),
          GITHUB_ACTION_PATH: join(__dirname, '..'),
        },
      })
      const [cwd, contents, ...args] = readFileSync(join(dir, 'log'), 'utf8').trimEnd().split('\n')
      return { repo, temp: join(dir, 'temp'), status: run.status, stderr: run.stderr, cwd, contents: contents.trim(), args, output: readFileSync(join(dir, 'output'), 'utf8') }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }

  it('runs npx in an empty folder, on the full path', () => {
    const { repo, temp, status, stderr, cwd, contents, args, output } = runStep({ path: '.', ignore: 'tests/**, *.gen.ts' })
    expect(stderr).toBe('')
    expect(status).toBe(0)
    expect(cwd.startsWith(join(temp, 'prodlint-'))).toBe(true)
    expect(contents).toBe('package.json')
    expect(args).toEqual(['-y', expect.stringMatching(/^prodlint@\d+\.\d+\.\d+$/), repo, '--json', '--ignore', 'tests/**', '--ignore', '*.gen.ts'])
    expect(output).toContain('exit-code=1')
    expect(output).toContain('critical=2')
  })

  it('hands over patterns with braces, quotes and no pattern at all', () => {
    expect(runStep({ path: '.', ignore: "**/*.{gen,spec}.js, it's.js" }).args.slice(4)).toEqual(['--ignore', '**/*.{gen,spec}.js', '--ignore', "it's.js"])
    expect(runStep({ path: '.' }).args.slice(3)).toEqual(['--json'])
  })

  it('finds a folder with a space in its name, and leaves a missing one for prodlint to report', () => {
    const { repo, args } = runStep({ path: 'sub dir' })
    expect(args[2]).toBe(join(repo, 'sub dir'))
    expect(runStep({ path: 'nope' }).args[2]).toBe('nope')
  })
})
