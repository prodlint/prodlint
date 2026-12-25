import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join, parse, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { isInside, readProjectFile, staysInProject } from '../../src/utils/project-files.js'
import { buildProjectContext } from '../../src/utils/file-walker.js'

let dir: string
let root: string

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'prodlint-project-'))
  root = join(dir, 'repo')
  mkdirSync(root)
})

afterEach(() => {
  rmSync(dir, { recursive: true, force: true })
})

// Creating a link on Windows takes a privilege the test run may not have
const onPosix = it.skipIf(process.platform === 'win32')

describe('isInside', () => {
  it('is about folders, not how the names start', () => {
    expect(isInside(resolve('/a/repo'), resolve('/a/repo'))).toBe(true)
    expect(isInside(resolve('/a/repo'), resolve('/a/repo/src/x.ts'))).toBe(true)
    expect(isInside(resolve('/a/repo'), resolve('/a/repo/..x'))).toBe(true)
    expect(isInside(resolve('/a/repo'), resolve('/a/repo-other'))).toBe(false)
    expect(isInside(resolve('/a/repo'), resolve('/a'))).toBe(false)
    expect(isInside(parse(root).root, root)).toBe(true)
  })
})

describe('staysInProject', () => {
  it.each(['packages/*', './apps/**', 'a..b/*', '!packages/old', '{apps,packages}/*'])('keeps %s', pattern => {
    expect(staysInProject(pattern)).toBe(true)
  })

  it.each(['..', '../*', 'packages/../../x', '/usr/**', '!../x', '{..,apps}/*', 42, null])('drops %s', pattern => {
    expect(staysInProject(pattern)).toBe(false)
  })
})

describe('readProjectFile', () => {
  it('reads a file of the project', async () => {
    writeFileSync(join(root, 'package.json'), '{}')
    expect(await readProjectFile(root, 'package.json')).toBe('{}')
  })

  it('refuses a folder and a file over 1MB', async () => {
    mkdirSync(join(root, 'package.json'))
    writeFileSync(join(root, 'big.json'), ' '.repeat(1024 * 1024 + 1))
    await expect(readProjectFile(root, 'package.json')).rejects.toThrow('regular file')
    await expect(readProjectFile(root, 'big.json')).rejects.toThrow('over 1MB')
  })

  onPosix('refuses a link out of the project, and follows one inside it', async () => {
    writeFileSync(join(dir, 'private.json'), '{ "name": "private" }')
    writeFileSync(join(root, 'real.json'), '{}')
    symlinkSync('../private.json', join(root, 'package.json'))
    symlinkSync('real.json', join(root, 'tsconfig.json'))
    await expect(readProjectFile(root, 'package.json')).rejects.toThrow('outside the project')
    expect(await readProjectFile(root, 'tsconfig.json')).toBe('{}')
  })
})

describe('buildProjectContext in a hostile repo', () => {
  // Each link doubles the paths at every level: two of them never finished
  onPosix("isn't caught by links that loop", async () => {
    writeFileSync(join(root, 'package.json'), '{ "workspaces": ["**"], "dependencies": { "next": "15.0.0" } }')
    symlinkSync('.', join(root, 'l1'))
    symlinkSync('.', join(root, 'l2'))
    const started = Date.now()
    const project = await buildProjectContext(root, [])
    expect(project.declaredDependencies.has('next')).toBe(true)
    expect(Date.now() - started).toBeLessThan(3000)
  }, 10_000)

  onPosix("doesn't take dependencies from outside the project", async () => {
    mkdirSync(join(dir, 'other'))
    writeFileSync(join(dir, 'other', 'package.json'), '{ "name": "other", "dependencies": { "left-pad": "1.0.0" } }')
    writeFileSync(join(root, 'package.json'), '{ "workspaces": ["../other", "linked"] }')
    symlinkSync('../other', join(root, 'linked'))
    const { declaredDependencies } = await buildProjectContext(root, [])
    expect([...declaredDependencies]).toEqual([])
  })
})
