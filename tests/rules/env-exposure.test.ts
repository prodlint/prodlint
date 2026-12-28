import { describe, it, expect } from 'vitest'
import { envExposureRule } from '../../src/rules/env-exposure.js'
import { makeFile, makeProject } from '../helpers.js'

describe('env-exposure rule', () => {
  const gitignore = (content: string, allFiles: string[]) =>
    envExposureRule.check(makeFile(content, { relativePath: '.gitignore' }), makeProject({ allFiles, gitignoreContent: content }))

  it("flags a .env file that .gitignore doesn't cover", () => {
    const findings = gitignore('node_modules/\ndist/', ['.env', 'src/a.ts'])
    expect(findings).toHaveLength(1)
    expect(findings[0]).toMatchObject({ severity: 'critical', message: expect.stringContaining('.env is not covered') })
    expect(gitignore('.env\n!.env', ['.env'])).toHaveLength(1)
    expect(gitignore('#.env\n.envrc\n.env.example', ['.env'])).toHaveLength(1)
    expect(gitignore('.env', ['.env', '.env.local'])[0].message).toContain('.env.local')
  })

  // create-vite and create-expo-app have no line for .env, and no .env: a brand new app failed CI
  it('says nothing about a project with no .env file', () => {
    expect(gitignore('node_modules\ndist\n*.local', ['src/main.tsx', '.env.example', '.env.production'])).toEqual([])
  })

  it.each(['.env', '.env*', '*.env', '/.env', '**/.env', '.env.*\n.env', '.e?v', '.env*.local\n.env'])('reads %j as covering .env', (content) => {
    expect(gitignore(content, ['.env'])).toEqual([])
  })

  it("reads Vite's and Next.js's lines as covering .env.local", () => {
    for (const content of ['*.local', '.env*', '.env*.local', '.env.local']) expect(gitignore(content, ['.env.local']), content).toEqual([])
  })

  it('flags a .env in a repository with no .gitignore at all', () => {
    const env = (project: object) => envExposureRule.check(makeFile('KEY=1', { relativePath: '.env' }), makeProject({ gitignoreContent: null, ...project }))
    expect(env({ isGitRoot: true })).toEqual([expect.objectContaining({ severity: 'critical', file: '.env' })])
    // A folder of a repository, whose .gitignore is further up and isn't read
    expect(env({ isGitRoot: false })).toEqual([])
    expect(env({ isGitRoot: true, gitignoreContent: '.env' })).toEqual([])
  })

  it('takes a pattern made to be slow in its stride', () => {
    const start = performance.now()
    gitignore(`${'*a'.repeat(5000)}\n`.repeat(200), ['.env'])
    expect(performance.now() - start).toBeLessThan(1000)
  })

  it('passes when .env is in .gitignore', () => {
    const file = makeFile(`node_modules/\n.env`, { relativePath: '.gitignore' })
    const project = makeProject({ envInGitignore: true })
    const findings = envExposureRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('flags server env var in client component', () => {
    const file = makeFile(
      `"use client"\nconst url = process.env.DATABASE_URL`,
      { relativePath: 'app/components/db.tsx', ext: 'tsx' },
    )
    const findings = envExposureRule.check(file, makeProject())
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('critical')
    expect(findings[0].message).toContain('DATABASE_URL')
  })

  it('allows NEXT_PUBLIC_ env vars in client components', () => {
    const file = makeFile(
      `"use client"\nconst url = process.env.NEXT_PUBLIC_API_URL`,
      { relativePath: 'app/components/api.tsx', ext: 'tsx' },
    )
    const findings = envExposureRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('allows server env vars in server components', () => {
    const file = makeFile(
      `const url = process.env.DATABASE_URL`,
      { relativePath: 'app/page.tsx', ext: 'tsx' },
    )
    const findings = envExposureRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('reports warning for non-sensitive server vars in client', () => {
    const file = makeFile(
      `"use client"\nconst val = process.env.CUSTOM_CONFIG`,
      { relativePath: 'app/components/config.tsx', ext: 'tsx' },
    )
    const findings = envExposureRule.check(file, makeProject())
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('warning')
  })

  it('skips env vars in comments', () => {
    const file = makeFile(
      `"use client"\n// process.env.DATABASE_URL`,
      { relativePath: 'app/components/db.tsx', ext: 'tsx' },
    )
    const findings = envExposureRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('skips non-ts/tsx files', () => {
    const file = makeFile(
      `"use client"\nprocess.env.DATABASE_URL`,
      { relativePath: 'readme.md', ext: 'md' },
    )
    const findings = envExposureRule.check(file, makeProject())
    expect(findings).toHaveLength(0)
  })

  it('detects multiple env vars on different lines', () => {
    const file = makeFile(
      `"use client"\nconst a = process.env.STRIPE_SECRET_KEY\nconst b = process.env.JWT_SECRET`,
      { relativePath: 'app/comp.tsx', ext: 'tsx' },
    )
    const findings = envExposureRule.check(file, makeProject())
    expect(findings).toHaveLength(2)
  })

  it("leaves NODE_ENV, and an example in the page's text", () => {
    const page = (code: string) => envExposureRule.check(makeFile(`'use client'\n${code}`, { relativePath: 'app/setup/page.tsx' }), makeProject())
    expect(page("const dev = process.env.NODE_ENV === 'development'")).toEqual([])
    expect(page('const example = `new OpenAI({ apiKey: process.env.OPENAI_API_KEY })`')).toEqual([])
    expect(page('const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY })').map(f => f.severity)).toEqual(['critical'])
  })
})
