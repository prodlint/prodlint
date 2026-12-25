import { describe, it, expect } from 'vitest'
import { inputValidationRule } from '../../src/rules/input-validation.js'
import { makeFile, makeProject } from '../helpers.js'

const project = makeProject()

describe('input-validation rule', () => {
  it('flags req.body without validation', () => {
    const file = makeFile(
      `export async function POST(req) {\n  const data = req.body\n}`,
      { relativePath: 'app/api/submit/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].message).toContain('validation')
  })

  it('flags request.json() without validation', () => {
    const file = makeFile(
      `export async function POST(request) {\n  const data = await request.json()\n}`,
      { relativePath: 'app/api/submit/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('passes when Zod validation present', () => {
    const file = makeFile(
      `import { z } from 'zod'\nconst schema = z.object({ name: z.string() })\nexport async function POST(req) {\n  const data = schema.parse(await req.json())\n}`,
      { relativePath: 'app/api/submit/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('passes when .safeParse used', () => {
    const file = makeFile(
      `export async function POST(req) {\n  const result = schema.safeParse(req.body)\n}`,
      { relativePath: 'app/api/submit/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('passes when .validate used (Yup)', () => {
    const file = makeFile(
      `export async function POST(req) {\n  await schema.validate(req.body)\n}`,
      { relativePath: 'app/api/submit/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('skips non-API files', () => {
    const file = makeFile(
      `const data = req.body`,
      { relativePath: 'src/utils/parser.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('skips routes that do not access body', () => {
    const file = makeFile(
      `export async function GET() {\n  return Response.json({ ok: true })\n}`,
      { relativePath: 'app/api/data/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('passes with inline guard clause on body', () => {
    const file = makeFile(
      `export async function POST(req) {\n  const body = await req.json()\n  if (!body.name) return Response.json({ error: 'missing' }, { status: 400 })\n}`,
      { relativePath: 'app/api/submit/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('passes with optional chain comparison', () => {
    const file = makeFile(
      `export async function DELETE(req) {\n  const body = await req.json()\n  if (body?.confirmation !== 'DELETE') return Response.json({ error: 'confirm' }, { status: 400 })\n}`,
      { relativePath: 'app/api/account/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('passes with data guard clause after request.json()', () => {
    const file = makeFile(
      `export async function POST(request) {\n  const data = await request.json()\n  if (!data.email) throw new Error('missing email')\n}`,
      { relativePath: 'app/api/signup/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('still flags when body accessed with zero validation', () => {
    const file = makeFile(
      `export async function POST(req) {\n  const body = await req.json()\n  await db.insert(body)\n}`,
      { relativePath: 'app/api/create/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('does not treat JSON.parse() as validation', () => {
    const file = makeFile([
      'export async function POST(req: Request) {',
      '  const body = await req.json()',
      '  const meta = JSON.parse(body.meta)',
      '  await db.insert({ ...body, meta })',
      '}',
    ].join('\n'), { relativePath: 'app/api/items/route.ts' })
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].line).toBe(2)
  })

  it('still counts a schema .parse() on the same file', () => {
    const file = makeFile([
      'export async function POST(req: Request) {',
      '  const body = ItemSchema.parse(await req.json())',
      '  const meta = JSON.parse(body.meta)',
      '}',
    ].join('\n'), { relativePath: 'app/api/items/route.ts' })
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('does not treat metadata/database as body/data validation', () => {
    const file = makeFile(
      `export async function POST(req) {\n  const body = await req.json()\n  if (!metadata.field) return\n  if (metadata?.type === 'premium') return\n  await db.insert(body)\n}`,
      { relativePath: 'app/api/create/route.ts' },
    )
    const findings = inputValidationRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('reads the routes of an Express or Hono app', () => {
    const check = (code: string) => inputValidationRule.check(makeFile(code, { relativePath: 'src/server.ts' }), makeProject()).map(f => f.line)
    const express = "import express from 'express'\nconst app = express()\n"
    expect(check(express + "app.post('/users', async (req, res) => { await db.users.insert(req.body) })")).toEqual([3])
    expect(check(express + "app.post('/users', async (req, res) => { await db.users.insert(User.parse(req.body)) })")).toEqual([])
    expect(check(express + "app.post('/users', async (req, res) => {\n  // TODO: validate with z.object\n  await db.users.insert(req.body) })")).toEqual([5])
    expect(check("import { Hono } from 'hono'\nconst app = new Hono()\napp.post('/users', zValidator('json', User), async (c) => { await db.users.insert(await c.req.json()) })")).toEqual([])
    expect(check("export const save = (req) => db.users.insert(req.body)")).toEqual([])
  })
})
