import { describe, it, expect } from 'vitest'
import { nextServerActionValidationRule } from '../../src/rules/next-server-action-validation.js'
import { makeFile, makeProject } from '../helpers.js'

const project = makeProject()

describe('next-server-action-validation rule', () => {
  it('flags server action with unvalidated formData', () => {
    const file = makeFile([
      "'use server'",
      '',
      'export async function submit(formData: FormData) {',
      '  const name = formData.get("name")',
      '  await db.insert({ name })',
      '}',
    ].join('\n'), { relativePath: 'src/actions/submit.ts' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings).toHaveLength(1)
    // As in an API route: the code doesn't show that writing the name as it came does harm
    expect(findings[0].severity).toBe('warning')
  })

  it('allows server action with Zod parse', () => {
    const file = makeFile([
      "'use server'",
      '',
      'export async function submit(formData: FormData) {',
      '  const data = schema.parse(Object.fromEntries(formData))',
      '  await db.insert(data)',
      '}',
    ].join('\n'), { relativePath: 'src/actions/submit.ts' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('allows server action with safeParse', () => {
    const file = makeFile([
      "'use server'",
      '',
      'export async function submit(formData: FormData) {',
      '  const result = schema.safeParse(Object.fromEntries(formData))',
      '  const name = formData.get("name")',
      '}',
    ].join('\n'), { relativePath: 'src/actions/submit.ts' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('allows server action with validate()', () => {
    const file = makeFile([
      "'use server'",
      '',
      'export async function submit(formData: FormData) {',
      '  const data = validate(formData.get("name"))',
      '}',
    ].join('\n'), { relativePath: 'src/actions/submit.ts' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('does not treat JSON.parse() as validation', () => {
    const file = makeFile([
      "'use server'",
      '',
      'export async function saveCart(formData: FormData) {',
      '  const items = JSON.parse(String(formData.get("items")))',
      '  await db.insert({ items })',
      '}',
    ].join('\n'), { relativePath: 'src/actions/cart.ts' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  // React's compiled server bundles say `marking it with "use server"` in an error message
  it('ignores "use server" in a string, which is not a directive', () => {
    const file = makeFile([
      'export function explain() {',
      '  throw new Error(\'Expose it by marking it with "use server".\')',
      '}',
      'export function decode(formData) {',
      '  return JSON.parse(String(formData.get("payload")))',
      '}',
    ].join('\n'), { relativePath: 'src/lib/decode.ts' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('still reads a "use server" directive inside a function', () => {
    const file = makeFile([
      'export default function Page() {',
      '  async function create(formData: FormData) {',
      "    'use server'",
      '    await db.insert({ name: formData.get("name") })',
      '  }',
      '}',
    ].join('\n'), { relativePath: 'app/page.tsx' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings).toHaveLength(1)
  })

  it('ignores files without use server', () => {
    const file = makeFile([
      'export async function submit(formData: FormData) {',
      '  const name = formData.get("name")',
      '}',
    ].join('\n'), { relativePath: 'src/lib/form.ts' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores server actions without formData.get', () => {
    const file = makeFile([
      "'use server'",
      '',
      'export async function fetchData() {',
      '  return await db.query()',
      '}',
    ].join('\n'), { relativePath: 'src/actions/data.ts' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('includes fix suggestion', () => {
    const file = makeFile([
      "'use server'",
      'export async function submit(formData: FormData) {',
      '  const name = formData.get("name")',
      '}',
    ].join('\n'), { relativePath: 'src/actions/submit.ts' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings[0].fix).toContain('Zod')
  })

  it('skips test files', () => {
    const file = makeFile([
      "'use server'",
      'export async function submit(formData: FormData) {',
      '  const name = formData.get("name")',
      '}',
    ].join('\n'), { relativePath: 'tests/actions.test.ts' })
    const findings = nextServerActionValidationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('rates an action that checks its input by hand as info', () => {
    const severities = (check: string) => nextServerActionValidationRule.check(
      makeFile(`'use server'\nexport async function rename(formData) {\n  const name = formData.get('name')\n  ${check}\n  await save(name)\n}`, { relativePath: 'app/actions.ts' }), makeProject()).map(f => f.severity)
    expect(severities("if (typeof name !== 'string' || name.length > 80) return")).toEqual(['info'])
    expect(severities('')).toEqual(['warning'])
  })
})
