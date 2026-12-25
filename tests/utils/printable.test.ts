import { describe, it, expect } from 'vitest'
import { clip, printable, printablePath } from '../../src/utils/printable.js'

describe('printable', () => {
  it('leaves ordinary text alone', () => {
    const text = 'Package "@acme/ui" is imported — naïve café 日本語 🎉 \\n'
    expect(printable(text)).toBe(text)
  })

  it('writes out what would start a line, or drive the terminal', () => {
    expect(printable('y\n::error::forged')).toBe('y\\n::error::forged')
    expect(printable('a\r\tb')).toBe('a\\r\\tb')
    expect(printable('\u001b[2Jx')).toBe('\\u001b[2Jx')
    expect(printable('\u009b31m\u2028\u202e')).toBe('\\u009b31m\\u2028\\u202e')
  })
})

describe('printablePath', () => {
  it("doesn't let a path read as a workflow command", () => {
    expect(printablePath('::error::x/a.ts')).toBe('./::error::x/a.ts')
    expect(printablePath(' ::error::x.ts')).toBe('./ ::error::x.ts')
    expect(printablePath('app/::x.ts')).toBe('app/::x.ts')
  })
})

describe('clip', () => {
  it('marks what it cuts', () => {
    expect(clip('abcdef', 6)).toBe('abcdef')
    expect(clip('abcdefg', 6)).toBe('abcdef…')
  })
})
