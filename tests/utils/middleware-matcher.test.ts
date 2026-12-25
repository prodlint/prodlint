import { describe, it, expect } from 'vitest'
import { matcherExcludesApi } from '../../src/utils/middleware-matcher.js'

const withMatcher = (...sources: string[]) => `export const config = { matcher: ${JSON.stringify(sources)} }`

describe('matcherExcludesApi', () => {
  it('reads an ordinary matcher', () => {
    expect(matcherExcludesApi(withMatcher('/dashboard/:path*'), 'middleware.ts')).toBe(true)
    expect(matcherExcludesApi(withMatcher('/((?!api|_next/static).*)'), 'middleware.ts')).toBe(true)
    expect(matcherExcludesApi(withMatcher('/((?!_next/static).*)'), 'middleware.ts')).toBe(false)
  })

  // The regex and the text it runs on both come from the repo, so they can be made to
  // backtrack for years. One that takes too long counts as a matcher that can't be read.
  it.each([
    ['nested repeats', `/:p([^!](?:[^!]+)+!)/${'a'.repeat(48)}x`],
    ['overlapping choices', `/:p((?:[^!]|[^#])+!)/${'a'.repeat(48)}x`],
  ])('gives up on a pattern that never finishes: %s', (_, source) => {
    const started = Date.now()
    expect(matcherExcludesApi(withMatcher(source), 'middleware.ts')).toBe(false)
    expect(Date.now() - started).toBeLessThan(3000)
  }, 10_000)
})
