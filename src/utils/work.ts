// How much a rule may do on one file. A repo can be written to make a check slow in ways no one
// thought of, and what walks a tree or follows a name counts its steps here: past the limit it stops
// with an error, which the scanner reports on that file

/** Thrown by work() */
export class TooMuchWork extends Error {}

const TOO_MUCH = 'This file takes too much work to read'

let left = Infinity
let used = 0

/** Counts a step, or a piece of work as long as several */
export function work(steps = 1): void {
  used += steps
  if ((left -= steps) < 0) throw new TooMuchWork(TOO_MUCH)
}

/**
 * Runs something that may take so many steps, whatever is left to what called it. It throws when
 * that ran out, also if what it ran caught the error itself: a rule that goes on to read the lines
 * where it can't read the tree would answer as if it had looked
 */
export function withLimit<T>(steps: number, run: () => T): T {
  const before = left
  left = steps
  try {
    const result = run()
    if (left < 0) throw new TooMuchWork(TOO_MUCH)
    return result
  } finally {
    left = before
  }
}

/** After something was interrupted from outside, so that withLimit() never put its limit back */
export function forgetLimit(): void {
  left = Infinity
}

/** The steps counted so far */
export const stepsUsed = (): number => used

// For a whole scan, before each of its files gets a tenth: a repo can have thousands of slow ones.
// 28,000 files of public packages took 10,000 each, and 54 MB of bundles 3 a character
const MAX_STEPS_OF_ALL = 100_000_000
const MAX_STEPS_A_FILE = 50_000
const MAX_STEPS_A_CHARACTER = 10

/** What each of many files may take, from now on: so many steps, until together they've taken too many */
export function limitEach(steps: number, files: { content: string }[]): () => number {
  const before = used
  const all = files.reduce((sum, { content }) => sum + MAX_STEPS_A_FILE + MAX_STEPS_A_CHARACTER * content.length, MAX_STEPS_OF_ALL)
  return () => (used - before < all ? steps : steps / 10)
}
