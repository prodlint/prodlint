// How much a rule may do on one file. A repo can be written to make a check slow in ways no one
// thought of, and what walks a tree or follows a name counts its steps here: past the limit it stops
// with an error, which the scanner reports on that file

/** Thrown by work() */
export class TooMuchWork extends Error {}

let left = Infinity
let used = 0

/** Counts a step, or a piece of work as long as several */
export function work(steps = 1): void {
  used += steps
  if ((left -= steps) < 0) throw new TooMuchWork('This file takes too much work to read')
}

/** Runs something that may take so many steps, whatever is left to what called it */
export function withLimit<T>(steps: number, run: () => T): T {
  const before = left
  left = steps
  try {
    return run()
  } finally {
    left = before
  }
}

/** The steps counted so far */
export const stepsUsed = (): number => used
