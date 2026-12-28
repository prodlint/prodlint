import { createContext, runInContext } from 'node:vm'

// work() counts what a rule does step by step. A regex is one step however long it takes, and one
// that backtracks can take years, on a file of 200 bytes. vm's timeout is the only thing that
// interrupts it.

const sandbox = createContext({ run: undefined as unknown })

/** Runs something, or throws once it has taken so many milliseconds. Its `finally` blocks don't run then */
export function withDeadline<T>(ms: number, run: () => T): T {
  sandbox.run = run
  try {
    return runInContext('run()', sandbox, { timeout: Math.max(1, Math.ceil(ms)) }) as T
  } finally {
    sandbox.run = undefined
  }
}

export const isTimeout = (error: unknown): boolean =>
  (error as { code?: string } | null)?.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT'

/**
 * How long each of many may take: `each`, until together the ones that ran out have cost `all`. After
 * that a second, which no ordinary file needs: a repo can have thousands that are made to be slow
 */
export function deadlines(each: number, all: number): { next: () => number; ranOut: (ms: number) => void } {
  let spent = 0
  return { next: () => (spent < all ? each : Math.min(each, 1000)), ranOut: ms => { spent += ms } }
}
