// File names, import names and comments come from the scanned repo, and headers from the scanned
// site. Printed as they are, one with a newline can start a line of its own, which GitHub Actions
// takes for a command (`::error::`) and an AI agent for a heading, and one with an escape code can
// restyle or clear the terminal.

// Control characters (C0, DEL, C1), line separators, and the marks that reorder text
const UNPRINTABLE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g

const SHORT: Record<string, string> = { '\n': '\\n', '\r': '\\r', '\t': '\\t' }

/** One line of plain text: what can't be printed is written out, like \n or \u001b */
export function printable(text: string): string {
  return text.replace(UNPRINTABLE, c => SHORT[c] ?? `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
}

/** A path that may start a line. `::error::x.ts` gets a ./, so it doesn't read as a command */
export function printablePath(path: string): string {
  const text = printable(path)
  return /^\s*::/.test(text) ? `./${text}` : text
}

export function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max)}…` : text
}
