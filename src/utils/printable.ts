// File names, import names and comments come from the scanned repo, and headers from the scanned
// site. Printed as they are, one with a newline can start a line of its own, which GitHub Actions
// takes for a command (`::error::`) and an AI agent for a heading, and one with an escape code can
// restyle or clear the terminal.

// Control characters, line separators, and what has no shape of its own: marks that reorder text, zero
// width characters, and the "tags" that spell out text only a model can read
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu

const SHORT: Record<string, string> = { '\n': '\\n', '\r': '\\r', '\t': '\\t' }

/** One line of plain text: what can't be printed is written out, like \n or \u001b */
export function printable(text: string): string {
  return text.replace(UNPRINTABLE, c => {
    const code = c.codePointAt(0)!.toString(16).padStart(4, '0')
    return SHORT[c] ?? (code.length > 4 ? `\\u{${code}}` : `\\u${code}`)
  })
    // An older spelling of the same commands, which a runner may take anywhere in a line
    .replace(/##\[/g, '# #[')
}

/** A path that may start a line. `::error::x.ts` gets a ./, so it doesn't read as a command */
export function printablePath(path: string): string {
  const text = printable(path)
  return /^\s*::/.test(text) ? `./${text}` : text
}

export function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max)}…` : text
}
