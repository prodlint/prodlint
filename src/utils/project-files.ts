import { readFile, realpath, stat } from 'node:fs/promises'
import { isAbsolute, relative, resolve, sep } from 'node:path'

// The scanned project may be someone else's: its links and globs don't get to choose what's
// read outside it.

export const MAX_FILE_SIZE = 1024 * 1024 // 1MB

/**
 * Whether `path` is `folder` or under it. relative() compares the way the platform does
 * (case-insensitively on Windows) and is right when the folder is a filesystem root, where
 * "folder + separator" matches nothing. Both must be absolute, and real paths where a link
 * could lead out.
 */
export function isInside(folder: string, path: string): boolean {
  const from = relative(folder, path)
  return from !== '..' && !from.startsWith('..' + sep) && !isAbsolute(from)
}

/**
 * Read a file of the project. Throws when it can't be read, when a link takes it outside the
 * root, when it's over 1MB, and when it isn't a regular file: a package.json linked to
 * /dev/stdin would wait forever.
 */
export async function readProjectFile(root: string, relativePath: string): Promise<string> {
  const path = await realpath(resolve(root, relativePath))
  if (!isInside(await realpath(root), path)) throw new Error(`${relativePath} is outside the project`)
  const stats = await stat(path)
  if (!stats.isFile()) throw new Error(`${relativePath} isn't a regular file`)
  if (stats.size > MAX_FILE_SIZE) throw new Error(`${relativePath} is over 1MB`)
  return readFile(path, 'utf-8')
}

/** Whether a workspace glob stays in the project: `packages/*` does, `../*` and `/usr/**` don't */
export function staysInProject(pattern: unknown): pattern is string {
  if (typeof pattern !== 'string') return false
  const glob = pattern.replace(/^!/, '')
  return !isAbsolute(glob) && !/(?:^|[\\/{},(|])\.\.(?:$|[\\/{},)|])/.test(glob)
}
