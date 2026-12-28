import { lstat, lstatSync, readdir, realpath as realPath, realpathSync, stat as statOf } from 'node:fs'
import type { FileSystemAdapter } from 'fast-glob'
import { readFile, realpath, stat } from 'node:fs/promises'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'

// The scanned project may be someone else's: its links and globs don't get to choose what's
// read outside it.

export const MAX_FILE_SIZE = 1024 * 1024 // 1MB

/** Whether a file of the project is one that readProjectFile() refuses for its size, and not a link */
export function isTooLarge(root: string, relativePath: string): boolean {
  const stats = lstatSync(join(root, relativePath), { throwIfNoEntry: false })
  return stats !== undefined && stats.isFile() && stats.size > MAX_FILE_SIZE
}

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

/** Whether a folder of the project is really in it, and not a link to one outside */
export async function isProjectFolder(root: string, relativePath: string): Promise<boolean> {
  try {
    return isInside(await realpath(root), await realpath(resolve(root, relativePath)))
  } catch {
    return false // No such folder
  }
}

/**
 * The file system for a glob that comes from the project, for fast-glob's `fs`: it has nothing
 * outside the root. A pattern can write `..` in too many ways to spot them all, {x,..} and .{.,x}
 * among them, so this looks at where a pattern leads and not at how it's written
 */
export function projectOnly(root: string): Partial<FileSystemAdapter> {
  let real: string | undefined
  const only = <Read extends (path: never, ...rest: never[]) => void>(read: Read): Read => ((path: string, ...rest: unknown[]) => {
    const done = rest[rest.length - 1] as (error: Error) => void
    // Where it is and not what it's called: a link in the project can lead out of it
    realPath(path, (error, at) => {
      try {
        if (!error && isInside(real ??= realpathSync(root), at)) return (read as unknown as (...all: unknown[]) => void)(path, ...rest)
      } catch {
        // No such root
      }
      done(Object.assign(new Error(`${path} is outside the project`), { code: 'ENOENT' }))
    })
  }) as unknown as Read
  return { lstat: only(lstat as never), stat: only(statOf as never), readdir: only(readdir as never) }
}

/** Whether a workspace glob stays in the project: `packages/*` does, `../*` and `/usr/**` don't */
export function staysInProject(pattern: unknown): pattern is string {
  if (typeof pattern !== 'string') return false
  const glob = pattern.replace(/^!/, '')
  return !isAbsolute(glob) && !/(?:^|[\\/{},(|])\.\.(?:$|[\\/{},)|])/.test(glob)
}
