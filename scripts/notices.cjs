#!/usr/bin/env node
// Writes THIRD-PARTY-NOTICES.md: the licence of every package whose code ends up in dist/.
// Their licences ask for that, and `npm run build` runs this after the bundler. What's bundled is
// read from what the bundler took in, so a package that only the tests use isn't listed.
//
// Fails on a package with no licence text, or under one that isn't listed here: bundling it is
// then a decision to make, not a side effect of an update.
//
// The file is part of the npm package, not of the repository, where the packages aren't.

const { existsSync, readFileSync, readdirSync, writeFileSync } = require('node:fs')
const { join, resolve } = require('node:path')

const root = resolve(__dirname, '..')
const ALLOWED = new Set(['MIT', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0', '0BSD'])

// Code that was ported by hand, so the bundler doesn't know
const PORTED = [
  { name: 'path-to-regexp', version: '6.3.0', license: 'MIT', note: 'src/utils/middleware-matcher.ts is a port of parts of it.', text: `The MIT License (MIT)

Copyright (c) 2014 Blake Embrey (hello@blakeembrey.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.` },
]

/** The folders of the packages that the bundles were made from. */
function bundledPackages() {
  const folders = new Set()
  const lists = ['cli', 'mcp', 'index'].map((name) => join(root, 'dist', `${name}.inputs.json`))
  for (const file of lists) {
    for (const source of JSON.parse(readFileSync(file, 'utf8'))) {
      const match = /^(.*node_modules\/(?:@[^/]+\/)?[^/]+)\//.exec(source)
      if (match) folders.add(match[1])
    }
  }
  return [...folders]
}

function describe(folder) {
  const pkg = JSON.parse(readFileSync(join(root, folder, 'package.json'), 'utf8'))
  const file = readdirSync(join(root, folder)).find((f) => /^licen[cs]e(\.(md|txt))?$/i.test(f))
  if (!ALLOWED.has(pkg.license)) throw new Error(`${pkg.name}: licence "${pkg.license}" isn't one that scripts/notices.cjs allows`)
  if (!file) throw new Error(`${pkg.name}: no licence file in ${folder}`)
  return { name: pkg.name, version: pkg.version, license: pkg.license, text: readFileSync(join(root, folder, file), 'utf8').replace(/\r\n/g, '\n').trim() }
}

// dist/index.d.ts holds its types, which the bundler of the code doesn't see
const TYPES = ['node_modules/@babel/types']

const packages = [...new Set([...bundledPackages(), ...TYPES])].map(describe).concat(PORTED)
  .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : 1))

// Several packages share one text, the Babel ones for example
const byText = new Map()
for (const p of packages) byText.set(p.text, [...(byText.get(p.text) ?? []), p])

const out = [
  '# Third-party notices',
  '',
  'prodlint is under the MIT License (see LICENSE). Its published files contain code from the packages below, under their own licences.',
  '',
  ...[...byText].flatMap(([text, group]) => [
    `## ${group.map((p) => `${p.name} ${p.version}`).join(', ')}`,
    '',
    `Licence: ${group[0].license}`,
    ...group.filter((p) => p.note).map((p) => `\n${p.name}: ${p.note}`),
    '',
    '```text',
    text,
    '```',
    '',
  ]),
].join('\n')

const target = join(root, 'THIRD-PARTY-NOTICES.md')
if (!existsSync(target) || readFileSync(target, 'utf8') !== out) writeFileSync(target, out)
console.log(`THIRD-PARTY-NOTICES.md: ${packages.length} packages`)
