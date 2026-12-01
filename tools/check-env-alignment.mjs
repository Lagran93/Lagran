#!/usr/bin/env node
/**
 * Verify the packaged env templates stay aligned with their *.env.example.
 *
 * `packaging/control/control.env.template` and `packaging/edge/edge.env.template`
 * are rendered into /etc/lagran/{control,edge}.env by the deb/rpm installer;
 * control.env.example / edge.env.example are the documented references. Two
 * directions matter:
 *
 *   - every key the package writes by default must be documented in the
 *     example, otherwise operators diffing the example cannot find it;
 *   - every key the example sets actively must appear in the template, so the
 *     installed file exposes the same knobs (and the template's comments stay
 *     in sync with the example).
 *
 * Values are not compared here: the installer injects identity values and the
 * packages override layout-specific paths. Default-value drift is covered by
 * the env audit in the docs/PRs.
 *
 *   node tools/check-env-alignment.mjs
 */
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const PAIRS = [
  {
    name: 'control',
    example: 'control.env.example',
    template: 'packaging/control/control.env.template',
  },
  {
    name: 'edge',
    example: 'edge.env.example',
    template: 'packaging/edge/edge.env.template',
  },
]

/**
 * `KEY=` names in a file. For the documented example, commented-out entries
 * count too: a key the template sets by default only needs to be *mentioned*
 * there, with the example keeping its own (often layout-specific) value.
 */
function keysIn(path, { includeCommented = false } = {}) {
  const keys = new Set()
  for (const line of readFileSync(path, 'utf8').split(/\r?\n/)) {
    const m = includeCommented
      ? /^#[ \t]*([A-Z][A-Z0-9_]+)=/.exec(line) || /^([A-Z][A-Z0-9_]+)=/.exec(line)
      : /^([A-Z][A-Z0-9_]+)=/.exec(line)
    if (m) keys.add(m[1])
  }
  return keys
}

let failed = false
for (const { name, example, template } of PAIRS) {
  const documented = keysIn(resolve(ROOT, example), { includeCommented: true })
  const exampleActive = keysIn(resolve(ROOT, example))
  const templateActive = keysIn(resolve(ROOT, template))
  const templateAll = keysIn(resolve(ROOT, template), { includeCommented: true })

  const undocumented = [...templateAll].filter((key) => !documented.has(key)).sort()
  if (undocumented.length) {
    console.error(`${name}: ${template} has keys missing from ${example}:\n  ${undocumented.join(', ')}`)
    failed = true
  }

  const uncovered = [...exampleActive].filter((key) => !templateAll.has(key)).sort()
  if (uncovered.length) {
    console.error(`${name}: ${example} sets these keys but ${template} does not document them:\n  ${uncovered.join(', ')}`)
    failed = true
  }

  console.log(
    `${name}: ${templateActive.size} active / ${templateAll.size} documented template keys, ` +
      `${exampleActive.size} active / ${documented.size} documented example keys`,
  )
}

if (failed) process.exit(1)
