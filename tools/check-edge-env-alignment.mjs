#!/usr/bin/env node
/**
 * Verify the packaged edge.env template stays aligned with edge.env.example.
 *
 * `packaging/edge/edge.env.template` is what the deb/rpm installer renders into
 * /etc/lagran/edge.env; `edge.env.example` is the documented reference. Every
 * key the package writes by default must be documented, otherwise operators
 * diffing the example will not see it.
 *
 *   node tools/check-edge-env-alignment.mjs
 */
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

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

const documented = keysIn(resolve(ROOT, 'edge.env.example'), { includeCommented: true })
const template = keysIn(resolve(ROOT, 'packaging/edge/edge.env.template'))

const undocumented = [...template].filter((key) => !documented.has(key)).sort()
if (undocumented.length) {
  console.error(
    'edge.env.template has keys missing from edge.env.example:\n  ' + undocumented.join(', '),
  )
  process.exit(1)
}

console.log(
  `aligned: ${template.size} template keys, ${documented.size} documented keys`,
)
