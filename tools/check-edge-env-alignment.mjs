#!/usr/bin/env node
/**
 * Verify the onboarding wizard stays aligned with `edge.env.example`.
 *
 * Two failure modes this catches, both of which shipped before:
 *  1. the wizard invents a key the example does not document;
 *  2. the example documents a section/knob the wizard never mentions.
 *
 * Exit code 0 = aligned; 1 = drift (prints the offending keys).
 *
 *   node tools/check-edge-env-alignment.mjs
 */
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = resolve(HERE, '..')

/** Keys the edge binary reads that are intentionally wizard-invisible. */
const ALLOWED_WIZARD_ONLY = new Set([])

/** Documented keys the wizard deliberately does not reproduce. */
const ALLOWED_EXAMPLE_ONLY = new Set([
  // Rendered from the data-directory block instead of the section loop.
  'LARGE_CACHE_DIR',
  'DISK_CACHE_DIR',
  'WAF_RULEPACK_CACHE_DIR',
  'GEOIP_COUNTRY_DB',
  'GEOIP_ASN_DB',
])

const example = readFileSync(resolve(ROOT, 'edge.env.example'), 'utf8')
const docKeys = new Set()
for (const line of example.split(/\r?\n/)) {
  const active = /^([A-Z][A-Z0-9_]+)=/.exec(line)
  if (active) docKeys.add(active[1])
  const commented = /^#[ \t]*([A-Z][A-Z0-9_]+)=/.exec(line)
  if (commented) docKeys.add(commented[1])
}

const sizing = readFileSync(resolve(ROOT, 'apps/frontend/utils/edgeSizing.ts'), 'utf8')
const defaults = readFileSync(resolve(ROOT, 'apps/frontend/utils/edgeEnvDefaults.ts'), 'utf8')

// Every key the renderer can emit: literal pushes plus the generated defaults.
const wizardKeys = new Set()
for (const m of sizing.matchAll(/\bpush(?:Doc)?\('([A-Z][A-Z0-9_]+)'/g)) wizardKeys.add(m[1])
for (const m of sizing.matchAll(/key: '([A-Z][A-Z0-9_]+)'/g)) wizardKeys.add(m[1])
for (const m of defaults.matchAll(/key: '([A-Z][A-Z0-9_]+)'/g)) wizardKeys.add(m[1])

const problems = []

const wizardOnly = [...wizardKeys]
  .filter((key) => !docKeys.has(key) && !ALLOWED_WIZARD_ONLY.has(key))
  .sort()
if (wizardOnly.length) {
  problems.push(`wizard emits keys missing from edge.env.example:\n  ${wizardOnly.join(', ')}`)
}

const exampleOnly = [...docKeys]
  .filter((key) => !wizardKeys.has(key) && !ALLOWED_EXAMPLE_ONLY.has(key))
  .sort()
if (exampleOnly.length) {
  problems.push(`edge.env.example documents keys the wizard never shows:\n  ${exampleOnly.join(', ')}`)
}

// Section titles must match verbatim, or the generated file's banners differ.
const exampleTitles = [...example.matchAll(/^# (\d+)\. (.+)$/gm)].map((m) => m[2].trim())
const wizardTitles = [...sizing.matchAll(/^\s{2}'?([\w-]+)'?: '([^']+)',$/gm)]
  .filter((m) => exampleTitles.includes(m[2]))
  .map((m) => m[2])
// Sections that are not runtime env: build-time injection and the ops checklist.
// The wizard intentionally does not reproduce them.
const NON_ENV_SECTIONS = new Set([
  '构建期变量（不需要写入运行时 EnvironmentFile）',
  '运维速查',
])
const missingTitles = exampleTitles
  .filter((title) => !NON_ENV_SECTIONS.has(title))
  .filter((title) => !wizardTitles.includes(title))
if (missingTitles.length) {
  problems.push(`sections missing from SIZING_GROUP_LABEL:\n  ${missingTitles.join('\n  ')}`)
}

if (problems.length) {
  console.error('edge.env.example / onboarding wizard drift detected:')
  for (const problem of problems) console.error(`\n- ${problem}`)
  console.error('\nRegenerate the defaults with: node tools/gen-edge-env-defaults.mjs')
  process.exit(1)
}

console.log(
  `aligned: ${docKeys.size} documented keys, ${wizardKeys.size} wizard keys, ${exampleTitles.length} sections`,
)