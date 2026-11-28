#!/usr/bin/env node
/**
 * Regenerate `apps/frontend/utils/edgeEnvDefaults.ts` from `edge.env.example`.
 *
 * The onboarding wizard used to hand-maintain its own list of env keys, so it
 * drifted from the documented file: it emitted `EDGE_COMPRESSION_LEVEL` without
 * the `EDGE_COMPRESSION` switch, skipped whole sections (限流/CC、信任头、
 * 源站健康检查), and used section titles that did not match the file an
 * operator diffs against.
 *
 * Generating the section layout from the example makes the example the single
 * source of truth: adding a variable there and re-running this script puts it in
 * the wizard's reference block too.
 *
 *   node tools/gen-edge-env-defaults.mjs
 *   node tools/check-edge-env-alignment.mjs   # verify, no writes
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = resolve(HERE, '..')
const EXAMPLE = resolve(ROOT, 'edge.env.example')
const OUT = resolve(ROOT, 'apps/frontend/utils/edgeEnvDefaults.ts')

const SECTION_RE = /^# (\d+)\. (.+)$/
const KEY_RE = /^([A-Z][A-Z0-9_]+)=(.*)$/

/** @returns {{sections: {index:number,title:string,entries:{key:string,value:string,active:boolean}[]}[]}} */
export function parseExample(text) {
  const sections = []
  let current = null
  for (const raw of text.split(/\r?\n/)) {
    const section = SECTION_RE.exec(raw)
    if (section) {
      current = { index: Number(section[1]), title: section[2].trim(), entries: [] }
      sections.push(current)
      continue
    }
    // A new top-level banner ends the numbered sections (运维速查 etc. live in 14).
    if (/^# ={10,}$/.test(raw)) continue
    if (!current) continue
    const active = KEY_RE.exec(raw)
    if (active) {
      // An active line wins over an earlier commented example of the same key;
      // `TRUSTED_PROXIES` documents both a commented sample and the real default.
      const existing = current.entries.find((entry) => entry.key === active[1])
      if (existing) {
        existing.value = active[2]
        existing.active = true
      } else {
        current.entries.push({ key: active[1], value: active[2], active: true })
      }
      continue
    }
    // Commented default: `# KEY=` or `# KEY=value`. Inline trailing comments
    // (`# KEY=log   # log | block | allow`) describe the value, not its content.
    const commented = /^#[ \t]*([A-Z][A-Z0-9_]+)=(.*)$/.exec(raw)
    if (commented) {
      const key = commented[1]
      const value = stripInlineComment(commented[2])
      // Keep the first occurrence only: later mentions are illustrative.
      if (!current.entries.some((entry) => entry.key === key)) {
        current.entries.push({ key, value, active: false })
      }
    }
  }
  return { sections: sections.filter((section) => section.entries.length > 0) }
}

const escape = (value) => value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")

/**
 * Drop a trailing `  # comment` from a commented default.
 *
 * Runs of two or more spaces before `#` separate the value from its explanation;
 * a single `#` inside the value (a path or a colour) is left alone.
 */
function stripInlineComment(raw) {
  const value = raw.trim()
  const idx = value.search(/\s{2,}#/)
  return idx === -1 ? value : value.slice(0, idx).trim()
}

export function renderModule(parsed) {
  const lines = [
    '/**',
    ' * Generated from `edge.env.example` by `tools/gen-edge-env-defaults.mjs`.',
    ' *',
    ' * Do not edit by hand: the example is the documented contract, and the',
    ' * onboarding wizard renders its sections in this exact order so a generated',
    ' * `edge.env` diffs cleanly against the repository copy.',
    ' */',
    '',
    'export interface EdgeEnvDefaultEntry {',
    '  /** Environment variable name. */',
    '  key: string',
    "  /** Documented default; empty string means 'unset is the default'.**/",
    '  value: string',
    '  /** True when `edge.env.example` sets it explicitly (not merely comments it). */',
    '  activeInExample: boolean',
    '}',
    '',
    'export interface EdgeEnvDefaultSection {',
    '  /** 1-based section number as written in `edge.env.example`. */',
    '  index: number',
    '  title: string',
    '  entries: EdgeEnvDefaultEntry[]',
    '}',
    '',
    'export const EDGE_ENV_DEFAULTS: EdgeEnvDefaultSection[] = [',
  ]
  for (const section of parsed.sections) {
    lines.push('  {')
    lines.push(`    index: ${section.index},`)
    lines.push(`    title: '${escape(section.title)}',`)
    lines.push('    entries: [')
    for (const entry of section.entries) {
      lines.push(
        `      { key: '${entry.key}', value: '${escape(entry.value)}', activeInExample: ${entry.active} },`,
      )
    }
    lines.push('    ],')
    lines.push('  },')
  }
  lines.push(']')
  lines.push('')
  return lines.join('\n')
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isMain) {
  const parsed = parseExample(readFileSync(EXAMPLE, 'utf8'))
  const total = parsed.sections.reduce((sum, section) => sum + section.entries.length, 0)
  writeFileSync(OUT, renderModule(parsed), 'utf8')
  console.log(
    `wrote ${OUT}: ${parsed.sections.length} sections, ${total} keys`,
  )
}