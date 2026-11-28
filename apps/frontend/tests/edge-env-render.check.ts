import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { recommendEdgeConfig, renderEdgeEnvFile } from '../utils/edgeSizing'

const HERE = dirname(fileURLToPath(import.meta.url))
// This file lives in `apps/frontend/tests/`; the repo root is three levels up.
const ROOT = resolve(HERE, '../../..')

/** Sections must appear in example order with the same numbers and titles. */
const example = readFileSync(resolve(ROOT, 'edge.env.example'), 'utf8')
const exampleSections = [...example.matchAll(/^# (\d+)\. (.+)$/gm)]
  .map((m) => `${m[1]}. ${m[2].trim()}`)
  .filter((title) => !title.startsWith('13.') && !title.startsWith('14.'))

const env = renderEdgeEnvFile({
  nodeId: 'edge-test',
  region: 'test',
  publicIp: '203.0.113.9',
  agentUrl: 'http://203.0.113.9:8081',
  token: 'tok',
  controlUrl: 'https://console.test',
  httpListen: '0.0.0.0:80',
  adminListen: '0.0.0.0:8081',
  httpsEnabled: true,
  httpsListen: '0.0.0.0:443',
  redisUrl: 'redis://127.0.0.1:6379/0',
  cacheRedisUrl: '',
  challengeSecret: 'c',
  wafRulepackSecret: 'w',
  hardware: {
    cpuCores: 8,
    memoryGb: 16,
    diskGb: 500,
    diskType: 'nvme',
    bandwidthMbps: 1000,
    workload: 'web',
    sharedRedis: true,
    role: 'edge',
  },
  plan: recommendEdgeConfig({
    cpuCores: 8,
    memoryGb: 16,
    diskGb: 500,
    diskType: 'nvme',
    bandwidthMbps: 1000,
    workload: 'web',
    sharedRedis: true,
    role: 'edge',
  }),
})

// 1) Same sections, same order, same numbering.
const renderedSections = [...env.matchAll(/^# -{5,} (\d+\. .+)$/gm)].map((m) => m[1])
assert.deepEqual(
  renderedSections,
  exampleSections,
  'generated edge.env must use the example’s section order and titles',
)

// 2) No duplicate keys outside comments.
const active = {}
for (const line of env.split('\n')) {
  const m = /^([A-Z][A-Z0-9_]+)=/.exec(line)
  if (!m) continue
  assert.equal(active[m[1]], undefined, `${m[1]} emitted twice`)
  active[m[1]] = m[2]
}

// 3) Every active key is documented in edge.env.example.
const documented = new Set()
for (const line of example.split('\n')) {
  const m = /^#?[ \t]*([A-Z][A-Z0-9_]+)=/.exec(line)
  if (m) documented.add(m[1])
}
for (const key of Object.keys(active)) {
  assert.ok(documented.has(key), `${key} is not documented in edge.env.example`)
}

// 4) The file must be parseable as a systemd EnvironmentFile.
for (const line of env.split('\n')) {
  const trimmed = line.trim()
  if (!trimmed || trimmed.startsWith('#')) continue
  assert.match(trimmed, /^[A-Z][A-Z0-9_]+=/, `unparseable env line: ${line}`)
}

console.log(`edge.env render: ${renderedSections.length} sections, ${Object.keys(active).length} active keys`)
console.log('OK')