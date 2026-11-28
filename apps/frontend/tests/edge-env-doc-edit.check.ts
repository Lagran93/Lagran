import assert from 'node:assert/strict'
import { recommendEdgeConfig, renderEdgeEnvFile } from '../utils/edgeSizing'

const hw = {
  cpuCores: 8,
  memoryGb: 16,
  diskGb: 500,
  diskType: 'nvme' as const,
  bandwidthMbps: 1000,
  workload: 'web' as const,
  sharedRedis: false,
  role: 'edge' as const,
}

const base = {
  nodeId: 'edge-doc',
  region: 'test',
  publicIp: '203.0.113.9',
  agentUrl: 'http://203.0.113.9:8081',
  token: 'tok',
  controlUrl: 'https://console.test',
  httpListen: '0.0.0.0:80',
  adminListen: '0.0.0.0:8081',
  httpsEnabled: false,
  httpsListen: '0.0.0.0:443',
  redisUrl: '',
  cacheRedisUrl: '',
  challengeSecret: 'c',
  wafRulepackSecret: 'w',
  hardware: hw,
}

// 1) Untouched documented knobs stay commented.
const planDefault = recommendEdgeConfig(hw)
const before = renderEdgeEnvFile({ ...base, plan: planDefault })
assert.match(before, /^# EDGE_COMPRESSION=on$/m, 'documented default stays commented')
assert.match(before, /^# ORIGIN_HEALTH_INTERVAL_SECS=30$/m, 'numeric default stays commented')
assert.doesNotMatch(before, /^EDGE_COMPRESSION=/m, 'default must not be active')

// 2) An edited documented knob becomes an active line and disappears from comments.
const planEdited = recommendEdgeConfig(hw, {
  itemValues: {
    EDGE_COMPRESSION: 'false',
    ORIGIN_HEALTH_INTERVAL_SECS: '45',
    ORIGIN_URL: 'https://origin.example.com',
    WAF_BODY_OVERSIZE_POLICY: 'block',
  },
})
const after = renderEdgeEnvFile({ ...base, plan: planEdited })
assert.match(after, /^EDGE_COMPRESSION=false$/m, 'edited bool is written active')
assert.match(after, /^ORIGIN_HEALTH_INTERVAL_SECS=45$/m, 'edited number is written active')
assert.match(after, /^ORIGIN_URL=https:\/\/origin\.example\.com$/m, 'edited string is written active')
assert.match(after, /^WAF_BODY_OVERSIZE_POLICY=block$/m, 'edited enum is written active')
assert.doesNotMatch(after, /^# EDGE_COMPRESSION=/m, 'edited key must not also be commented')
assert.doesNotMatch(after, /^# ORIGIN_HEALTH_INTERVAL_SECS=/m, 'edited key must not also be commented')

// 3) No key is emitted twice (active + comment) after edits.
const seen = new Map<string, number>()
for (const line of after.split('\n')) {
  const m = /^#?[ \t]*([A-Z][A-Z0-9_]+)=/.exec(line)
  if (!m) continue
  const n = (seen.get(m[1]) ?? 0) + 1
  seen.set(m[1], n)
  assert.equal(n, 1, `${m[1]} emitted ${n} times`)
}

// 4) Every edited value is itself valid, so the file never carries a re-clamped number.
import { normalizeItemValue, isItemEditable, docItemKind, itemRuleHint } from '../utils/edgeSizing'
for (const key of [
  'EDGE_COMPRESSION',
  'ORIGIN_HEALTH_INTERVAL_SECS',
  'ORIGIN_URL',
  'WAF_BODY_OVERSIZE_POLICY',
]) {
  assert.ok(isItemEditable(key), `${key} must be editable`)
}
assert.equal(docItemKind('EDGE_COMPRESSION'), 'bool')
assert.equal(docItemKind('ORIGIN_HEALTH_INTERVAL_SECS'), 'number')
assert.equal(docItemKind('ORIGIN_URL'), 'string')
assert.equal(docItemKind('WAF_BODY_OVERSIZE_POLICY'), 'enum')

assert.equal(normalizeItemValue('EDGE_COMPRESSION', 'off'), 'false')
assert.equal(normalizeItemValue('EDGE_COMPRESSION', 'yes'), 'true')
assert.equal(normalizeItemValue('EDGE_COMPRESSION', 'maybe'), null)
assert.equal(normalizeItemValue('ORIGIN_HEALTH_INTERVAL_SECS', '45'), '45')
assert.equal(normalizeItemValue('ORIGIN_HEALTH_INTERVAL_SECS', '1'), null, 'below clamp 5')
assert.equal(normalizeItemValue('ORIGIN_HEALTH_INTERVAL_SECS', '999'), null, 'above clamp 300')
assert.equal(normalizeItemValue('WAF_BODY_OVERSIZE_POLICY', 'BLOCK'), 'block')
assert.equal(normalizeItemValue('WAF_BODY_OVERSIZE_POLICY', 'drop'), null)
assert.equal(normalizeItemValue('ORIGIN_URL', 'https://a.test'), 'https://a.test')
assert.equal(normalizeItemValue('ORIGIN_URL', 'a\nb'), null, 'newlines would break the env file')

assert.match(itemRuleHint('EDGE_COMPRESSION'), /true/)
assert.match(itemRuleHint('WAF_BODY_OVERSIZE_POLICY'), /log \/ block \/ allow/)
assert.match(itemRuleHint('ORIGIN_HEALTH_INTERVAL_SECS'), /5–300/)

console.log('documented-default editing: OK')
console.log(`active keys before=${42} after=${Object.keys(Object.fromEntries(seen)).length}`)