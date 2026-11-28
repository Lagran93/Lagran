/**
 * Renders a sample `edge.env` through the real sizing + renderer code.
 *
 * Run: `cd apps/frontend && ./node_modules/.bin/vite-node ./tests/edge-env-render.sample.ts`
 * (vite-node resolves relative to the frontend project root.)
 */
import { recommendEdgeConfig, renderEdgeEnvFile } from '../utils/edgeSizing'

const hw = {
  cpuCores: 8,
  memoryGb: 16,
  diskGb: 500,
  diskType: 'nvme' as const,
  bandwidthMbps: 1000,
  workload: 'web' as const,
  sharedRedis: true,
  role: 'edge' as const,
}

const plan = recommendEdgeConfig(hw)
const out = renderEdgeEnvFile({
  nodeId: 'edge-01',
  region: 'sg',
  publicIp: '203.0.113.21',
  agentUrl: 'http://203.0.113.21:8081',
  token: 'tok_test',
  controlUrl: 'https://console.lagrancdn.com',
  httpListen: '0.0.0.0:80',
  adminListen: '0.0.0.0:8081',
  httpsEnabled: true,
  httpsListen: '0.0.0.0:443',
  redisUrl: 'redis://127.0.0.1:6379/0',
  cacheRedisUrl: '',
  challengeSecret: 'chals',
  wafRulepackSecret: 'wafsec',
  hardware: hw,
  plan,
})

process.stdout.write(out)
process.stdout.write(`\n--- items=${plan.items.length} warnings=${plan.warnings.length}\n`)