/**
 * Generated from `edge.env.example` by `tools/gen-edge-env-defaults.mjs`.
 *
 * Do not edit by hand: the example is the documented contract, and the
 * onboarding wizard renders its sections in this exact order so a generated
 * `edge.env` diffs cleanly against the repository copy.
 */

export interface EdgeEnvDefaultEntry {
  /** Environment variable name. */
  key: string
  /** Documented default; empty string means 'unset is the default'.**/
  value: string
  /** True when `edge.env.example` sets it explicitly (not merely comments it). */
  activeInExample: boolean
}

export interface EdgeEnvDefaultSection {
  /** 1-based section number as written in `edge.env.example`. */
  index: number
  title: string
  entries: EdgeEnvDefaultEntry[]
}

export const EDGE_ENV_DEFAULTS: EdgeEnvDefaultSection[] = [
  {
    index: 1,
    title: '监听、TLS 与管理面',
    entries: [
      { key: 'EDGE_LISTEN', value: '0.0.0.0:8081', activeInExample: true },
      { key: 'EDGE_WORKER_THREADS', value: '4', activeInExample: false },
      { key: 'EDGE_HTTPS_LISTEN', value: '', activeInExample: false },
      { key: 'EDGE_ADMIN_LISTEN', value: '127.0.0.1:8082', activeInExample: true },
      { key: 'EDGE_ADMIN_TLS_CERT', value: '/etc/lagran/admin.crt', activeInExample: false },
      { key: 'EDGE_ADMIN_TLS_KEY', value: '/etc/lagran/admin.key', activeInExample: false },
      { key: 'EDGE_ADMIN_REQUIRE_TLS', value: 'false', activeInExample: true },
      { key: 'EDGE_HTTPS_REDIRECT_PORT', value: '443', activeInExample: false },
    ],
  },
  {
    index: 2,
    title: '节点身份与控制面',
    entries: [
      { key: 'NODE_ID', value: 'edge-001', activeInExample: true },
      { key: 'NODE_ID_FILE', value: './data/edge-node-id', activeInExample: false },
      { key: 'NODE_REGION', value: 'local', activeInExample: true },
      { key: 'PUBLIC_IP', value: '', activeInExample: true },
      { key: 'CONTROL_URL', value: 'http://127.0.0.1:8080', activeInExample: true },
      { key: 'AGENT_URL', value: 'http://127.0.0.1:8082', activeInExample: true },
      { key: 'EDGE_SHIELD_DISABLED', value: 'false', activeInExample: true },
      { key: 'AGENT_TOKEN', value: '', activeInExample: true },
      { key: 'EDGE_AGENT_TOKEN', value: '', activeInExample: false },
      { key: 'ALLOW_INSECURE_AGENT', value: 'false', activeInExample: true },
      { key: 'METRICS_TOKEN', value: '', activeInExample: false },
      { key: 'HEARTBEAT_INTERVAL', value: '15', activeInExample: true },
      { key: 'CONFIG_SYNC_INTERVAL_SECS', value: '15', activeInExample: true },
      { key: 'EDGE_DOMAIN', value: '', activeInExample: false },
    ],
  },
  {
    index: 3,
    title: '密钥、规则包与 WAF 数据',
    entries: [
      { key: 'WAF_RULEPACK_SECRET', value: '', activeInExample: true },
      { key: 'WAF_RULEPACK_CACHE_DIR', value: './data/waf-rulepacks', activeInExample: false },
      { key: 'WAF_BODY_INSPECTION', value: 'false          # true = 对所有已启用 WAF 的域名强制开启', activeInExample: false },
      { key: 'WAF_BODY_MAX_BYTES', value: '32768', activeInExample: false },
      { key: 'WAF_BODY_OVERSIZE_POLICY', value: 'log       # log | block | allow', activeInExample: false },
      { key: 'WAF_BODY_UNINSPECTABLE_POLICY', value: 'log  # 不支持的编码/Content-Type 等', activeInExample: false },
      { key: 'WAF_BODY_TIMEOUT_MS', value: '1000', activeInExample: false },
      { key: 'WAF_BODY_MAX_CONCURRENT', value: '256        # 同时读取 body 的请求上限', activeInExample: false },
      { key: 'GEOIP_COUNTRY_DB', value: './data/maxmind/GeoLite2-Country.mmdb', activeInExample: false },
      { key: 'GEOIP_ASN_DB', value: './data/maxmind/GeoLite2-ASN.mmdb', activeInExample: false },
      { key: 'CHALLENGE_SECRET', value: '', activeInExample: false },
    ],
  },
  {
    index: 4,
    title: '源站连接与健康检查',
    entries: [
      { key: 'ORIGIN_URL', value: 'https://example.com', activeInExample: true },
      { key: 'ORIGIN_CONNECT_TIMEOUT_MS', value: '3000', activeInExample: true },
      { key: 'ORIGIN_READ_TIMEOUT_MS', value: '30000', activeInExample: true },
      { key: 'ORIGIN_STREAM_READ_TIMEOUT_MS', value: '120000', activeInExample: true },
      { key: 'ORIGIN_DNS_TTL_SECS', value: '30', activeInExample: true },
      { key: 'ORIGIN_DNS_TIMEOUT_MS', value: '3000', activeInExample: false },
      { key: 'ORIGIN_HEALTH_FAIL_THRESHOLD', value: '3', activeInExample: true },
      { key: 'ORIGIN_HEALTH_RECOVER_THRESHOLD', value: '2', activeInExample: true },
      { key: 'ORIGIN_HEALTH_INTERVAL_SECS', value: '30', activeInExample: true },
      { key: 'ORIGIN_HEALTH_TIMEOUT_SECS', value: '5', activeInExample: true },
      { key: 'ORIGIN_HEALTH_CONCURRENCY', value: '16', activeInExample: true },
    ],
  },
  {
    index: 5,
    title: '普通缓存与 Redis',
    entries: [
      { key: 'CACHE_TTL', value: '60', activeInExample: true },
      { key: 'CACHE_CAPACITY', value: '10000', activeInExample: true },
      { key: 'CACHE_BACKEND', value: 'memory', activeInExample: true },
      { key: 'DISK_CACHE_DIR', value: './data/cache', activeInExample: true },
      { key: 'DISK_CACHE_MAX_BYTES', value: '1073741824', activeInExample: true },
      { key: 'MAX_CACHEABLE_BODY', value: '8388608', activeInExample: true },
      { key: 'LARGE_CACHE_MIN_OBJECT_BYTES', value: '4194304', activeInExample: false },
      { key: 'CACHE_MAX_BYTES', value: '536870912', activeInExample: true },
      { key: 'CACHE_KEY_IGNORE_HEADERS', value: 'accept-language,origin', activeInExample: false },
      { key: 'CACHE_REDIS_URL', value: 'redis://127.0.0.1:6379/', activeInExample: false },
      { key: 'CACHE_REDIS_PREFIX', value: 'lagran:cache', activeInExample: false },
      { key: 'CACHE_L2_MAX_BODY', value: '8388608', activeInExample: false },
      { key: 'CACHE_L2_READ_TIMEOUT_MS', value: '250', activeInExample: false },
      { key: 'CACHE_L2_WRITE_TIMEOUT_MS', value: '3000', activeInExample: false },
      { key: 'CACHE_FLIGHT_TIMEOUT_MS', value: '250', activeInExample: false },
      { key: 'CACHE_FLIGHT_WAIT_MS', value: '2000', activeInExample: false },
    ],
  },
  {
    index: 6,
    title: '大对象缓存与 Range',
    entries: [
      { key: 'RANGE_FILL_MAX_BYTES', value: '33554432', activeInExample: true },
      { key: 'LARGE_CACHE_ENABLED', value: 'false', activeInExample: true },
      { key: 'LARGE_CACHE_DIR', value: './data/large-cache', activeInExample: true },
      { key: 'LARGE_CACHE_MIN_OBJECT_BYTES', value: '8388608', activeInExample: true },
      { key: 'LARGE_CACHE_MAX_OBJECT_BYTES', value: '1073741824', activeInExample: true },
      { key: 'LARGE_CACHE_MAX_BYTES', value: '21474836480', activeInExample: true },
      { key: 'LARGE_CACHE_FILL_MAX_BYTES', value: '0', activeInExample: true },
      { key: 'LARGE_CACHE_CHUNK_BYTES', value: '1048576', activeInExample: true },
      { key: 'LARGE_CACHE_FILL_QUEUE_BYTES', value: '134217728', activeInExample: true },
      { key: 'LARGE_CACHE_FILL_QUEUE_TOTAL_BYTES', value: '268435456', activeInExample: true },
      { key: 'LARGE_CACHE_MIN_FREE_BYTES', value: '1073741824', activeInExample: true },
    ],
  },
  {
    index: 7,
    title: '内容压缩与下游连接',
    entries: [
      { key: 'EDGE_COMPRESSION', value: 'on', activeInExample: true },
      { key: 'EDGE_COMPRESSION_MIN_BYTES', value: '1024', activeInExample: true },
      { key: 'EDGE_COMPRESSION_LEVEL', value: '4', activeInExample: true },
      { key: 'EDGE_COMPRESSION_ALGORITHMS', value: 'gzip', activeInExample: true },
      { key: 'EDGE_ZSTD_LEVEL', value: '3', activeInExample: false },
      { key: 'EDGE_DEFLATE_LEVEL', value: '4', activeInExample: false },
      { key: 'EDGE_COMPRESSED_CACHE_MAX_BYTES', value: '67108864', activeInExample: true },
      { key: 'EDGE_COMPRESSED_CACHE_ENTRIES', value: '10000', activeInExample: true },
      { key: 'EDGE_COMPRESSED_CACHE_MAX_OBJECT', value: '4194304', activeInExample: true },
      { key: 'DOWNSTREAM_KEEPALIVE_SECS', value: '60', activeInExample: true },
      { key: 'DOWNSTREAM_H2_IDLE_SECS', value: '120', activeInExample: true },
      { key: 'DOWNSTREAM_KEEPALIVE_REQUESTS', value: '1000', activeInExample: true },
      { key: 'WEBSOCKET_IDLE_SECS', value: '300', activeInExample: false },
    ],
  },
  {
    index: 8,
    title: '限流、CC 与 WAF 上报',
    entries: [
      { key: 'RATE_LIMIT_RPS', value: '0', activeInExample: true },
      { key: 'RATE_LIMIT_BURST', value: '0', activeInExample: true },
      { key: 'RATE_LIMIT_DOMAIN_GATE_FACTOR', value: '20', activeInExample: false },
      { key: 'RATE_LIMIT_MAX_BUCKETS', value: '100000', activeInExample: false },
      { key: 'CC_SYNC_INTERVAL', value: '5', activeInExample: true },
      { key: 'REDIS_URL', value: 'redis://127.0.0.1:6379/0', activeInExample: false },
      { key: 'REDIS_URL', value: '', activeInExample: true },
      { key: 'CC_REDIS_PREFIX', value: 'lagran:cc', activeInExample: true },
      { key: 'CC_REDIS_TIMEOUT_MS', value: '50', activeInExample: true },
      { key: 'RATE_LIMIT_REDIS_PREFIX', value: 'lagran:rate', activeInExample: true },
      { key: 'CC_STATIC_MULTIPLIER', value: '8', activeInExample: true },
      { key: 'CC_AUTH_DIVISOR', value: '2', activeInExample: true },
      { key: 'CC_DOWNLOAD_MULTIPLIER', value: '2', activeInExample: true },
      { key: 'CC_BEHAVIOR_ENABLED', value: 'false', activeInExample: true },
      { key: 'CC_BEHAVIOR_SCORE', value: '4', activeInExample: true },
      { key: 'WAF_REPORT', value: 'true', activeInExample: true },
      { key: 'WAF_REPORT_INTERVAL', value: '5', activeInExample: true },
    ],
  },
  {
    index: 9,
    title: '访问日志',
    entries: [
      { key: 'ACCESS_LOG_PATH', value: './data/access.log', activeInExample: false },
      { key: 'ACCESS_LOG_JSON', value: 'false', activeInExample: true },
      { key: 'ACCESS_LOG_BUFFER', value: '2000', activeInExample: true },
      { key: 'ACCESS_LOG_ENABLED', value: 'true', activeInExample: false },
      { key: 'ACCESS_LOG_REPORT', value: 'true', activeInExample: true },
      { key: 'ACCESS_LOG_REPORT_INTERVAL', value: '30', activeInExample: true },
    ],
  },
  {
    index: 10,
    title: '反向代理与信任头',
    entries: [
      { key: 'TRUSTED_PROXIES', value: '127.0.0.1,::1                  # 仅本机反代', activeInExample: false },
      { key: 'TRUSTED_PROXIES', value: '', activeInExample: true },
      { key: 'TRUST_PROXY_HEADERS', value: 'false', activeInExample: true },
      { key: 'TRUSTED_EDGES', value: '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16', activeInExample: false },
      { key: 'TRUSTED_EDGES', value: '', activeInExample: true },
    ],
  },
  {
    index: 11,
    title: '证书与系统升级',
    entries: [
      { key: 'CERT_DIR', value: './data/certs', activeInExample: true },
      { key: 'EDGE_UPDATE_HELPER', value: '/opt/lagran/bin/lagran-edge-update', activeInExample: false },
      { key: 'EDGE_UPDATE_REQUEST_PATH', value: '/var/lib/lagran/edge-update.request', activeInExample: false },
    ],
  },
  {
    index: 12,
    title: '日志',
    entries: [
      { key: 'RUST_LOG', value: 'lagran_edge=info,edge=info,tower_http=info', activeInExample: true },
      { key: 'RUST_BACKTRACE', value: '1', activeInExample: false },
    ],
  },
  {
    index: 13,
    title: '构建期变量（不需要写入运行时 EnvironmentFile）',
    entries: [
      { key: 'LAGRAN_GIT_HASH', value: 'abc1234', activeInExample: false },
      { key: 'LAGRAN_BUILD_VERSION', value: '0.1.0', activeInExample: false },
    ],
  },
]
