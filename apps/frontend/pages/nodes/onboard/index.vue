<template>
  <div class="page">
    <div class="page-head">
      <div>
        <div class="page-title">添加 Edge 节点</div>
        <div class="page-desc">
          填写节点名称与区域，生成 apt / dnf 一键安装命令；节点启动后约 15 秒自动上线
        </div>
      </div>
      <div class="page-actions">
        <NuxtLink to="/nodes" class="btn btn-default">
          <AppIcon name="chevron-left" :size="15" />
          返回节点列表
        </NuxtLink>
      </div>
    </div>

    <div v-if="!auth.isAdmin" class="alert alert-warning">
      <AppIcon name="alert" :size="16" class="icon" />
      <span>只有管理员可以添加边缘节点。当前账号可以查看节点列表，但不能注册新节点。</span>
    </div>

    <template v-else>
      <div v-if="!created" class="card">
        <div class="card-head">
          <div>
            <div class="card-title">节点信息</div>
            <div class="card-desc">
              NODE_ID 必须与节点上安装时传入的值完全一致；区域只用于展示与调度分组
            </div>
          </div>
        </div>
        <div class="card-body">
          <div class="section-title">基础信息</div>
          <div class="form-grid">
            <div class="field span-2">
              <label class="field-label">节点名称（NODE_ID）<span class="req">*</span></label>
              <input v-model="form.name" class="input mono" placeholder="edge-hk-01" @keyup.enter="create" />
              <span class="field-hint">字母、数字、点、下划线、冒号、连字符，最长 64 字符</span>
            </div>
            <div class="field">
              <label class="field-label">区域（NODE_REGION）</label>
              <input v-model="form.region" class="input" placeholder="cn-hongkong" @keyup.enter="create" />
              <span class="field-hint">留空默认 default；只用字母 / 数字 / . / _ / -</span>
            </div>
            <div class="field">
              <label class="field-label">国家/地区代码</label>
              <input v-model="form.country" class="input" list="node-country-codes" maxlength="2" placeholder="CN" />
              <datalist id="node-country-codes">
                <option value="CN">中国大陆</option>
                <option value="HK">中国香港</option>
                <option value="MO">中国澳门</option>
                <option value="TW">中国台湾</option>
                <option value="JP">日本</option>
                <option value="KR">韩国</option>
                <option value="SG">新加坡</option>
                <option value="US">美国</option>
                <option value="GB">英国</option>
                <option value="DE">德国</option>
                <option value="FR">法国</option>
                <option value="NL">荷兰</option>
                <option value="CA">加拿大</option>
                <option value="AU">澳大利亚</option>
                <option value="RU">俄罗斯</option>
              </datalist>
              <span class="field-hint">ISO 3166-1 两位代码，需与 ip2region 返回的 country 一致</span>
            </div>
            <div class="field">
              <label class="field-label">公网 IP</label>
              <input v-model="form.public_ip" class="input" placeholder="203.0.113.21" />
              <span class="field-hint">GeoDNS 返回的地址，必须对访客可达</span>
            </div>
            <div class="field">
              <label class="field-label">省份</label>
              <input v-model="form.province" class="input" placeholder="例如 广东" />
            </div>
            <div class="field">
              <label class="field-label">城市</label>
              <input v-model="form.city" class="input" placeholder="例如 深圳" />
            </div>
            <div class="field">
              <label class="field-label">运营商</label>
              <input v-model="form.isp" class="input" placeholder="电信 / 联通 / 移动 / BGP" />
            </div>
            <div class="field">
              <label class="field-label">调度权重</label>
              <input v-model.number="form.weight" class="input" type="number" min="0" max="1000" />
              <span class="field-hint">数值越大越优先，默认 100</span>
            </div>
            <div class="field span-2">
              <label class="field-label">Agent 地址</label>
              <input v-model="form.agent_url" class="input mono" placeholder="http://203.0.113.21:8081" />
              <span class="field-hint">控制面回调地址；留空则由节点首次心跳按来源地址自动推导</span>
            </div>
          </div>
          <p v-if="error" class="text-danger" style="font-size: 13px">{{ error }}</p>
          <div class="flex-between" style="margin-top: 18px">
            <span class="text-muted" style="font-size: 12px">
              注册后名称不可修改；需要改名请删除节点后重新添加
            </span>
            <button class="btn btn-primary" type="button" :disabled="creating" @click="create">
              {{ creating ? '创建中…' : '创建并生成安装命令' }}
            </button>
          </div>
        </div>
      </div>

      <div v-else class="card">
        <div class="card-head">
          <div>
            <div class="card-title">在节点上执行安装命令</div>
            <div class="card-desc">
              命令会下载对应的安装包并启动服务；四个参数已按本节点生成
            </div>
          </div>
          <StatusTag :tone="statusTone" dot>{{ statusLabel }}</StatusTag>
        </div>
        <div class="card-body">
          <div class="alert alert-info">
            <AppIcon name="info" :size="16" class="icon" />
            <span>
              AGENT_TOKEN 只显示这一次。节点 <b>{{ created.node.name }}</b> 已注册，
              安装后约 15 秒自动上线。
            </span>
          </div>

          <div class="section-title">节点令牌</div>
          <div class="copy-row">
            <input class="input mono" :value="created.token" readonly />
            <button class="btn btn-default" type="button" @click="copy(created.token, '节点令牌')">
              <AppIcon name="copy" :size="15" />
              复制
            </button>
          </div>

          <div class="section-title">一键安装（Debian / Ubuntu）</div>
          <div class="command-box">
            <pre class="mono">{{ created.commands.apt }}</pre>
            <button class="btn btn-default btn-sm" type="button" @click="copy(created.commands.apt, 'apt 命令')">
              <AppIcon name="copy" :size="14" />
              复制
            </button>
          </div>

          <div class="section-title">一键安装（RHEL / Fedora / openSUSE）</div>
          <div class="command-box">
            <pre class="mono">{{ created.commands.dnf }}</pre>
            <button class="btn btn-default btn-sm" type="button" @click="copy(created.commands.dnf, 'dnf 命令')">
              <AppIcon name="copy" :size="14" />
              复制
            </button>
          </div>

          <p v-if="created.waf_rulepack_configured" class="text-muted" style="font-size: 12px">
            控制面已启用 WAF 规则包签名；如需在节点上验证签名，安装后把控制面的
            <code>WAF_RULEPACK_SECRET</code> 写入 <code>/etc/lagran/edge.env</code> 并重启
            <code>lagran-edge</code>。
          </p>

          <div class="flex-between" style="margin-top: 20px">
            <span class="text-muted" style="font-size: 12px">
              {{ liveStatusText }}
            </span>
            <span class="page-actions">
              <button class="btn btn-default" type="button" @click="reset">再添加一个</button>
              <NuxtLink to="/nodes" class="btn btn-primary">返回节点列表</NuxtLink>
            </span>
          </div>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import { copyText } from '~/utils/clipboard'
import { friendlyErrorMessage } from '~/utils/friendlyError'

const api = useApi()
const auth = useAuthStore()
const toast = useToast()

interface InstallCommands {
  apt: string
  dnf: string
}

interface CreatedNode {
  node: any
  token: string
  commands: InstallCommands
  control_url: string
  waf_rulepack_configured: boolean
}

const form = ref({
  name: '',
  region: '',
  country: 'CN',
  public_ip: '',
  province: '',
  city: '',
  isp: '',
  weight: 100,
  agent_url: '',
})

/** 0 是合法权重；只有输入框留空时才回落到默认值。 */
function weightOr(value: unknown): number {
  if (value === '' || value === null || value === undefined) return 100
  const n = Number(value)
  if (!Number.isFinite(n)) return 100
  return Math.min(1000, Math.max(0, Math.round(n)))
}

/** 上一次按公网 IP 自动生成的 Agent 地址；只有它或空值才允许被覆盖。 */
const autoAgentUrl = ref('')

// 填了公网 IP 就自动补 Agent 地址（http://<IP>:8081）。手改过就不再生效，
// 清空公网 IP 时也只回滚仍停留在自动值的输入框。
watch(
  () => form.value.public_ip,
  (raw) => {
    const ip = raw.trim()
    const host = ip && ip.includes(':') && !ip.startsWith('[') ? `[${ip}]` : ip
    const next = ip ? `http://${host}:8081` : ''
    if (!form.value.agent_url || form.value.agent_url === autoAgentUrl.value) {
      form.value.agent_url = next
      autoAgentUrl.value = next
    }
  },
)
const creating = ref(false)
const error = ref('')
const created = ref<CreatedNode | null>(null)
const liveNode = ref<any>(null)

const statusLabel = computed(() => {
  const status = liveNode.value?.status || created.value?.node?.status || 'pending'
  return (
    {
      online: '在线',
      pending: '待接入',
      offline: '离线',
      disabled: '已停用',
    } as Record<string, string>
  )[status] || '待接入'
})

const statusTone = computed(() => (liveNode.value?.status === 'online' ? 'success' : 'warning'))

const liveStatusText = computed(() =>
  liveNode.value?.status === 'online'
    ? '节点已上线。'
    : '等待节点首次心跳（安装完成后本页会自动刷新）。',
)

async function create() {
  error.value = ''
  const name = form.value.name.trim()
  if (!name) {
    error.value = '请填写节点名称'
    return
  }
  creating.value = true
  try {
    const res = await api.post<CreatedNode>('/api/v1/nodes', {
      name,
      region: form.value.region.trim(),
      agent_url: form.value.agent_url.trim(),
      public_ip: form.value.public_ip.trim(),
      country: form.value.country.trim().toUpperCase() || 'CN',
      province: form.value.province.trim(),
      city: form.value.city.trim(),
      isp: form.value.isp.trim(),
      weight: weightOr(form.value.weight),
    })
    created.value = res
    startPolling()
    toast.success('节点已创建，把安装命令复制到节点执行')
  } catch (e: any) {
    error.value = friendlyErrorMessage(e?.data?.error, '创建节点失败，请稍后重试')
  } finally {
    creating.value = false
  }
}

function reset() {
  stopPolling()
  created.value = null
  liveNode.value = null
  error.value = ''
  autoAgentUrl.value = ''
  form.value = {
    name: '',
    region: '',
    country: 'CN',
    public_ip: '',
    province: '',
    city: '',
    isp: '',
    weight: 100,
    agent_url: '',
  }
}

let timer: ReturnType<typeof setInterval> | null = null

async function pollOnce() {
  const id = created.value?.node?.id
  if (!id) return
  try {
    const nodes = (await api.get<any[]>('/api/v1/nodes')) || []
    const found = nodes.find((n) => n.id === id)
    if (found) liveNode.value = found
    if (found?.status === 'online') stopPolling()
  } catch {
    // 下一轮再试。
  }
}

function startPolling() {
  void pollOnce()
  if (timer) return
  timer = setInterval(() => {
    void pollOnce()
  }, 3000)
}

function stopPolling() {
  if (timer) {
    clearInterval(timer)
    timer = null
  }
}

onUnmounted(stopPolling)

async function copy(text: string, label: string) {
  if (await copyText(text)) toast.success(`${label}已复制`)
  else toast.error('复制失败，请手动选择文本')
}
</script>

<style scoped>
.section-title {
  margin: 22px 0 10px;
  font-size: 13px;
  font-weight: 600;
  color: var(--text);
}

.copy-row {
  display: flex;
  gap: 8px;
}

.copy-row .input {
  flex: 1;
}

.command-box {
  position: relative;
  padding: 12px 14px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg);
  overflow-x: auto;
}

.command-box pre {
  margin: 0;
  padding-right: 78px;
  font-size: 12px;
  line-height: 1.7;
  white-space: pre-wrap;
  word-break: break-all;
}

.command-box .btn {
  position: absolute;
  top: 8px;
  right: 8px;
}
</style>
