// Isolated acceptance client written without consulting the internal implementation.
// For synthetic loopback tests only.
import https from 'node:https'

let input = ''
for await (const chunk of process.stdin.setEncoding('utf8')) input += chunk

const status = {}
try {
  const base = new URL(input.match(/^基址：`([^`]+)`/m)[1])
  const auth = input.match(/^认证：`(Authorization: Bearer [^`\r\n]+)`/m)[1]
    .slice('Authorization: '.length)

  if (base.protocol !== 'https:' || base.hostname !== '127.0.0.1' ||
      base.username || base.password || base.search || base.hash ||
      base.pathname !== '/lazywolf/api') throw Error()

  async function get(key) {
    const url = new URL(base.href + '/' + key)
    if (url.origin !== base.origin) throw Error()
    const res = await new Promise((resolve, reject) => {
      const req = https.get(url, {
        headers: { Authorization: auth, Accept: 'application/json' },
        rejectUnauthorized: true,
        agent: false,
        signal: AbortSignal.timeout(10000)
      }, resolve)
      req.on('error', reject)
    })
    status[key] = res.statusCode
    if (res.statusCode !== 200) {
      res.resume()
      throw Error()
    }
    let body = ''
    res.setEncoding('utf8')
    for await (const chunk of res) body += chunk
    return JSON.parse(body)
  }

  if (!input.includes('GET ' + base.href + '/agent/interfaces')) throw Error()
  const { interfaces } = await get('agent/interfaces')
  for (const path of ['/devices', '/services', '/grants']) {
    if (!interfaces.some(item => item.method === 'GET' && item.path === path)) throw Error()
  }
  const devices = await get('devices')
  const [services, grants] = await Promise.all([get('services'), get('grants')])
  const responses = { devices, services, grants }
  const lists = Object.entries(responses).map(([key, value]) =>
    Array.isArray(value) ? value : value?.[key] ?? value?.items)
  const [ds, ss, gs] = lists
  const validId = x => typeof x === 'string' && x.length > 0 ||
    Number.isSafeInteger(x)
  const validList = xs => Array.isArray(xs) &&
    xs.every(x => validId(x?.id)) &&
    new Set(xs.map(x => x.id)).size === xs.length

  if (!validList(ds) || !validList(ss) ||
      !ds.every(d => typeof d.online === 'boolean') ||
      !Array.isArray(gs) ||
      !gs.every(g => validId(g?.device_id) && validId(g?.service_id))) {
    const shape = (x, depth = 0) => {
      if (depth > 3) return 'nested'
      if (Array.isArray(x)) return { count: x.length,
        item: x.length ? shape(x[0], depth + 1) : null }
      if (x && typeof x === 'object') return Object.fromEntries(
        Object.entries(x).filter(([k]) =>
          /^[a-zA-Z_]{1,40}$/.test(k) &&
          !/auth|token|password|secret|cookie/i.test(k) &&
          !auth.includes(k)
        ).map(([k, v]) => [k, shape(v, depth + 1)]))
      return x === null ? 'null' : typeof x
    }
    console.log(JSON.stringify({ status, schema: shape(responses) }))
  } else {
    const apps = new Map(ss.map((s, i) => [s.id, `S${i + 1}`]))
    const online = ds.flatMap((d, i) => {
      if (!d.online) return []
      const ids = [...new Set(gs.filter(g => g.device_id === d.id)
        .map(g => g.service_id))]
      return [{ device: `D${i + 1}`,
        grantedApps: ids.filter(id => apps.has(id)).map(id => apps.get(id)),
        unresolved: ids.filter(id => !apps.has(id)).length }]
    })
    console.log(JSON.stringify({ status, totalDevices: ds.length,
      onlineCount: online.length, online }))
  }
} catch {
  console.log(JSON.stringify({ status, result: '接入或响应解析失败' }))
  process.exitCode = 1
}
