// Drawinger monitor: anonymous heartbeat counter + password-protected dashboard + kill/message switch. No dependencies (Node 18+).
// Privacy: a heartbeat carries only a random install id and the app version. IP addresses and user agents are never read, logged or stored.
import http from 'node:http'
import fs from 'node:fs'
import crypto from 'node:crypto'

const PORT = Number(process.env.PORT || 8080)
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || ''
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || ''
const DEFAULT_MSG = "الإصدار اللي معاك وقف خلاص. نزّل النسخة الجديدة 1.0.2 من دراوينجر وكمّل شغلك عادي، وملفاتك المحفوظة مش هتتأثر.\nالموقع: drawinger.pages.dev\nلينك التحميل المباشر:\nhttps://github.com/ymar8235-stack/drawinger-ai-design-studio/releases/download/v1.0.2/Drawinger-Setup-1.0.2.exe"
const DEFAULT_ONLY_BELOW = process.env.KILL_ONLY_BELOW || '1.0.2' // scope kept in the default state, so a restart can't widen a stop to every version
// The Telegram bot's stop button still sends its own old default text (no link). Treating that exact
// text as "no message given" keeps the message configured here, so pressing stop from the bot shows it.
const LEGACY_BOT_MSG = "هذه النسخة لم تعد متاحة. حمّل النسخة الجديدة.\nThis version is unavailable. Please download the new version."
const DATA = process.env.DATA_FILE || './data.json'
const LIVE_MS = Number(process.env.LIVE_MS || 15 * 60 * 1000) // "live" = heartbeat within this window (app pings every 10 min)
const MAX_IDS = 200000
const ID_RE = /^[a-f0-9]{32}$/, VER_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}(?:-[A-Za-z0-9.]{1,16})?$/
// The app's client is not published, so accept the shapes a device id and a version realistically come in
// (UUID with dashes, upper case hex, "v1.0.2", "1.0.2.0") and normalise them. Anything still unreadable is
// counted, not silently dropped, so the dashboard can say why installs are missing.
function normId(id) {
  if (typeof id !== 'string') return null
  const s = id.trim().toLowerCase().replace(/-/g, '')
  return ID_RE.test(s) ? s : null
}
function normVer(v) {
  if (typeof v !== 'string') return null
  const m = /^v?(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\.\d{1,4})?(?:[-+][A-Za-z0-9.]{1,16})?$/i.exec(v.trim())
  if (!m) return null
  const out = `${Number(m[1])}.${Number(m[2])}.${Number(m[3])}`
  return VER_RE.test(out) ? out : null
}
const rejects = { badId: 0, badVersion: 0, badJson: 0, flood: 0, full: 0 }
const rejectSamples = []
function reject(reason, o = {}) {
  if (rejects[reason] !== undefined) rejects[reason]++
  if (rejectSamples.length < 8) {
    const id = typeof o.id === 'string' ? o.id : ''
    const shape = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-/.test(id) ? 'uuid'
      : /^[0-9a-fA-F]{32}$/.test(id) ? 'hex32'
      : id ? `other:${id.length}` : 'missing'
    rejectSamples.push({ at: Date.now(), reason, idShape: shape, v: typeof o.v === 'string' ? o.v.slice(0, 24) : typeof o.v })
  }
}
export const getRejects = () => ({ counts: { ...rejects }, samples: rejectSamples.slice() })

// A restart must never quietly lift a stop. The free tier keeps no disk, so a fresh boot with nothing stored
// comes up STOPPED for anything older than DEFAULT_ONLY_BELOW rather than open. KILL_ON_BOOT=off restores the
// old fail-open boot, for the day a release should block nobody.
const BOOT_KILL_ON = String(process.env.KILL_ON_BOOT || 'on').toLowerCase() !== 'off'
const bootKill = () => ({ active: BOOT_KILL_ON, mode: 'block', message: DEFAULT_MSG, only_below: DEFAULT_ONLY_BELOW, updated: 0 })
let state = { installs: {}, kill: bootKill() }
try { state = { ...state, ...JSON.parse(fs.readFileSync(DATA, 'utf8')) } } catch { /* first run */ }
// a kill is trusted from disk only when an admin actually set it (updated > 0); anything unset takes the boot default
if (!state.kill || typeof state.kill !== 'object' || !state.kill.updated) state.kill = bootKill()
if (!('only_below' in state.kill)) state.kill.only_below = DEFAULT_ONLY_BELOW
let dirty = false
const save = () => { if (!dirty) return; dirty = false; try { fs.writeFileSync(DATA + '.tmp', JSON.stringify(state)); fs.renameSync(DATA + '.tmp', DATA) } catch { /* disk may be read-only; counts then live in memory */ } }
setInterval(save, 30000).unref()

// ---- durable state in GitHub ----
// Render's free disk is wiped on every restart, so the install list and the stop switch also live in a
// JSON file in this repo, loaded on boot and written back when it changes. A heartbeat is anonymous:
// only the random install id, its first/last seen time and the app version are stored.
const BOOT_AT = Date.now()
const GH_TOKEN = process.env.GITHUB_TOKEN || ''
// The state file lives in a PUBLIC repo, so it must never contain a raw install id. Devices are keyed in
// memory by HMAC-SHA256(id, salt) truncated to 16 hex: the same id always maps to the same key, so dedupe,
// live counts and since-boot counts are exact across restarts, while the published file only holds a
// keyed hash that cannot be tied back to a device. Without the salt nothing per-device is published at all.
const STATE_SALT = process.env.STATE_SALT || ''
// hashed keys are 'h' + 16 hex, so a stored key can never be mistaken for a raw id (an id may itself be 16 hex)
const HASH_RE = /^h[0-9a-f]{16}$/
const deviceKey = id => STATE_SALT
  ? 'h' + crypto.createHmac('sha256', STATE_SALT).update(String(id)).digest('hex').slice(0, 16)
  : String(id) // no salt: in memory only, and never written to the repo (see ghFlush)
const GH_REPO = process.env.GITHUB_STATE_REPO || 'ymar8235-stack/drawinger-monitor'
const GH_PATH = process.env.GITHUB_STATE_PATH || 'state/installs.json'
const GH_BRANCH = process.env.GITHUB_STATE_BRANCH || 'main'
const GH_API = `https://api.github.com/repos/${GH_REPO}/contents/${GH_PATH}`
let ghSha = null, ghDirty = false, ghBusy = false, ghLoaded = false
let ghLast = { at: 0, ok: null, error: '' }
const ghHeaders = () => ({ authorization: `Bearer ${GH_TOKEN}`, accept: 'application/vnd.github+json', 'user-agent': 'drawinger-monitor' })
const ghNote = (ok, error = '') => { ghLast = { at: Date.now(), ok, error: String(error || '').slice(0, 140) } }

async function ghLoad() {
  if (!GH_TOKEN) return ghNote(false, 'no GITHUB_TOKEN')
  try {
    const r = await fetch(`${GH_API}?ref=${encodeURIComponent(GH_BRANCH)}`, { headers: ghHeaders(), signal: AbortSignal.timeout(8000) })
    if (r.status === 404) { ghSha = null; ghDirty = true; ghLoaded = true; return ghNote(true, '') } // first run: the next flush creates it
    if (!r.ok) throw new Error('load HTTP ' + r.status)
    const o = await r.json()
    ghSha = o.sha || null
    const d = JSON.parse(Buffer.from(String(o.content || ''), 'base64').toString('utf8') || '{}')
    const inst = d && d.installs && typeof d.installs === 'object' ? d.installs : {}
    for (const k in inst) {
      if (!STATE_SALT) break            // no salt: nothing per-device is read back (and nothing is written)
      const g = inst[k]
      if (!g || typeof g.l !== 'number') continue
      // rows written before the salt existed hold the raw install id: hash it here, in memory, so counts and
      // dedupe survive the switch while the next flush republishes only hashed keys
      const key = HASH_RE.test(k) ? k : deviceKey(k)
      if (key !== k) ghDirty = true
      const l = state.installs[key]
      if (!l) state.installs[key] = { f: typeof g.f === 'number' ? g.f : g.l, l: g.l, v: typeof g.v === 'string' ? g.v : '' }
      else { if (typeof g.f === 'number' && g.f < l.f) l.f = g.f; if (g.l > l.l) l.l = g.l }
    }
    if (d.kill && typeof d.kill === 'object' && Number(d.kill.updated || 0) > Number(state.kill.updated || 0)) state.kill = d.kill
    dirty = true; save() // keep the local copy in step for the life of this instance
    ghLoaded = true; ghNote(true, '')
  } catch (e) { ghNote(false, e && e.message) }
}

async function ghFlush() {
  if (!GH_TOKEN || !ghDirty || ghBusy) return
  ghBusy = true
  try {
    const snap = stats()
    const body = STATE_SALT
      ? { installs: state.installs, versions: snap.versions, daily: snap.daily, total: snap.total }
      : { aggregates: { total: snap.total, versions: snap.versions, daily: snap.daily } } // no salt: no per-device rows at all
    const payload = JSON.stringify({ ...body, ...(state.kill.updated ? { kill: state.kill } : {}), saved: Date.now() })
    const r = await fetch(GH_API, {
      method: 'PUT',
      headers: { ...ghHeaders(), 'content-type': 'application/json' },
      signal: AbortSignal.timeout(12000),
      body: JSON.stringify({ message: `state ${new Date().toISOString()} (${snap.total} installs${STATE_SALT ? '' : ', aggregates only'})`, content: Buffer.from(payload).toString('base64'), branch: GH_BRANCH, ...(ghSha ? { sha: ghSha } : {}) }),
    })
    if (r.status === 409 || r.status === 422) { ghNote(false, 'sha conflict, reloading'); await ghLoad(); return }
    if (!r.ok) throw new Error('save HTTP ' + r.status)
    const o = await r.json()
    ghSha = (o.content && o.content.sha) || ghSha
    ghDirty = false; ghLoaded = true; ghNote(true, '')
  } catch (e) { ghNote(false, e && e.message) }
  finally { ghBusy = false }
}

ghLoad()
setInterval(() => { ghFlush() }, 15000).unref()

// ---- version compare: 1.0.10 is newer than 1.0.2 (numeric, not string) ----
export function parseVer(v) {
  if (typeof v !== 'string') return null
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:-([A-Za-z0-9.]+))?$/.exec(v.trim())
  if (!m) return null
  return { n: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] || '' }
}
// -1 = a older, 0 = same, 1 = a newer; null when either side is not a version
export function compareVersions(a, b) {
  const x = parseVer(a), y = parseVer(b)
  if (!x || !y) return null
  for (let i = 0; i < 3; i++) if (x.n[i] !== y.n[i]) return x.n[i] < y.n[i] ? -1 : 1
  if (x.pre === y.pre) return 0
  if (!x.pre) return 1 // 1.0.2 > 1.0.2-beta
  if (!y.pre) return -1
  return x.pre < y.pre ? -1 : 1
}

export function heartbeat(id, v, now = Date.now()) {
  if (typeof id !== 'string' || !ID_RE.test(id) || typeof v !== 'string' || !VER_RE.test(v)) return false
  const cur = state.installs[deviceKey(id)]
  if (!cur) { if (Object.keys(state.installs).length >= MAX_IDS) return false; state.installs[deviceKey(id)] = { f: now, l: now, v } } else { cur.l = now; cur.v = v }
  dirty = true; ghDirty = true; return true
}
export function stats(now = Date.now()) {
  let live = 0, total = 0, sinceBoot = 0; const versions = {}, daily = {}
  for (const k in state.installs) { const i = state.installs[k]; total++; if (now - i.l <= LIVE_MS) live++; if (i.f >= BOOT_AT) sinceBoot++; versions[i.v] = (versions[i.v] || 0) + 1; const d = new Date(i.l).toISOString().slice(0, 10); daily[d] = (daily[d] || 0) + 1 }
  const today = new Date(now).toISOString().slice(0, 10)
  return { live, total, since_boot: sinceBoot, boot: BOOT_AT, versions, daily, today: daily[today] || 0, rejects: getRejects(), store: { durable: !!GH_TOKEN, loaded: ghLoaded, ok: ghLast.ok, at: ghLast.at, error: ghLast.error, repo: GH_REPO, path: GH_PATH, hashed: !!STATE_SALT } }
}
export const getKill = () => state.kill
const scopedTo = k => (typeof k.only_below === 'string' && k.only_below !== '' ? k.only_below : null)
// the kill object a given install should receive, or null. No only_below = today's behaviour (everyone).
export function killFor(v, k = getKill()) {
  if (!k.active) return null
  const below = scopedTo(k)
  if (!below) return { mode: k.mode, message: k.message }
  const cmp = compareVersions(v, below)
  if (cmp === null || cmp < 0) return { mode: k.mode, message: k.message } // missing/unparseable counts as old
  return null
}
// onlyBelow: undefined = keep the stored scope, null/'' = clear it, version string = set it
export function setKill(active, mode, message, onlyBelow) {
  const prev = state.kill || {}
  let scope = prev.only_below === undefined ? null : prev.only_below
  if (onlyBelow === null || onlyBelow === '') scope = null
  else if (typeof onlyBelow === 'string') { const p = parseVer(onlyBelow); if (!p) throw new Error('bad only_below'); scope = onlyBelow.trim() }
  state.kill = { active: !!active, mode: mode === 'block' ? 'block' : 'message', message: String(message || prev.message || DEFAULT_MSG).slice(0, 500), only_below: scope, updated: Date.now() }; dirty = true; ghDirty = true; save(); return state.kill
}

const buckets = new Map() // global (not per-IP: we never read IPs) flood guard
function floodOk(now) { const k = Math.floor(now / 1000), n = (buckets.get(k) || 0) + 1; buckets.set(k, n); for (const b of buckets.keys()) if (b < k - 5) buckets.delete(b); return n <= 200 }

const eq = (a, b) => { const x = crypto.createHash('sha256').update(String(a)).digest(), y = crypto.createHash('sha256').update(String(b)).digest(); return crypto.timingSafeEqual(x, y) }
function authed(req) {
  if (!ADMIN_PASSWORD) return false
  const h = req.headers.authorization || ''; if (!h.startsWith('Basic ')) return false
  const [, ...rest] = Buffer.from(h.slice(6), 'base64').toString().split(':'); return eq(rest.join(':'), ADMIN_PASSWORD)
}
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
const body = req => new Promise((ok, bad) => { let b = ''; req.on('data', c => { b += c; if (b.length > 4096) { bad(new Error('big')); req.destroy() } }); req.on('end', () => ok(b)); req.on('error', bad) })
const json = (res, code, o, extra = {}) => { res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', 'access-control-allow-origin': '*', ...extra }); res.end(JSON.stringify(o)) }

function dashboard() {
  const s = stats(), k = getKill(), rows = Object.entries(s.versions).sort().map(([v, n]) => `<tr><td>${esc(v)}</td><td>${n}</td></tr>`).join('')
  const days = Object.entries(s.daily).sort().slice(-14).map(([d, n]) => `<tr><td>${esc(d)}</td><td>${n}</td></tr>`).join('')
  const scope = scopedTo(k)
  return `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Drawinger monitor</title>
<style>body{font:16px system-ui;background:#16171b;color:#eee;max-width:640px;margin:24px auto;padding:0 16px}h1{color:#ff6a00}.c{display:flex;gap:12px}.b{flex:1;background:#23252b;border-radius:12px;padding:16px;text-align:center}.b b{display:block;font-size:40px;color:#ff6a00}table{width:100%;border-collapse:collapse;margin:8px 0}td{border-bottom:1px solid #333;padding:6px}textarea,select,button,input{font:inherit;width:100%;margin:6px 0;padding:8px;border-radius:8px;border:1px solid #444;background:#23252b;color:#eee}button{background:#ff6a00;color:#000;border:0;font-weight:700}</style>
<h1>Drawinger monitor</h1><div class=c><div class=b><b>${s.live}</b>live now</div><div class=b><b>${s.total}</b>total installs seen</div></div>
<h3>Versions</h3><table>${rows || '<tr><td>none yet</td></tr>'}</table><h3>Last 14 days (installs by last seen day)</h3><table>${days || '<tr><td>none yet</td></tr>'}</table>
<h3>Kill / message switch ${scope ? '(only versions older than ' + esc(scope) + ')' : '(everyone)'}</h3><p>Now: <b>${k.active ? 'ON (' + esc(k.mode) + ')' : 'off'}</b> ${esc(k.message)}</p>
<form method=post action=/admin/kill><input type=hidden name=csrf value="${csrfToken()}"><select name=active><option value=0${k.active ? '' : ' selected'}>Off</option><option value=1${k.active ? ' selected' : ''}>On</option></select>
<select name=mode><option value=message${k.mode === 'message' ? ' selected' : ''}>Show message only</option><option value=block${k.mode === 'block' ? ' selected' : ''}>Block the app with the message</option></select>
<input name=only_below value="${esc(scope || '')}" placeholder="Only versions older than, e.g. 1.0.2 (empty = everyone)">
<textarea name=message rows=3 maxlength=500 placeholder="Message shown to users">${esc(k.message)}</textarea><button>Save</button></form>
<p style="color:#888;font-size:13px">Counts are anonymous random install ids. No IPs are stored. Live = heartbeat within ${Math.round(LIVE_MS / 60000)} min.<br>Saved in ${esc(GH_REPO)}/${esc(GH_PATH)}: ${GH_TOKEN ? (ghLast.ok === false ? 'failing (' + esc(ghLast.error) + ')' : 'ok') : 'not configured (counts reset on restart)'}. This instance started ${esc(new Date(BOOT_AT).toISOString())}.</p>`
}
const csrfSecret = crypto.randomBytes(16).toString('hex')
function csrfToken() { return crypto.createHmac('sha256', csrfSecret).update('kill').digest('hex') }

export const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://x'), now = Date.now()
    if (req.method === 'OPTIONS') { res.writeHead(204, { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'POST, GET', 'access-control-allow-headers': 'content-type' }); return res.end() }
    if (u.pathname === '/health') return json(res, 200, { ok: true })
    if (u.pathname === '/v1/hb' && req.method === 'POST') {
      if (!floodOk(now)) { reject('flood'); return json(res, 429, { ok: false }) }
      let o; try { o = JSON.parse(await body(req)) } catch { reject('badJson'); return json(res, 400, { ok: false }) }
      const id = normId(o.id), v = normVer(o.v)
      const idOk = !!id, vOk = !!v
      if (!idOk) reject('badId', o)
      if (!vOk) reject('badVersion', o)
      if (idOk && vOk) { if (!heartbeat(id, v, now)) { reject('full', o); return json(res, 400, { ok: false }) } }
      const kill = killFor(v || o.v)
      // an install with a missing/unparseable version is not counted, but when the switch is scoped it is still told to update
      if (!idOk || (!vOk && !kill)) return json(res, 400, { ok: false })
      return json(res, 200, { ok: true, kill })
    }
    if (u.pathname.startsWith('/api/')) {
      const h = req.headers.authorization || ''
      if (!ADMIN_TOKEN || !h.startsWith('Bearer ') || !eq(h.slice(7), ADMIN_TOKEN)) return json(res, 401, { ok: false })
      if (u.pathname === '/api/stats' && req.method === 'GET') return json(res, 200, { ...stats(now), kill: getKill() })
      if (u.pathname === '/api/kill' && req.method === 'POST') {
        let o; try { o = JSON.parse(await body(req)) } catch { return json(res, 400, { ok: false }) }
        if (!o || typeof o.active !== 'boolean') return json(res, 400, { ok: false })
        const msg = typeof o.message === 'string' && o.message.trim() === LEGACY_BOT_MSG ? undefined : o.message
        let only // undefined = keep the stored scope, so a caller that never sends it can't widen a scoped switch to everyone
        if ('only_below' in o) {
          if (o.only_below === null || o.only_below === '') only = null
          else if (typeof o.only_below === 'string' && parseVer(o.only_below)) only = o.only_below
          else return json(res, 400, { ok: false, error: 'only_below must be a version like 1.0.2, or empty/null to clear' })
        }
        return json(res, 200, setKill(o.active, o.mode, msg, only))
      }
    }
    if (u.pathname.startsWith('/admin')) {
      if (!authed(req)) { res.writeHead(401, { 'www-authenticate': 'Basic realm="Drawinger monitor"', 'content-type': 'text/plain' }); return res.end('Login required') }
      if (u.pathname === '/admin' && req.method === 'GET') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }); return res.end(dashboard()) }
      if (u.pathname === '/admin/kill' && req.method === 'POST') {
        const f = new URLSearchParams(await body(req))
        if (!eq(f.get('csrf') || '', csrfToken())) { res.writeHead(403); return res.end('bad token') }
        const onlyRaw = f.get('only_below')
        try { setKill(f.get('active') === '1', f.get('mode'), f.get('message'), onlyRaw === null ? undefined : onlyRaw.trim()) } catch { res.writeHead(400, { 'content-type': 'text/plain' }); return res.end('only_below must be a version like 1.0.2') }
        res.writeHead(303, { location: '/admin' }); return res.end()
      }
      if (u.pathname === '/admin/stats.json') return json(res, 200, stats(now))
    }
    res.writeHead(404); res.end('not found')
  } catch { res.writeHead(500); res.end('error') }
})
if (process.argv[1] && import.meta.url === new URL('file://' + process.argv[1]).href) {
  if (!ADMIN_TOKEN || ADMIN_TOKEN.length < 12) { console.error('Set ADMIN_TOKEN (12+ chars)'); process.exit(1) }
  server.listen(PORT, () => console.log('monitor listening on', PORT)); process.on('SIGTERM', () => { save(); ghFlush().finally(() => process.exit(0)); setTimeout(() => process.exit(0), 4000).unref() })
}

