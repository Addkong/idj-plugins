/**
 * One（iOS App 协议逆向）— idj1 视频插件。
 * 协议：POST https://api.<host>/v2.5/<route>，表单整体 AES-128-CBC 加密
 * （key l*bv%Ziq000Biaog / iv 8597506002939249，Pkcs7），响应为密文 base64 或明文 JSON。
 * 签名：md5(md5(deviceName.ip.model.platform.ts.user_key.uuid) + salt)。
 * 播放：article/detail 取 video_hls → 拼 HLS 域名 → 播放列表是 AES-128-ECB 密文
 * （key saIZXc4yMvq0Iz56），插件解密成明文内联 hlsManifest；分段 ECB 声明 segmentDecrypt。
 */

const API_HOSTS = [
  'api-uat.61b7cb.com',
  'api.jrajocwx.com',
  'api.6ca2c98.com',
  'api.pkuxyz.com',
  'api.988068b.com',
  'api.a94e15d.com',
  'api.b33762e.com'
];
const API_VER = 'v2.5';
const APP_VERSION = '2.6.3.1';
const PLATFORM = '2';
const PSW_KEY = 'l*bv%Ziq000Biaog';
const AES_IV = '8597506002939249';
const SALT = 'm4n2hjPeYWkD6tFpqKF^3HO^h24P@idT';
const IP = '0.0.0.0';
const DEVICE_NAME = 'iPhone';
const MODEL = 'iPhone';
const MEDIA_KEY = 'saIZXc4yMvq0Iz56';
const SEARCH_PAGE_SIZE = 20;
const DAY_SCAN_LIMIT = 400;
const MAX_DESC = 12000;

// discovery（恒空）与 latest（article/last 仅单对象）实测价值低，裁剪。
const CATEGORIES = [
  { id: 'day', name: '每日推荐', isHome: true }
];

let hostIdx = 0;
let session = null;
let uuidCache = '';

function sleep(ms) {
  return new Promise((resolve) => {
    try { setTimeout(resolve, ms); } catch (e) { resolve(); }
  });
}

function getUuid() {
  if (!uuidCache) {
    const a = host.crypto.md5('one-uuid-' + Date.now() + '-' + Math.random(), { in: 'utf8', out: 'hex' });
    const h = (a + host.crypto.md5(a, { in: 'utf8', out: 'hex' })).slice(0, 32).toLowerCase();
    // 设备id 要求 8-4-4-4-12 小写格式
    uuidCache = h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20, 32);
  }
  return uuidCache;
}

function sign(ts, userKey) {
  const x = DEVICE_NAME + '.' + IP + '.' + MODEL + '.' + PLATFORM + '.' + ts + '.' + userKey + '.' + getUuid();
  const inner = host.crypto.md5(x, { in: 'utf8', out: 'hex' });
  return host.crypto.md5(inner + SALT, { in: 'utf8', out: 'hex' });
}

function formString(obj) {
  const out = [];
  for (const k of Object.keys(obj)) {
    const v = obj[k];
    out.push(encodeURIComponent(k) + '=' + encodeURIComponent(v == null ? '' : String(v)));
  }
  return out.join('&');
}

function aesCbcEncrypt(text) {
  return host.crypto.aes({
    op: 'encrypt', mode: 'cbc',
    key: PSW_KEY, keyEncoding: 'utf8',
    iv: AES_IV, ivEncoding: 'utf8',
    data: text, in: 'utf8', out: 'base64'
  });
}

function aesCbcDecrypt(b64) {
  return host.crypto.aes({
    op: 'decrypt', mode: 'cbc',
    key: PSW_KEY, keyEncoding: 'utf8',
    iv: AES_IV, ivEncoding: 'utf8',
    data: b64, in: 'base64', out: 'utf8'
  });
}

function decodeJson(text) {
  const s = String(text || '').trim();
  try { return JSON.parse(aesCbcDecrypt(s)); } catch (e) { /* 明文回退 */ }
  try { return JSON.parse(s); } catch (e) { throw host.error('E_PARSE', '接口响应不是 JSON'); }
}

function fmtDate(dt) {
  return dt.getFullYear() + '-' + (dt.getMonth() + 1) + '-' + dt.getDate();
}

function listFrom(d) {
  if (!d) return [];
  if (Array.isArray(d)) return d;
  for (const k of ['list', 'info', 'data', 'rows', 'items']) {
    if (Array.isArray(d[k])) return d[k];
  }
  if (d.id) return [d]; // article/last 返回单个文章对象
  return [];
}

function imageDomain() {
  const doms = (session && session.domains) || {};
  const list = Array.isArray(doms.image) && doms.image.length ? doms.image
    : (Array.isArray(doms.resource) && doms.resource.length ? doms.resource : []);
  return list.length ? String(list[0]).replace(/\/$/, '') : '';
}

function absImage(p) {
  const s = String(p || '').trim();
  if (!s) return '';
  if (/^https?:\/\//.test(s)) return s;
  const dom = imageDomain();
  if (!dom) return '';
  return dom + (s.charAt(0) === '/' ? s : '/' + s);
}

function articleItem(a) {
  const id = String((a && a.id) || '').trim();
  const title = String((a && a.title) || '').trim();
  if (!id || !title) return null;
  const it = { id, title };
  const cover = absImage(a.thumb || a.thumbnail || a.thumb_tiny);
  if (cover) it.cover = cover;
  if (a.number) it.remarks = String(a.number);
  return it;
}

async function ensureSession() {
  if (session) return session;
  let last = null;
  for (let i = 0; i < API_HOSTS.length; i++) {
    const idx = (hostIdx + i) % API_HOSTS.length;
    const h = API_HOSTS[idx];
    try {
      const j = await rawPost(h, '/' + API_VER + '/bootstrap', { channel_code: '' });
      if (j && j.code === 200 && j.data) {
        hostIdx = idx;
        const user = j.data.user || {};
        session = {
          host: h,
          userKey: String(user.user_key || ''),
          token: String(user.token || ''),
          domains: j.data.domain || {}
        };
        return session;
      }
      last = host.error('E_HTTP', h + ' bootstrap 返回 code ' + (j && j.code));
    } catch (e) { last = e; }
  }
  throw last || host.error('E_NETWORK', '接口主机全部不可用');
}

async function rawPost(h, path, payload) {
  const uk = session ? session.userKey : '';
  const tk = session ? session.token : '';
  for (let a = 1; a <= 8; a++) {
    const ts = Math.round(Date.now() / 1000).toString();
    const headers = {
      timestamp: ts, token: tk, uuid: getUuid(),
      'app-version': APP_VERSION, app_version: APP_VERSION,
      'user-key': uk, platform: PLATFORM, ip: IP,
      sign: sign(ts, uk), brand: DEVICE_NAME, model: MODEL
    };
    const body = aesCbcEncrypt(formString(Object.assign({}, payload, headers)));
    let res;
    try {
      res = await host.http.request({
        url: 'https://' + h + path,
        method: 'POST',
        headers: Object.assign({ 'Content-Type': 'application/x-www-form-urlencoded;charset=utf-8' }, headers),
        body,
        timeout: 20000
      });
    } catch (e) {
      if (a < 8) { await sleep(1500); continue; }
      throw e;
    }
    if (res.status !== 200) {
      if (a < 8) { await sleep(1500); continue; }
      throw host.error('E_HTTP', h + path + ' 返回 HTTP ' + res.status);
    }
    const j = decodeJson(res.body);
    if ((j.code === 412 || j.code === 406) && a < 8) { await sleep(1500); continue; }
    return j;
  }
  throw host.error('E_RATE_LIMIT', path + ' 连续 8 次未成功');
}

async function call(route, payload) {
  await ensureSession();
  let last = null;
  for (let a = 1; a <= 4; a++) {
    try {
      const j = await rawPost(session.host, '/' + API_VER + route, payload || {});
      if (j.code === 200) return j.data;
      last = host.error(j.code === 412 ? 'E_RATE_LIMIT' : 'E_INTERNAL',
        (j.message || '接口返回 ' + j.code));
    } catch (e) { last = e; }
    if (a < 4) await sleep(1200);
  }
  throw last;
}

// --- 列表路由 ---

function dayDate(offset) {
  const d = new Date();
  d.setDate(d.getDate() - offset);
  return d.getFullYear() + '-' + (d.getMonth() + 1) + '-' + d.getDate();
}



// 「每日推荐」：按 published_at 倒序回扫。
// 内容止于某日、更新侧全空（粗扫证实单调），先二分定位边界，
// 再向下线性收集「有内容的日期」；缓存已扫偏移避免每页从头回扫。
let dayCache = null;

async function dayItems(dateStr) {
  return listFrom(await call('/article/day', {
    published_at: dateStr, page: 1
  })).map(articleItem).filter(Boolean);
}

async function scanDays(need) {
  if (!dayCache) dayCache = { scannedTo: 0, located: false, days: [] };
  if (!dayCache.located) {
    dayCache.located = true;
    // 二分找最近有内容的日期偏移（假设 250 天前有内容）
    if ((await dayItems(dayDate(250))).length) {
      let lo = 0, hi = 250;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if ((await dayItems(dayDate(mid))).length) hi = mid;
        else lo = mid + 1;
      }
      dayCache.scannedTo = lo;
    }
  }
  let i = dayCache.scannedTo;
  while (dayCache.days.length < need && i < DAY_SCAN_LIMIT) {
    const arr = await dayItems(dayDate(i));
    if (arr.length) dayCache.days.push({ date: dayDate(i), items: arr });
    i++;
  }
  dayCache.scannedTo = i;
  return dayCache.days;
}

async function listDay(page) {
  const days = await scanDays(page);
  if (days.length < page) return { items: [], page, hasMore: false };
  const items = days[page - 1].items;
  return { items, page, hasMore: true };
}

// --- 详情 ---

function stripHtml(s) {
  return String(s)
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .trim();
}

function detailOut(d) {
  const title = String(d.title || '').trim();
  if (!title) throw host.error('E_PARSE', '详情缺少标题');
  const out = { title };
  const cover = absImage(d.thumb || d.thumbnail || '');
  if (cover) out.cover = cover;
  const content = String(d.content || d.description || '');
  const blocks = [];
  const imgs = content.match(/<img[^>]+src="([^"]+)"/gi) || [];
  for (const tag of imgs) {
    const m = /src="([^"]+)"/i.exec(tag);
    const u = m ? absImage(m[1]) : '';
    if (u) blocks.push({ type: 'image', url: u });
  }
  const text = stripHtml(d.content || '');
  if (text) out.desc = text.slice(0, MAX_DESC);
  else if (d.description) out.desc = String(d.description).slice(0, MAX_DESC);
  if (d.author) out.author = String(d.author);
  if (blocks.length) out.blocks = blocks.slice(0, 80);
  if (blocks.length && !out.cover) out.cover = blocks[0].url;
  return out;
}

// --- 播放 ---

function ecbDecryptStr(data, enc) {
  try {
    return String(host.crypto.aes({
      op: 'decrypt', mode: 'ecb',
      key: MEDIA_KEY, keyEncoding: 'utf8',
      data, in: enc, out: 'utf8'
    }));
  } catch (e) { return null; }
}

function playlistText(body) {
  if (body == null) return null;
  if (typeof body !== 'string') {
    // 字节形态：转 base64 再解
    try {
      const bytes = body instanceof Uint8Array ? body
        : (body.buffer instanceof ArrayBuffer ? new Uint8Array(body.buffer) : null);
      if (!bytes) return null;
      let bin = '';
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      const b64 = btoa(bin);
      const t = ecbDecryptStr(b64, 'base64');
      return t && /^#extm3u/i.test(t.trim()) ? t : null;
    } catch (e) { return null; }
  }
  const raw = body.trim();
  if (!raw) return null;
  if (/^#extm3u/i.test(raw)) return raw;
  // 密文按 base64 编码
  let t = ecbDecryptStr(raw, 'base64');
  if (t && /^#extm3u/i.test(t.trim())) return t;
  // 密文按字符串原样（utf8 字节）解密
  t = ecbDecryptStr(raw, 'utf8');
  if (t && /^#extm3u/i.test(t.trim())) return t;
  // 密文按 latin1 字节还原
  t = ecbDecryptStr(raw, 'latin1');
  if (t && /^#extm3u/i.test(t.trim())) return t;
  return null;
}

async function fetchPlaylist(rel) {
  const doms = (session && session.domains && session.domains.video_hls) || [];
  for (const dom of doms) {
    const base = String(dom).replace(/\/$/, '');
    const url = base + (rel.charAt(0) === '/' ? rel : '/' + rel);
    try {
      const res = await host.http.request({ url, method: 'GET', timeout: 20000 });
      if (res.status !== 200) continue;
      const text = playlistText(res.body);
      if (text) return { url, text };
    } catch (e) { /* 换下一个域名 */ }
  }
  return null;
}

export default {
  async home() {
    const categories = CATEGORIES.map(c => {
      const o = { id: c.id, name: c.name };
      if (c.isHome) o.isHome = true;
      return o;
    });
    // 首页条目容错：article/last 偶发 500 时退回「最近有内容的日期」
    let items = [];
    try {
      items = listFrom(await call('/article/last', {})).map(articleItem).filter(Boolean);
    } catch (e) {
      try {
        const days = await scanDays(1);
        if (days.length) items = days[0].items;
      } catch (e2) { /* home items 可为空 */ }
    }
    return { categories, items };
  },

  async category(ctx) {
    const id = String((ctx && ctx.id) || '');
    const page = Math.max(1, parseInt(ctx && ctx.page, 10) || 1);
    if (id === 'day') return listDay(page);
    throw host.error('E_NOT_FOUND', '未知分类：' + id);
  },

  async search(ctx) {
    const keyword = String((ctx && ctx.keyword) || '').trim();
    if (!keyword) throw host.error('E_PARSE', '搜索关键词为空');
    const page = Math.max(1, parseInt(ctx && ctx.page, 10) || 1);
    const items = listFrom(await call('/article/search', {
      keyword, model_id: '', page, size: SEARCH_PAGE_SIZE, subtitle: '', sort: 'published_at', buy: ''
    })).map(articleItem).filter(Boolean);
    return { items, page, hasMore: items.length >= SEARCH_PAGE_SIZE };
  },

  async detail(ctx) {
    const id = String((ctx && ctx.id) || '');
    if (!id) throw host.error('E_PARSE', '详情 id 为空');
    const d = await call('/article/detail', { id });
    if (!d || !d.id) throw host.error('E_NOT_FOUND', '文章不存在：' + id);
    return detailOut(d);
  },

  async play(ctx) {
    const id = String((ctx && ctx.id) || '');
    if (!id) throw host.error('E_PARSE', '播放 id 为空');
    await ensureSession();
    const d = await call('/article/detail', { id });
    if (!d || !d.id) throw host.error('E_NOT_FOUND', '文章不存在：' + id);
    const rel = String(d.video_hls || '').trim();
    if (!rel) throw host.error('E_NOT_FOUND', '该文章暂无播放源（video_hls 为空）');
    const got = await fetchPlaylist(rel);
    if (!got) throw host.error('E_NOT_FOUND', '播放列表不可用：' + rel);
    return {
      streams: [{
        name: 'HLS',
        url: got.url,
        format: 'hls',
        hlsManifest: got.text,
        segmentDecrypt: {
          mode: 'ecb', key: MEDIA_KEY, keyEncoding: 'utf8',
          in: 'base64', out: 'utf8'
        }
      }]
    };
  }
};