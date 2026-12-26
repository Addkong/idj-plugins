/**
 * 1024视频（1024videos.xyz）— idj1 视频插件。
 * 站点为 Angular SPA + 加密 JSON API：POST https://v2.<host>/js，
 * 信封 {deviceInfo,app,isStandalone,theLink,uuid,url,version,...}，
 * 响应 {r} 为 base64（AES-256-CBC，OpenSSL "Salted__" + EVP_BytesToKey/MD5 链，口令 xxx）或明文 JSON。
 * VIP 绕过：伪造 CapacitorStorage.SevenVideoUser（future activeUntil），请求带 Authorization: Bearer faketoken。
 */

const SITE = 'https://1024videos.xyz';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';
const API_HOSTS = ['v2.cdn199.com', 'v2.kekecdn.net', 'v2.luchu.org', 'v2.madou.ws', 'v2.papapa.biz', 'v2.xiaoshuo.info', 'v2.xiaoshuo.la'];
const VIDEO_PAGE_SIZE = 8;
const POST_PAGE_SIZE = 24;
const SEARCH_PAGE_SIZE = 24;
const MAX_BLOCKS = 80;
const MAX_DESC = 12000;

const VIDEO_CATEGORIES = [
  { id: 'home_high_8', name: '站长推荐', isHome: true },
  { id: 'home_hot_8', name: '国产自拍' },
  { id: 'home_vip_8', name: '国产制片厂' },
  { id: 'home_swag_8', name: '台灣SWAG全集' },
  { id: 'home_banana_8', name: '奶工作室' },
  { id: 'home_japan_8', name: '日本AV' },
  { id: 'home_pissvids_8', name: '欧美(VIP)' },
  { id: 'home_torture_8', name: '重口系列' }
];

const POST_CATEGORIES = [
  { id: 'post_all', name: '最新发帖', cat: 'all' },
  { id: 'post_self', name: '自拍达人', cat: '自拍达人' },
  { id: 'post_ori', name: '原创自拍区', cat: '原创自拍区' },
  { id: 'post_wife', name: '我爱我妻', cat: '我爱我妻' },
  { id: 'post_sex', name: '性趣闲谈', cat: '性趣闲谈' },
  { id: 'post_health', name: '两性健康', cat: '两性健康' },
  { id: 'post_overseas', name: '海外专区', cat: '海外专区' }
];

let apiHostIdx = 0;

/** base64 → hex；"Salted__" 头则走 EVP_BytesToKey(MD5×3) + AES-256-CBC 解密，否则明文 JSON。 */
function decrypt(r) {
  const hex = host.codec.convert(r, 'base64', 'hex');
  if (hex.slice(0, 16) !== '53616c7465645f5f') return JSON.parse(host.codec.convert(hex, 'hex', 'utf8'));
  const salt = hex.slice(16, 32);
  const px = host.codec.hexEncode('xxx');
  const d1 = host.crypto.md5(px + salt, { in: 'hex', out: 'hex' });
  const d2 = host.crypto.md5(d1 + px + salt, { in: 'hex', out: 'hex' });
  const d3 = host.crypto.md5(d2 + px + salt, { in: 'hex', out: 'hex' });
  const json = host.crypto.aes({
    op: 'decrypt', mode: 'cbc',
    key: d1 + d2, keyEncoding: 'hex',
    iv: d3, ivEncoding: 'hex',
    data: hex.slice(32), in: 'hex', out: 'utf8'
  });
  return JSON.parse(json);
}

/** POST 加密 API；7 个接口主机逐个回退，成功后缓存可用主机；全部主机被拦 → E_BLOCKED。 */
async function call(route, extra) {
  const body = JSON.stringify(Object.assign({
    deviceInfo: {}, app: '1024videos.xyz', isStandalone: false, theLink: 'novaluenull',
    uuid: 'U' + Date.now(), url: route, version: '260901'
  }, extra || {}));
  let last = null;
  let blockedCount = 0;
  for (let i = 0; i < API_HOSTS.length; i++) {
    const idx = (apiHostIdx + i) % API_HOSTS.length;
    try {
      const res = await host.http.request({
        url: 'https://' + API_HOSTS[idx] + '/js',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer faketoken',
          'Origin': SITE,
          'Referer': SITE + '/',
          'User-Agent': UA,
          'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.7'
        },
        body,
        timeout: 20000
      });
      if (res.status === 403 && String(res.body || '').indexOf('"blocked"') !== -1) {
        blockedCount++;
        continue;
      }
      if (res.status !== 200) {
        last = host.error('E_HTTP', API_HOSTS[idx] + ' 返回 HTTP ' + res.status);
        continue;
      }
      let j;
      try { j = JSON.parse(res.body); } catch (e) { throw host.error('E_PARSE', API_HOSTS[idx] + ' 响应不是 JSON'); }
      apiHostIdx = idx;
      return j && typeof j.r === 'string' ? decrypt(j.r) : j;
    } catch (e) {
      last = e;
    }
  }
  if (blockedCount === API_HOSTS.length) {
    throw host.error('E_BLOCKED', '当前节点所有接口主机对数据路由返回 blocked，请更换节点后重试（判定：POST /js 返回 200=可用，403 blocked=被封）');
  }
  throw last || host.error('E_NETWORK', '接口主机全部不可用');
}

function videoItem(v) {
  const id = String(v.id || v.vId || '').trim();
  const title = String(v.title || '').trim();
  if (!id || !title) return null;
  const covers = Array.isArray(v.thumbnails) && v.thumbnails.length ? v.thumbnails : (Array.isArray(v.thumbNails) ? v.thumbNails : []);
  const it = { id, title };
  if (covers.length && /^https?:\/\//.test(covers[0])) it.cover = covers[0];
  if (v.durationStr) it.remarks = String(v.durationStr);
  return it;
}

function postItem(p) {
  const id = String(p.id || '').trim();
  const title = String(p.title || '').trim();
  if (!id || !title) return null;
  const it = { id: 'post_' + id, title };
  if (p.category) it.remarks = String(p.category);
  return it;
}

async function listVideos(type, page) {
  const arr = await call('/sevenVideos?page=' + page + '&type=' + encodeURIComponent(type));
  if (!Array.isArray(arr)) throw host.error('E_PARSE', '视频列表不是数组');
  return arr.map(videoItem).filter(Boolean);
}

async function listPosts(cat, page) {
  const arr = await call('/sevenVideoPosts?page=' + page + '&category=' + encodeURIComponent(cat) + '&dataType=');
  if (!Array.isArray(arr)) throw host.error('E_PARSE', '帖子列表不是数组');
  return arr.map(postItem).filter(Boolean);
}

function videoDetail(d) {
  const title = String(d.title || '').trim();
  if (!title) throw host.error('E_PARSE', '视频详情缺少标题');
  const covers = Array.isArray(d.thumbnails) ? d.thumbnails : [];
  const urls = Array.isArray(d.m3u8s) && d.m3u8s.length ? d.m3u8s : (d.m3u8 ? [d.m3u8] : []);
  const out = {
    title,
    desc: String(d.keywords_gem || d.tags || '').slice(0, MAX_DESC),
    lines: urls.map((u, i) => ({
      name: '线路' + (i + 1),
      episodes: [{ id: String(i), name: '正片' }]
    }))
  };
  if (covers.length && /^https?:\/\//.test(covers[0])) out.cover = covers[0];
  if (!out.lines.length) throw host.error('E_NOT_FOUND', '该视频暂无播放源');
  return out;
}

function postDetail(p) {
  const title = String(p.title || '').trim();
  if (!title) throw host.error('E_PARSE', '帖子详情缺少标题');
  const images = Array.isArray(p.images) ? p.images.filter(u => /^https:\/\//.test(u)) : [];
  const out = {
    title,
    desc: String(p.content || '').slice(0, MAX_DESC),
    blocks: images.slice(0, MAX_BLOCKS).map(u => ({ type: 'image', url: u }))
  };
  if (images.length) out.cover = images[0];
  return out;
}

export default {
  async home() {
    const categories = VIDEO_CATEGORIES.concat(POST_CATEGORIES).map(c => {
      const o = { id: c.id, name: c.name };
      if (c.isHome) o.isHome = true;
      return o;
    });
    const items = await listVideos('home_high_8', 1);
    return { categories, items };
  },

  async category(ctx) {
    const id = String((ctx && ctx.id) || '');
    const page = Math.max(1, parseInt(ctx && ctx.page, 10) || 1);
    const v = VIDEO_CATEGORIES.find(c => c.id === id);
    if (v) {
      const items = await listVideos(v.id, page);
      return { items, page, hasMore: items.length >= VIDEO_PAGE_SIZE };
    }
    const p = POST_CATEGORIES.find(c => c.id === id);
    if (p) {
      const items = await listPosts(p.cat, page);
      return { items, page, hasMore: items.length >= POST_PAGE_SIZE };
    }
    throw host.error('E_NOT_FOUND', '未知分类：' + id);
  },

  async search(ctx) {
    const keyword = String((ctx && ctx.keyword) || '').trim();
    if (!keyword) throw host.error('E_PARSE', '搜索关键词为空');
    const page = Math.max(1, parseInt(ctx && ctx.page, 10) || 1);
    const arr = await call('/searchSevenVideos', {
      page, keywords: keyword,
      filterCategory: 'all', filterTimeInDays: 'all', filterViews: 'all', filterDurationInMins: 'all',
      sortBy: 'time', keywordLogic: 'or'
    });
    if (!Array.isArray(arr)) throw host.error('E_PARSE', '搜索结果不是数组');
    const items = arr.map(videoItem).filter(Boolean);
    return { items, page, hasMore: items.length >= SEARCH_PAGE_SIZE };
  },

  async detail(ctx) {
    const id = String((ctx && ctx.id) || '');
    if (!id) throw host.error('E_PARSE', '详情 id 为空');
    const post = /^post_(\d+)$/.exec(id);
    if (post) {
      const d = await call('/sevenVideoPost/' + post[1]);
      if (!d || typeof d !== 'object') throw host.error('E_NOT_FOUND', '帖子不存在：' + id);
      return postDetail(d);
    }
    const d = await call('/sevenVideos/' + encodeURIComponent(id));
    if (!d || typeof d !== 'object') throw host.error('E_NOT_FOUND', '视频不存在：' + id);
    return videoDetail(d);
  },

  async play(ctx) {
    const id = String((ctx && ctx.id) || '');
    if (!id) throw host.error('E_PARSE', '播放 id 为空');
    if (/^post_/.test(id)) throw host.error('E_UNSUPPORTED', '图文帖子没有播放源');
    // 播放时重取详情：m3u8s[0] 可能带过期签名 token（tm.losers.app）。
    const d = await call('/sevenVideos/' + encodeURIComponent(id));
    if (!d || typeof d !== 'object') throw host.error('E_NOT_FOUND', '视频不存在：' + id);
    const urls = Array.isArray(d.m3u8s) && d.m3u8s.length ? d.m3u8s : (d.m3u8 ? [d.m3u8] : []);
    if (!urls.length) throw host.error('E_NOT_FOUND', '该视频暂无播放源');
    let idx = 0;
    const line = String((ctx && ctx.line) || '');
    if (/^\d+$/.test(line)) idx = parseInt(line, 10);
    else if (/^线路(\d+)$/.test(line)) idx = parseInt(RegExp.$1, 10) - 1;
    if (!(idx >= 0 && idx < urls.length)) idx = 0;
    return {
      streams: [{
        name: '线路' + (idx + 1),
        url: urls[idx],
        format: 'hls',
        headers: { Origin: SITE, Referer: SITE + '/', 'User-Agent': UA }
      }]
    };
  }
};