// ============================================================================
// DoH Gateway for Cloudflare Pages Functions
// 支持：RFC 8484 wireformat（GET ?dns= / POST） + JSON API（?name=&type=）
// 能力：广告过滤 / 国内国外分流 / ECS 双向策略 / 缓存 / 上游竞速与回退
// 依赖：无（纯 Uint8Array + DataView，不强制 nodejs_compat）
// ============================================================================

const CN_UPSTREAMS = [
  'https://dns.alidns.com/dns-query',
  'https://doh.pub/dns-query',
];

const FOREIGN_UPSTREAMS = [
  'https://cloudflare-dns.com/dns-query',
  'https://dns.google/dns-query',
];

const UPSTREAM_TIMEOUT_MS = 2500;
const MAX_DNS_MESSAGE_BYTES = 4096;
const CACHE_TTL_CAP = 300;

// 常见 qtype 文本 → 数值映射（JSON API 用）
const TYPE_MAP = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16,
  AAAA: 28, SRV: 33, SVCB: 64, HTTPS: 65, ANY: 255,
};

// 数值 → 文本（JSON 响应用）
const TYPE_REVERSE = Object.fromEntries(
  Object.entries(TYPE_MAP).map(([k, v]) => [v, k])
);

let cnSet = null;
let adSet = null;
let rulesLoaded = false;
let rulesLoadPromise = null;

// ---------------------------------------------------------------------------
// 规则加载（惰性、去重、失败降级）
// ---------------------------------------------------------------------------
async function loadRules(requestUrl) {
  if (rulesLoaded) return;
  if (rulesLoadPromise) return rulesLoadPromise;

  rulesLoadPromise = (async () => {
    try {
      const [cnRes, adRes] = await Promise.all([
        fetch(new URL('/rules/cn.json', requestUrl)),
        fetch(new URL('/rules/adblock.json', requestUrl)),
      ]);
      if (cnRes.ok) {
        const arr = await cnRes.json();
        if (Array.isArray(arr)) cnSet = new Set(arr.map(s => s.toLowerCase()));
      }
      if (adRes.ok) {
        const arr = await adRes.json();
        if (Array.isArray(arr)) adSet = new Set(arr.map(s => s.toLowerCase()));
      }
    } catch (e) {
      // 降级：cnSet/adSet 保持 null，后续按“非国内、不拦截”处理
      console.warn('rules load failed, degrade to foreign-only', e);
    } finally {
      rulesLoaded = true;
      rulesLoadPromise = null;
    }
  })();

  return rulesLoadPromise;
}

// ---------------------------------------------------------------------------
// 域名工具
// ---------------------------------------------------------------------------
function normalizeDomain(name) {
  if (!name || typeof name !== 'string') return '';
  return name.trim().toLowerCase().replace(/\.+$/, '');
}

// 逐级后缀匹配：a.b.example.com → 检查 a.b.example.com / b.example.com / example.com / com
function isInSet(domain, set) {
  if (!set || !domain) return false;
  const parts = domain.split('.');
  for (let i = 0; i < parts.length; i++) {
    if (set.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

// 判断是否为公网 IP（简单过滤私有/保留段）
function isPublicIp(ip) {
  if (!ip) return false;
  if (ip.includes(':')) {
    // IPv6：排除 ::1、fc00::/7、fe80::/10 等常见内网段
    const low = ip.toLowerCase();
    if (low === '::1' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe8') || low.startsWith('fe9') || low.startsWith('fea') || low.startsWith('feb')) return false;
    return true;
  }
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(p => Number.isNaN(p) || p < 0 || p > 255)) return false;
  const [a, b] = parts;
  if (a === 10) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 127) return false;
  if (a === 169 && b === 254) return false;
  return true;
}

// ---------------------------------------------------------------------------
// DNS 报文编解码（纯 Uint8Array，无 Buffer 依赖）
// ---------------------------------------------------------------------------

/** 解析 DNS wireformat 头部 + Question，返回 { id, flags, labels, name, qtype, qclass, questionEnd } */
function parseDnsQuestion(buf) {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (buf.byteLength < 12) throw new Error('DNS message too short');

  const id = view.getUint16(0);
  const flags = view.getUint16(2);
  const qdcount = view.getUint16(4);
  if (qdcount < 1) throw new Error('No question section');

  let offset = 12;
  const labels = [];
  while (offset < buf.byteLength) {
    const len = buf[offset];
    if (len === 0) { offset += 1; break; }
    if ((len & 0xc0) === 0xc0) {
      // 压缩指针：Question 段理论上不应出现，但防御性处理
      offset += 2;
      break;
    }
    if (offset + 1 + len > buf.byteLength) throw new Error('Truncated label');
    const label = new TextDecoder('ascii').decode(buf.slice(offset + 1, offset + 1 + len));
    labels.push(label);
    offset += 1 + len;
  }

  if (offset + 4 > buf.byteLength) throw new Error('Truncated question');
  const qtype = view.getUint16(offset);
  const qclass = view.getUint16(offset + 2);

  return {
    id, flags,
    labels,
    name: normalizeDomain(labels.join('.')),
    qtype,
    qclass,
    questionEnd: offset + 4,
  };
}

/** 构造查询报文。ecs 为 { ip, prefix } 或 null。 */
function buildQuery(info, ecs) {
  const header = new Uint8Array(12);
  const hv = new DataView(header.buffer);
  hv.setUint16(0, info.id);
  hv.setUint16(2, 0x0100); // RD=1
  hv.setUint16(4, 1);      // QDCOUNT
  hv.setUint16(10, ecs ? 1 : 0); // ARCOUNT

  const questionParts = [];
  for (const label of info.labels) {
    const bytes = new TextEncoder().encode(label);
    questionParts.push(new Uint8Array([bytes.length]), bytes);
  }
  questionParts.push(new Uint8Array([0]));
  const qt = new Uint8Array(4);
  const qtv = new DataView(qt.buffer);
  qtv.setUint16(0, info.qtype);
  qtv.setUint16(2, info.qclass);
  questionParts.push(qt);

  const question = concatUint8(questionParts);

  if (!ecs) return concatUint8([header, question]);

  const ecsOpt = buildEcsOption(ecs.ip, ecs.prefix);
  // OPT RR: NAME(1=0), TYPE(2=41), CLASS(2=4096), TTL(4=0), RDLEN(2), RDATA
  const optHeader = new Uint8Array(11);
  const ov = new DataView(optHeader.buffer);
  optHeader[0] = 0;
  ov.setUint16(1, 41);
  ov.setUint16(3, 4096);
  ov.setUint32(5, 0);
  ov.setUint16(9, ecsOpt.byteLength);

  return concatUint8([header, question, optHeader, ecsOpt]);
}

function buildEcsOption(ip, prefix) {
  let family, addrBytes, sourcePrefix;
  if (ip.includes(':')) {
    family = 2;
    sourcePrefix = prefix || 48;
    addrBytes = ipv6ToBytes(ip).slice(0, Math.ceil(sourcePrefix / 8));
  } else {
    family = 1;
    sourcePrefix = prefix || 24;
    const parts = ip.split('.').map(Number);
    addrBytes = new Uint8Array(parts.slice(0, Math.ceil(sourcePrefix / 8)));
  }

  const optionLen = 4 + addrBytes.byteLength;
  const buf = new Uint8Array(4 + optionLen);
  const view = new DataView(buf.buffer);
  view.setUint16(0, 8);          // ECS option code
  view.setUint16(2, optionLen);
  view.setUint16(4, family);
  buf[6] = sourcePrefix;
  buf[7] = 0;                    // scope prefix-length
  buf.set(addrBytes, 8);
  return buf;
}

function ipv6ToBytes(ip) {
  // 处理 ::ffff:x.x.x.x 和 ::x.x.x.x
  if (ip.includes('.')) {
    const idx = ip.lastIndexOf(':');
    const v4 = ip.slice(idx + 1);
    const v4Bytes = new Uint8Array(v4.split('.').map(Number));
    const prefix = ip.slice(0, idx + 1);
    if (prefix === '::ffff:' || prefix === '::') {
      const buf = new Uint8Array(16);
      buf[10] = 0xff; buf[11] = 0xff;
      buf.set(v4Bytes, 12);
      return buf;
    }
  }
  const parts = ip.split('::');
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts[1] ? parts[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  const groups = [...head, ...Array(missing).fill('0'), ...tail];
  const buf = new Uint8Array(16);
  const view = new DataView(buf.buffer);
  groups.forEach((g, i) => view.setUint16(i * 2, parseInt(g, 16) || 0));
  return buf;
}

function concatUint8(arrays) {
  const total = arrays.reduce((s, a) => s + a.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.byteLength;
  }
  return out;
}

/** 从上游 wireformat 响应中提取最小 TTL，用于缓存 */
function extractMinTtl(responseBuf) {
  try {
    const view = new DataView(responseBuf.buffer, responseBuf.byteOffset, responseBuf.byteLength);
    if (responseBuf.byteLength < 12) return 60;
    const ancount = view.getUint16(6);
    if (ancount === 0) return 60;

    // 跳过 header + question（简单扫描，利用 name 压缩指针特性）
    let offset = 12;
    const qdcount = view.getUint16(4);
    for (let i = 0; i < qdcount; i++) {
      // 跳过 QNAME
      while (offset < responseBuf.byteLength && responseBuf[offset] !== 0) {
        if ((responseBuf[offset] & 0xc0) === 0xc0) { offset += 2; break; }
        offset += 1 + responseBuf[offset];
      }
      if (responseBuf[offset] === 0) offset += 1;
      offset += 4; // QTYPE + QCLASS
    }

    let minTtl = CACHE_TTL_CAP;
    for (let i = 0; i < ancount && offset < responseBuf.byteLength; i++) {
      // 跳过 NAME（可能压缩指针）
      if ((responseBuf[offset] & 0xc0) === 0xc0) {
        offset += 2;
      } else {
        while (offset < responseBuf.byteLength && responseBuf[offset] !== 0) {
          offset += 1 + responseBuf[offset];
        }
        offset += 1;
      }
      if (offset + 10 > responseBuf.byteLength) break;
      const ttl = view.getUint32(offset + 4);
      if (ttl < minTtl) minTtl = ttl;
      const rdlen = view.getUint16(offset + 8);
      offset += 10 + rdlen;
    }
    return Math.max(1, Math.min(minTtl, CACHE_TTL_CAP));
  } catch {
    return 60;
  }
}

/** 构造 NXDOMAIN 响应（wireformat） */
function buildNxdomain(info) {
  const header = new Uint8Array(12);
  const view = new DataView(header.buffer);
  view.setUint16(0, info.id);
  view.setUint16(2, 0x8183); // QR=1 RD=1 RA=1 RCODE=3
  view.setUint16(4, 1);
  return concatUint8([header, info.raw.slice(12, info.questionEnd)]);
}

/** 构造错误响应（wireformat） */
function buildErrorResponse(info, rcode) {
  const header = new Uint8Array(12);
  const view = new DataView(header.buffer);
  view.setUint16(0, info.id);
  view.setUint16(2, 0x8180 | (rcode & 0x0f));
  view.setUint16(4, 1);
  return concatUint8([header, info.raw.slice(12, info.questionEnd)]);
}

// ---------------------------------------------------------------------------
// wireformat 解析为 JSON（用于 JSON API 响应）
// ---------------------------------------------------------------------------
function wireformatToJson(buf, queryName, queryType) {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const status = view.getUint16(2) & 0x0f;
  const tc = (view.getUint16(2) & 0x0200) !== 0;
  const ra = (view.getUint16(2) & 0x0080) !== 0;
  const ad = (view.getUint16(2) & 0x0020) !== 0;

  const result = {
    Status: status,
    TC: tc,
    RD: true,
    RA: ra,
    AD: ad,
    CD: false,
    Question: [{ name: queryName + '.', type: queryType }],
  };

  if (status !== 0) return result;

  const ancount = view.getUint16(6);
  if (ancount === 0) return result;

  // 跳过 question
  let offset = 12;
  const qdcount = view.getUint16(4);
  for (let i = 0; i < qdcount; i++) {
    while (offset < buf.byteLength && buf[offset] !== 0) {
      if ((buf[offset] & 0xc0) === 0xc0) { offset += 2; break; }
      offset += 1 + buf[offset];
    }
    if (buf[offset] === 0) offset += 1;
    offset += 4;
  }

  const answers = [];
  for (let i = 0; i < ancount && offset < buf.byteLength; i++) {
    // 解析 NAME
    let name = '';
    if ((buf[offset] & 0xc0) === 0xc0) {
      // 压缩指针：跳过，但为了 JSON 中的 name 字段，需要回溯解析
      const ptr = ((buf[offset] & 0x3f) << 8) | buf[offset + 1];
      name = readNameFromOffset(buf, ptr);
      offset += 2;
    } else {
      const start = offset;
      while (offset < buf.byteLength && buf[offset] !== 0) {
        offset += 1 + buf[offset];
      }
      offset += 1;
      name = readNameFromOffset(buf, start);
    }

    if (offset + 10 > buf.byteLength) break;
    const type = view.getUint16(offset);
    const ttl = view.getUint32(offset + 4);
    const rdlen = view.getUint16(offset + 8);
    offset += 10;

    if (offset + rdlen > buf.byteLength) break;
    const rdata = buf.slice(offset, offset + rdlen);
    const data = formatRdata(type, rdata, buf, offset);
    offset += rdlen;

    answers.push({
      name: name ? name + '.' : '',
      type,
      TTL: ttl,
      data,
    });
  }

  if (answers.length) result.Answer = answers;
  return result;
}

function readNameFromOffset(buf, offset) {
  const labels = [];
  let o = offset;
  let safety = 0;
  while (o < buf.byteLength && safety < 128) {
    safety++;
    const len = buf[o];
    if (len === 0) break;
    if ((len & 0xc0) === 0xc0) {
      const ptr = ((len & 0x3f) << 8) | buf[o + 1];
      const sub = readNameFromOffset(buf, ptr);
      if (sub) labels.push(sub);
      break;
    }
    labels.push(new TextDecoder('ascii').decode(buf.slice(o + 1, o + 1 + len)));
    o += 1 + len;
  }
  return labels.join('.');
}

function formatRdata(type, rdata, fullBuf, rdataOffset) {
  const view = new DataView(rdata.buffer, rdata.byteOffset, rdata.byteLength);
  if (type === 1 && rdata.byteLength === 4) {
    return `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
  }
  if (type === 28 && rdata.byteLength === 16) {
    // IPv6 格式化
    const parts = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push(view.getUint16(i).toString(16));
    }
    return parts.join(':');
  }
  if (type === 5) {
    // CNAME：可能是压缩指针
    return readNameFromOffset(fullBuf, rdataOffset);
  }
  // 其他类型：返回十六进制
  return Array.from(rdata).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ---------------------------------------------------------------------------
// 上游请求
// ---------------------------------------------------------------------------
async function fetchUpstream(upstream, queryBuf, timeoutMs = UPSTREAM_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(upstream, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/dns-message',
        'Accept': 'application/dns-message',
      },
      body: queryBuf,
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`upstream ${upstream} status ${res.status}`);
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength < 12) throw new Error('upstream response too short');
    return buf;
  } finally {
    clearTimeout(timer);
  }
}

async function raceUpstreams(upstreams, queryBuf) {
  return Promise.any(upstreams.map(u => fetchUpstream(u, queryBuf)));
}

async function queryWithFallback(upstreams, queryBuf) {
  try {
    return await raceUpstreams(upstreams, queryBuf);
  } catch {
    // 全部竞速失败，串行回退
    for (const u of upstreams) {
      try {
        return await fetchUpstream(u, queryBuf);
      } catch { /* continue */ }
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// 缓存
// ---------------------------------------------------------------------------
function buildCacheKey(domain, qtype, format, ecs) {
  const ecsPart = ecs ? `${ecs.ip}/${ecs.prefix}` : 'noecs';
  return new Request(`https://cache.internal/${format}/${qtype}/${ecsPart}/${domain}`, { method: 'GET' });
}

async function getCached(cacheKey) {
  const cache = caches.default;
  return cache.match(cacheKey);
}

async function putCached(cacheKey, response, ttl) {
  const cache = caches.default;
  const cloned = new Response(response.body, {
    status: response.status,
    headers: {
      'Content-Type': response.headers.get('Content-Type') || 'application/dns-message',
      'Cache-Control': `public, max-age=${ttl}`,
    },
  });
  await cache.put(cacheKey, cloned);
}

// ---------------------------------------------------------------------------
// JSON 查询路径
// ---------------------------------------------------------------------------
async function handleJsonRequest(request, url, requestUrl) {
  const name = url.searchParams.get('name');
  if (!name) return jsonError(400, 'Missing name parameter');

  const domain = normalizeDomain(name);
  if (!domain || domain.length > 253) return jsonError(400, 'Invalid domain name');

  const typeStr = (url.searchParams.get('type') || 'A').toUpperCase();
  const qtype = TYPE_MAP[typeStr];
  if (!qtype) return jsonError(400, `Unsupported type: ${typeStr}`);

  await loadRules(requestUrl);

  // 广告拦截
  if (isInSet(domain, adSet)) {
    return jsonResponse({ Status: 3, TC: false, RD: true, RA: true, AD: false, CD: false,
      Question: [{ name: domain + '.', type: qtype }] });
  }

  const isChina = isInSet(domain, cnSet);
  const clientIp = request.headers.get('CF-Connecting-IP') || '';
  const ecs = (isChina && isPublicIp(clientIp))
    ? { ip: clientIp, prefix: clientIp.includes(':') ? 48 : 24 }
    : null;

  const cacheKey = buildCacheKey(domain, qtype, 'json', ecs);
  const cached = await getCached(cacheKey);
  if (cached) return new Response(cached.body, {
    headers: { 'Content-Type': 'application/dns-json', 'X-Cache': 'HIT' },
  });

  const info = {
    id: Math.floor(Math.random() * 0xffff),
    labels: domain.split('.'),
    name: domain,
    qtype,
    qclass: 1,
    raw: new Uint8Array(0),
    questionEnd: 0,
  };
  const queryBuf = buildQuery(info, ecs);

  const upstreams = isChina ? CN_UPSTREAMS : FOREIGN_UPSTREAMS;
  const responseBuf = await queryWithFallback(upstreams, queryBuf);

  if (!responseBuf) {
    return jsonResponse({ Status: 2, TC: false, RD: true, RA: true, AD: false, CD: false,
      Question: [{ name: domain + '.', type: qtype }] });
  }

  const json = wireformatToJson(responseBuf, domain, qtype);
  const ttl = extractMinTtl(responseBuf);
  const body = JSON.stringify(json);
  const response = new Response(body, {
    headers: { 'Content-Type': 'application/dns-json', 'Cache-Control': `public, max-age=${ttl}` },
  });
  const ctx = requestUrl; // 简化：使用外部传入的 cache key 即可
  await putCached(cacheKey, response.clone(), ttl);
  return response;
}

// ---------------------------------------------------------------------------
// wireformat 查询路径
// ---------------------------------------------------------------------------
async function handleWireformatRequest(request, url, requestUrl) {
  let queryBuf;

  if (request.method === 'GET') {
    const dns = url.searchParams.get('dns');
    if (!dns) return new Response('Missing dns parameter', { status: 400 });
    try {
      queryBuf = base64UrlDecode(dns);
    } catch {
      return new Response('Invalid dns parameter', { status: 400 });
    }
  } else if (request.method === 'POST') {
    const ct = request.headers.get('content-type') || '';
    if (!ct.includes('application/dns-message')) {
      return new Response('Unsupported Media Type', { status: 415 });
    }
    queryBuf = new Uint8Array(await request.arrayBuffer());
  } else {
    return new Response('Method Not Allowed', { status: 405 });
  }

  if (queryBuf.byteLength > MAX_DNS_MESSAGE_BYTES) {
    return new Response('DNS message too large', { status: 413 });
  }

  let info;
  try {
    info = parseDnsQuestion(queryBuf);
    info.raw = queryBuf;
  } catch (e) {
    return new Response('Bad Request', { status: 400 });
  }

  await loadRules(requestUrl);

  const domain = info.name;

  // 广告拦截
  if (isInSet(domain, adSet)) {
    return new Response(buildNxdomain(info), {
      headers: { 'Content-Type': 'application/dns-message', 'Cache-Control': 'public, max-age=300' },
    });
  }

  const isChina = isInSet(domain, cnSet);
  const clientIp = request.headers.get('CF-Connecting-IP') || '';
  const ecs = (isChina && isPublicIp(clientIp))
    ? { ip: clientIp, prefix: clientIp.includes(':') ? 48 : 24 }
    : null;

  const cacheKey = buildCacheKey(domain, info.qtype, 'wire', ecs);
  const cached = await getCached(cacheKey);
  if (cached) return new Response(cached.body, {
    headers: { 'Content-Type': 'application/dns-message', 'X-Cache': 'HIT' },
  });

  const upstreamQuery = buildQuery(info, ecs);
  const upstreams = isChina ? CN_UPSTREAMS : FOREIGN_UPSTREAMS;
  const responseBuf = await queryWithFallback(upstreams, upstreamQuery);

  if (!responseBuf) {
    return new Response(buildErrorResponse(info, 2), {
      headers: { 'Content-Type': 'application/dns-message' },
    });
  }

  const ttl = extractMinTtl(responseBuf);
  const response = new Response(responseBuf, {
    headers: { 'Content-Type': 'application/dns-message', 'Cache-Control': `public, max-age=${ttl}` },
  });
  await putCached(cacheKey, response.clone(), ttl);
  return response;
}

// ---------------------------------------------------------------------------
// 工具函数
// ---------------------------------------------------------------------------
function base64UrlDecode(str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  const binary = atob(b64 + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/dns-json' },
  });
}

function jsonError(status, message) {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------
export async function onRequest(context) {
  const { request } = context;
  const url = new URL(request.url);

  // 只处理 /dns-query（兼容根路径可选）
  if (url.pathname !== '/dns-query' && url.pathname !== '/') {
    return new Response('Not Found', { status: 404 });
  }

  // 判断格式：JSON API 优先
  const accept = request.headers.get('accept') || '';
  const isJson = accept.includes('application/dns-json') || url.searchParams.has('name');

  try {
    if (isJson) {
      return await handleJsonRequest(request, url, request.url);
    }
    return await handleWireformatRequest(request, url, request.url);
  } catch (e) {
    console.error('unhandled error in dns-query', e);
    return new Response('Internal Server Error', { status: 500 });
  }
}
