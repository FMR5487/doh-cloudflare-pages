// 国内/国外上游分组
const CN_UPSTREAMS = [
  'https://dns.alidns.com/dns-query',
  'https://doh.pub/dns-query',
];
const FOREIGN_UPSTREAMS = [
  'https://cloudflare-dns.com/dns-query',
  'https://dns.google/dns-query',
];

let cnSet = null;
let adSet = null;
let rulesLoaded = false;

async function loadRules(request) {
  if (rulesLoaded) return;
  try {
    const [cnRes, adRes] = await Promise.all([
      fetch(new URL('/rules/cn.json', request.url)),
      fetch(new URL('/rules/adblock.json', request.url)),
    ]);
    if (cnRes.ok) cnSet = new Set(await cnRes.json());
    if (adRes.ok) adSet = new Set(await adRes.json());
    rulesLoaded = true;
  } catch (e) { /* 失败时降级为全部走国外上游 */ }
}

function normalizeDomain(name) {
  return name.toLowerCase().replace(/\.$/, '');
}

// 逐级后缀匹配：a.b.example.com → 检查 a.b.example.com / b.example.com / example.com / com
function isInSet(domain, set) {
  if (!set) return false;
  const parts = domain.split('.');
  for (let i = 0; i < parts.length; i++) {
    if (set.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

function parseQuery(buf) {
  if (buf.length < 12) throw new Error('too short');
  const id = buf.readUInt16BE(0);
  const qdcount = buf.readUInt16BE(4);
  if (qdcount < 1) throw new Error('no question');
  let offset = 12;
  const labels = [];
  while (offset < buf.length) {
    const len = buf[offset];
    if (len === 0) { offset++; break; }
    if ((len & 0xc0) === 0xc0) { offset += 2; break; }
    labels.push(buf.slice(offset + 1, offset + 1 + len).toString('ascii'));
    offset += 1 + len;
  }
  if (offset + 4 > buf.length) throw new Error('truncated question');
  const qtype = buf.readUInt16BE(offset);
  const qclass = buf.readUInt16BE(offset + 2);
  return {
    id,
    labels,
    name: normalizeDomain(labels.join('.')),
    qtype,
    qclass,
    questionEnd: offset + 4,
    raw: buf,
  };
}

function buildQuery(info, ecs) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(info.id, 0);
  header.writeUInt16BE(0x0100, 2); // RD=1
  header.writeUInt16BE(1, 4);      // QDCOUNT
  header.writeUInt16BE(ecs ? 1 : 0, 10); // ARCOUNT

  const parts = [];
  for (const label of info.labels) {
    parts.push(Buffer.from([label.length]));
    parts.push(Buffer.from(label, 'ascii'));
  }
  parts.push(Buffer.from([0]));
  const qt = Buffer.alloc(4);
  qt.writeUInt16BE(info.qtype, 0);
  qt.writeUInt16BE(info.qclass, 2);
  parts.push(qt);
  const question = Buffer.concat(parts);

  if (!ecs) return Buffer.concat([header, question]);

  const ecsOpt = buildEcsOption(ecs.ip, ecs.prefix);
  const opt = Buffer.alloc(1 + 2 + 2 + 4 + 2 + ecsOpt.length);
  let o = 0;
  opt[o++] = 0;
  opt.writeUInt16BE(41, o); o += 2;        // TYPE=OPT
  opt.writeUInt16BE(4096, o); o += 2;      // UDP payload size
  opt.writeUInt32BE(0, o); o += 4;         // extended RCODE/version/flags
  opt.writeUInt16BE(ecsOpt.length, o); o += 2;
  ecsOpt.copy(opt, o);
  return Buffer.concat([header, question, opt]);
}

function buildEcsOption(ip, prefix) {
  let family, addrBuf, sourcePrefix;
  if (ip.includes(':')) {
    family = 2;
    sourcePrefix = prefix || 48;
    addrBuf = ipv6ToBytes(ip).slice(0, Math.ceil(sourcePrefix / 8));
  } else {
    family = 1;
    sourcePrefix = prefix || 24;
    const parts = ip.split('.').map(Number);
    addrBuf = Buffer.from(parts.slice(0, Math.ceil(sourcePrefix / 8)));
  }
  const optLen = 4 + addrBuf.length;
  const buf = Buffer.alloc(4 + optLen);
  buf.writeUInt16BE(8, 0);          // ECS option code
  buf.writeUInt16BE(optLen, 2);
  buf.writeUInt16BE(family, 4);
  buf[6] = sourcePrefix;
  buf[7] = 0;                       // scope prefix-length
  addrBuf.copy(buf, 8);
  return buf;
}

function ipv6ToBytes(ip) {
  if (ip.includes('.')) {
    const idx = ip.lastIndexOf(':');
    const v4 = ip.slice(idx + 1);
    const v4Buf = Buffer.from(v4.split('.').map(Number));
    const prefix = ip.slice(0, idx + 1);
    if (prefix === '::ffff:' || prefix === '::') {
      const buf = Buffer.alloc(16);
      buf.writeUInt16BE(0xffff, 10);
      v4Buf.copy(buf, 12);
      return buf;
    }
  }
  const parts = ip.split('::');
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts[1] ? parts[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  const groups = [...head, ...Array(missing).fill('0'), ...tail];
  const buf = Buffer.alloc(16);
  groups.forEach((g, i) => buf.writeUInt16BE(parseInt(g, 16) || 0, i * 2));
  return buf;
}

function buildNxdomain(info) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(info.id, 0);
  header.writeUInt16BE(0x8183, 2); // QR=1 RD=1 RA=1 RCODE=3
  header.writeUInt16BE(1, 4);      // QDCOUNT
  const question = info.raw.slice(12, info.questionEnd);
  return Buffer.concat([header, question]);
}

function buildErrorResponse(info, rcode) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(info.id, 0);
  header.writeUInt16BE(0x8180 | (rcode & 0x0f), 2);
  header.writeUInt16BE(1, 4);
  const question = info.raw.slice(12, info.questionEnd);
  return Buffer.concat([header, question]);
}

async function fetchUpstream(upstream, queryBuf) {
  const res = await fetch(upstream, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/dns-message',
      'Accept': 'application/dns-message',
    },
    body: queryBuf,
  });
  if (!res.ok) throw new Error(`upstream ${upstream} ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length < 12) throw new Error('bad response');
  return buf;
}

async function raceUpstreams(upstreams, queryBuf) {
  return Promise.any(upstreams.map(u => fetchUpstream(u, queryBuf)));
}

export async function onRequest(context) {
  const { request } = context;
  const url = new URL(request.url);
  if (url.pathname !== '/dns-query') {
    return new Response('Not Found', { status: 404 });
  }

  try { await loadRules(request); } catch (e) {}

  let queryBuf;
  if (request.method === 'GET') {
    const dns = url.searchParams.get('dns');
    if (!dns) return new Response('Bad Request', { status: 400 });
    const b64 = dns.replace(/-/g, '+').replace(/_/g, '/');
    queryBuf = Buffer.from(b64, 'base64');
  } else if (request.method === 'POST') {
    queryBuf = Buffer.from(await request.arrayBuffer());
  } else {
    return new Response('Method Not Allowed', { status: 405 });
  }

  let info;
  try { info = parseQuery(queryBuf); }
  catch (e) { return new Response('Bad Request', { status: 400 }); }

  // 1. 广告拦截
  if (isInSet(info.name, adSet)) {
    return new Response(buildNxdomain(info), {
      headers: { 'Content-Type': 'application/dns-message' },
    });
  }

  // 2. 国内/国外判定 + ECS 策略
  const isChina = isInSet(info.name, cnSet);
  const clientIp = request.headers.get('CF-Connecting-IP') || '';
  const ecs = isChina && clientIp
    ? { ip: clientIp, prefix: clientIp.includes(':') ? 48 : 24 }
    : null; // 国外域名：不注入 ECS（等价于剥离客户端自带的 ECS）

  const upstreamQuery = buildQuery(info, ecs);
  const upstreams = isChina ? CN_UPSTREAMS : FOREIGN_UPSTREAMS;

  let responseBuf = null;
  try {
    responseBuf = await raceUpstreams(upstreams, upstreamQuery);
  } catch (e) {
    for (const u of upstreams) {
      try { responseBuf = await fetchUpstream(u, upstreamQuery); break; } catch (e2) {}
    }
  }

  if (!responseBuf) {
    return new Response(buildErrorResponse(info, 2), {
      headers: { 'Content-Type': 'application/dns-message' },
    });
  }

  return new Response(responseBuf, {
    headers: {
      'Content-Type': 'application/dns-message',
      'Cache-Control': 'max-age=60',
    },
  });
}
