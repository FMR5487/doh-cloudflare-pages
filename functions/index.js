// RFC 8484 DoH 透传代理 — Cloudflare Pages Function
// 上游通过环境变量 UPSTREAM_DOH 配置，默认 Cloudflare 1.1.1.1

const DEFAULT_UPSTREAM = "https://cloudflare-dns.com/dns-query";

export async function onRequest(context) {
  const { request, env } = context;

  // 只接受 /dns-query 路径（文件放在 functions/dns-query.js 时已自动限定）
  if (request.method !== "GET" && request.method !== "POST") {
    return new Response("Method Not Allowed", { status: 405 });
  }

  const upstream = env.UPSTREAM_DOH || DEFAULT_UPSTREAM;

  // ---------- 构造上游请求 ----------
  let upstreamBody;
  let upstreamHeaders = {
    "Content-Type": "application/dns-message",
    "Accept": "application/dns-message",
  };

  if (request.method === "POST") {
    // RFC 8484 POST：Body 直接是 DNS wire-format 二进制
    const contentType = request.headers.get("Content-Type") || "";
    if (!contentType.includes("application/dns-message")) {
      return new Response("Unsupported Media Type", { status: 415 });
    }
    upstreamBody = await request.arrayBuffer();
  } else {
    // GET：?dns=<base64url>，解码为二进制后转为 POST 发往上游
    const url = new URL(request.url);
    const dnsParam = url.searchParams.get("dns");
    if (!dnsParam) {
      return new Response("Missing dns parameter", { status: 400 });
    }
    upstreamBody = base64UrlToArrayBuffer(dnsParam);
  }

  if (!upstreamBody || upstreamBody.byteLength === 0) {
    return new Response("Empty DNS message", { status: 400 });
  }

  // ---------- 转发到上游 ----------
  let upstreamResp;
  try {
    upstreamResp = await fetch(upstream, {
      method: "POST",
      headers: upstreamHeaders,
      body: upstreamBody,
    });
  } catch (err) {
    return new Response("Upstream fetch failed", { status: 502 });
  }

  // ---------- 原样返回上游响应 ----------
  // 保留 Content-Type 和 Cache-Control 等关键头，但不透传 Set-Cookie
  const respHeaders = new Headers();
  const ct = upstreamResp.headers.get("Content-Type");
  if (ct) respHeaders.set("Content-Type", ct);
  const cc = upstreamResp.headers.get("Cache-Control");
  if (cc) respHeaders.set("Cache-Control", cc);

  return new Response(upstreamResp.body, {
    status: upstreamResp.status,
    headers: respHeaders,
  });
}

/**
 * Base64URL → ArrayBuffer
 * RFC 8484 的 ?dns= 参数使用 Base64URL 编码（无填充或带填充都可能出现）
 */
function base64UrlToArrayBuffer(str) {
  // 还原为标准 Base64
  let base64 = str.replace(/-/g, "+").replace(/_/g, "/");
  // 补足填充
  const pad = base64.length % 4;
  if (pad === 2) base64 += "==";
  else if (pad === 3) base64 += "=";

  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}
