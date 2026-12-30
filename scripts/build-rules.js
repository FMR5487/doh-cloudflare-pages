import fs from 'fs';

const CN_URL = 'https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf';
const AD_URL = 'https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_15_DnsFilter/filter.txt';

async function fetchText(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url} ${res.status}`);
  return res.text();
}

async function buildCn() {
  const text = await fetchText(CN_URL);
  const set = new Set();
  for (const line of text.split('\n')) {
    const m = line.match(/server=\/([^\/]+)\//);
    if (m) set.add(m[1].toLowerCase());
  }
  return [...set].sort();
}

async function buildAd() {
  const text = await fetchText(AD_URL);
  const set = new Set();
  for (const line of text.split('\n')) {
    const t = line.trim();
    if (!t || t.startsWith('!') || t.startsWith('#')) continue;
    if (t.startsWith('||')) {
      const m = t.match(/^\|\|([^\^]+)\^/);
      if (m) set.add(m[1].toLowerCase());
    } else if (t.startsWith('0.0.0.0 ') || t.startsWith('127.0.0.1 ')) {
      const d = t.split(/\s+/)[1];
      if (d) set.add(d.toLowerCase());
    }
  }
  return [...set].sort();
}

const cn = await buildCn();
const ad = await buildAd();
fs.mkdirSync('rules', { recursive: true });
fs.writeFileSync('rules/cn.json', JSON.stringify(cn));
fs.writeFileSync('rules/adblock.json', JSON.stringify(ad));
console.log(`CN: ${cn.length}, AD: ${ad.length}`);
