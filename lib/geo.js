import dns from "node:dns/promises";

// Host enrichment: resolve the target to IP(s), reverse-DNS, and look up
// geolocation + ASN / hosting provider. Best-effort — never throws; on failure
// it returns whatever it has with an `error` note, so a scan is never blocked.

const cache = new Map(); // ip -> { at, data }
const TTL = 24 * 60 * 60 * 1000; // 24h — geo/ASN rarely changes

// isp/org substrings -> friendly provider label. `cdn: true` means the IP is an
// edge/CDN, so the geolocation reflects the CDN pop, not the origin server.
const PROVIDERS = [
  { re: /cloudflare/i, name: "Cloudflare", cdn: true },
  { re: /akamai/i, name: "Akamai", cdn: true },
  { re: /fastly/i, name: "Fastly", cdn: true },
  { re: /cloudfront|amazon|aws/i, name: "Amazon AWS", cdn: false },
  { re: /google|gcp/i, name: "Google Cloud", cdn: false },
  { re: /microsoft|azure/i, name: "Microsoft Azure", cdn: false },
  { re: /vercel/i, name: "Vercel", cdn: true },
  { re: /netlify/i, name: "Netlify", cdn: true },
  { re: /digitalocean/i, name: "DigitalOcean", cdn: false },
  { re: /linode/i, name: "Linode", cdn: false },
  { re: /hetzner/i, name: "Hetzner", cdn: false },
  { re: /ovh/i, name: "OVH", cdn: false },
];

function providerFor(...fields) {
  const hay = fields.filter(Boolean).join(" ");
  for (const p of PROVIDERS) if (p.re.test(hay)) return p;
  return null;
}

async function geoForIp(ip) {
  const hit = cache.get(ip);
  if (hit && Date.now() - hit.at < TTL) return hit.data;

  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: ctrl.signal });
    if (!res.ok) throw new Error(`geo HTTP ${res.status}`);
    const j = await res.json();
    if (j.success === false) throw new Error(j.message || "geo lookup failed");
    const conn = j.connection || {};
    const prov = providerFor(conn.isp, conn.org, conn.domain);
    const data = {
      country: j.country || null,
      countryCode: j.country_code || null,
      city: j.city || null,
      region: j.region || null,
      asn: conn.asn || null,
      asnOrg: conn.org || null,
      isp: conn.isp || null,
      provider: prov ? prov.name : conn.isp || conn.org || null,
      behindCdn: prov ? prov.cdn : false,
      source: "ipwho.is",
      error: null,
    };
    cache.set(ip, { at: Date.now(), data });
    return data;
  } finally {
    clearTimeout(t);
  }
}

export async function lookupHost(hostname) {
  const base = {
    hostname,
    ip: null,
    ips: [],
    reverseDns: null,
    country: null,
    countryCode: null,
    city: null,
    region: null,
    asn: null,
    asnOrg: null,
    isp: null,
    provider: null,
    behindCdn: false,
    source: null,
    error: null,
  };

  let addrs = [];
  try {
    addrs = await dns.lookup(hostname, { all: true });
  } catch (e) {
    return { ...base, error: "Could not resolve host." };
  }
  base.ips = addrs.map((a) => a.address);
  // Prefer the first IPv4; fall back to whatever resolved.
  const primary = addrs.find((a) => a.family === 4)?.address || base.ips[0] || null;
  base.ip = primary;
  if (!primary) return { ...base, error: "No IP addresses resolved." };

  // Reverse DNS (best-effort).
  try {
    const names = await dns.reverse(primary);
    base.reverseDns = names[0] || null;
  } catch {
    /* no PTR record — fine */
  }

  try {
    const geo = await geoForIp(primary);
    return { ...base, ...geo };
  } catch (e) {
    return { ...base, error: e.message || "Geo/ASN lookup failed." };
  }
}
