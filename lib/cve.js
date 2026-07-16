// CVE correlation. Primary source: NVD API 2.0 (keyword search).
// Fallback: CIRCL Vulnerability-Lookup. Results cached in-memory to respect rate limits.

const cache = new Map(); // key: "product version" -> { at, data }
const CACHE_TTL = 1000 * 60 * 60; // 1 hour
const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";

// Optional: set NVD_API_KEY env var to raise NVD rate limits.
const NVD_KEY = process.env.NVD_API_KEY || null;

async function fetchJson(url, headers = {}, timeoutMs = 12000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers, signal: ctrl.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(t);
  }
}

function severityOf(metrics) {
  if (!metrics) return { score: null, severity: "UNKNOWN" };
  const v31 = metrics.cvssMetricV31?.[0]?.cvssData;
  const v30 = metrics.cvssMetricV30?.[0]?.cvssData;
  const v2 = metrics.cvssMetricV2?.[0];
  if (v31) return { score: v31.baseScore, severity: v31.baseSeverity };
  if (v30) return { score: v30.baseScore, severity: v30.baseSeverity };
  if (v2) return { score: v2.cvssData?.baseScore ?? null, severity: v2.baseSeverity || "UNKNOWN" };
  return { score: null, severity: "UNKNOWN" };
}

async function queryNvd(product, version) {
  const keyword = version ? `${product} ${version}` : product;
  const url = `${NVD_BASE}?keywordSearch=${encodeURIComponent(keyword)}&resultsPerPage=10`;
  const headers = NVD_KEY ? { apiKey: NVD_KEY } : {};
  const json = await fetchJson(url, headers);
  const items = json.vulnerabilities || [];
  return items.map((it) => {
    const c = it.cve;
    const sev = severityOf(c.metrics);
    const desc = (c.descriptions || []).find((d) => d.lang === "en")?.value || "";
    return {
      id: c.id,
      severity: sev.severity,
      score: sev.score,
      summary: desc.slice(0, 240),
      url: `https://nvd.nist.gov/vuln/detail/${c.id}`,
      source: "NVD",
    };
  });
}

async function queryCircl(product, version) {
  // CIRCL Vulnerability-Lookup free-text search endpoint.
  const keyword = version ? `${product} ${version}` : product;
  const url = `https://vulnerability.circl.lu/api/search/${encodeURIComponent(keyword)}`;
  const json = await fetchJson(url, { Accept: "application/json" });
  const items = Array.isArray(json) ? json : json?.data || [];
  return items.slice(0, 10).map((it) => {
    const id = it.id || it.cveMetadata?.cveId || "UNKNOWN";
    return {
      id,
      severity: "UNKNOWN",
      score: null,
      summary: (it.summary || "").slice(0, 240),
      url: `https://vulnerability.circl.lu/vuln/${id}`,
      source: "CIRCL",
    };
  });
}

const RANK = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, UNKNOWN: 1 };

export async function lookupCves(products) {
  const out = [];
  for (const p of products) {
    if (!p.version) {
      // No version = too noisy to correlate reliably; note it instead.
      out.push({ product: p.product, version: null, note: "No version exposed — CVE lookup skipped (would be low-confidence).", cves: [] });
      continue;
    }
    // `keyword` is the term we search NVD/CIRCL with; `product` is what we display.
    const searchTerm = p.keyword || p.product;
    const cacheKey = `${searchTerm} ${p.version}`.toLowerCase();
    const hit = cache.get(cacheKey);
    if (hit && Date.now() - hit.at < CACHE_TTL) {
      out.push({ ...hit.data, product: p.product, group: p.group });
      continue;
    }
    let cves = [];
    let error = null;
    try {
      cves = await queryNvd(searchTerm, p.version);
    } catch (e) {
      try {
        cves = await queryCircl(searchTerm, p.version);
      } catch (e2) {
        error = `Lookup failed (${e.message} / ${e2.message}).`;
      }
    }
    cves.sort((a, b) => (RANK[b.severity] || 0) - (RANK[a.severity] || 0) || (b.score || 0) - (a.score || 0));
    const entry = {
      product: p.product,
      group: p.group,
      version: p.version,
      confidence: "potential",
      note: "Matches are based on the version banner, which can be spoofed or patched. Treat as potential, not confirmed.",
      error,
      cves,
    };
    cache.set(cacheKey, { at: Date.now(), data: entry });
    out.push(entry);
  }
  return out;
}
