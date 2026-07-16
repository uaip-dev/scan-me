import { normalizeUrl, assertPublicHost } from "./validate.js";
import { analyzeHeaders } from "./headers.js";
import { fingerprint } from "./fingerprint.js";
import { analyzeWappalyzer } from "./wappalyzer.js";
import { extractComponents } from "./components.js";
import { fetchPage } from "./fetcher.js";
import { inspectTls } from "./tls.js";
import { lookupCves } from "./cve.js";
import { scanJsLibraries } from "./retire.js";
import { lookupHost } from "./geo.js";
import { deepRender } from "./deep.js";

export async function runScan(input, opts = {}) {
  const u = normalizeUrl(input);
  await assertPublicHost(u.hostname);

  // Host geo/ASN enrichment needs only the hostname — run it alongside the page fetch.
  const hostPromise = lookupHost(u.hostname);
  // Optional deep render (real browser, via @uaip/locator) — heavy, so opt-in only.
  const deepPromise = opts.deep ? deepRender(u.toString()) : Promise.resolve(null);
  const fetched = await fetchPage(u.toString());
  const headerReport = analyzeHeaders(fetched.headers);
  const fp = fingerprint(fetched.headers, fetched.body, fetched.setCookie);
  const components = extractComponents(fetched.body);
  const wapp = analyzeWappalyzer({
    url: fetched.finalUrl || u.toString(),
    headers: fetched.headers,
    body: fetched.body,
    setCookie: fetched.setCookie,
  });
  const technologies = mergeTechnologies(fp.technologies, wapp);

  const tlsReport = u.protocol === "https:"
    ? await inspectTls(u.hostname, u.port ? Number(u.port) : 443)
    : { supported: false, error: "Target is HTTP (no TLS)." };

  // Precise JS-library CVEs from the retire.js database (version-range matched).
  const retireGroups = scanJsLibraries(components.jsLibraries);
  // NVD keyword correlation for everything else (server stack, WP, non-retire JS libs).
  // Drop any product a retire.js group already covers, so a library isn't reported twice.
  const retireLibs = new Set(retireGroups.map((g) => normLib(g.product)));
  const products = dedupeProducts([...fp.products, ...components.products]).filter(
    (p) => !retireLibs.has(normLib(p.product))
  );
  const cveReport = await lookupCves(products);
  // retire.js matches first — they're higher-confidence than keyword matches.
  const cve = [...retireGroups, ...cveReport];
  const host = await hostPromise;
  const deep = await deepPromise;

  return {
    target: fetched.finalUrl || u.toString(),
    scannedAt: new Date().toISOString(),
    httpStatus: fetched.status,
    grade: headerReport.grade,
    score: headerReport.score,
    host,
    headers: headerReport.findings,
    disclosures: fp.disclosures,
    technologies,
    components: {
      jsLibraries: components.jsLibraries,
      wordpress: components.wordpress,
    },
    tls: tlsReport,
    cve,
    deep,
  };
}

// Merge our hand-written fingerprint detections with Wappalyzer's, deduped by name
// (case-insensitive), preferring an entry that carries a version.
function mergeTechnologies(base, wapp) {
  const map = new Map();
  const put = (t) => {
    const key = t.name.toLowerCase();
    const prev = map.get(key);
    if (!prev) map.set(key, { name: t.name, version: t.version || null, category: t.category || "Other" });
    else if (!prev.version && t.version) prev.version = t.version;
  };
  for (const t of base) put(t);
  for (const t of wapp) put(t);
  return [...map.values()];
}

// Normalize a product label to a bare library identity, e.g. "jQuery (JS library)" and
// "jquery" both become "jquery", so retire.js and NVD don't double-report a library.
function normLib(name) {
  return String(name)
    .toLowerCase()
    .replace(/\(js library\)|\(wp plugin\)|\(wp theme\)/g, "")
    .replace(/[^a-z0-9]/g, "");
}

function dedupeProducts(products) {
  const seen = new Map();
  for (const p of products) {
    const key = `${(p.keyword || p.product).toLowerCase()}@${p.version || ""}`;
    if (!seen.has(key)) seen.set(key, p);
  }
  return [...seen.values()];
}
