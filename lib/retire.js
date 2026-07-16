import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Precise client-side JS library vulnerability matching using the retire.js database
// (data/retire-jsrepository.json). For a detected library + version we check the curated
// version ranges (atOrAbove/below) and return the associated CVE / advisory records.
// This is far more accurate than an NVD keyword search for JS libraries.
//
// Refresh the database with: npm run update:retiredb

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DB_FILE = path.join(__dirname, "..", "data", "retire-jsrepository.json");

let repo = null;
let loadWarned = false;

function loadRepo() {
  if (repo) return repo;
  try {
    repo = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  } catch (e) {
    if (!loadWarned) {
      console.warn(`retire.js DB not loaded (${e.message}); skipping JS-library vuln matching.`);
      loadWarned = true;
    }
    repo = {};
  }
  return repo;
}

// Numeric version comparison: compares the numeric components in order. Good for the
// stable releases we detect; pre-release tags (beta/rc) are compared loosely.
function toParts(v) {
  const m = String(v).match(/\d+/g);
  return m ? m.map(Number) : [0];
}
function cmpVersion(a, b) {
  const pa = toParts(a);
  const pb = toParts(b);
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i++) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

function inRange(version, vuln) {
  if (vuln.atOrAbove !== undefined && cmpVersion(version, vuln.atOrAbove) < 0) return false;
  if (vuln.above !== undefined && cmpVersion(version, vuln.above) <= 0) return false;
  if (vuln.below !== undefined && cmpVersion(version, vuln.below) >= 0) return false;
  return true;
}

function itemsFromVuln(vuln) {
  const sev = (vuln.severity || "unknown").toUpperCase();
  const ids = vuln.identifiers || {};
  const summary = ids.summary || (vuln.cwe && vuln.cwe.join(", ")) || "Known vulnerability";
  const infoUrl = (vuln.info && vuln.info[0]) || null;
  const items = [];

  for (const cve of ids.CVE || []) {
    items.push({
      id: cve,
      severity: sev,
      score: null,
      summary,
      url: `https://nvd.nist.gov/vuln/detail/${cve}`,
      source: "retire.js",
    });
  }
  if (!items.length && ids.githubID) {
    items.push({
      id: ids.githubID,
      severity: sev,
      score: null,
      summary,
      url: `https://github.com/advisories/${ids.githubID}`,
      source: "retire.js",
    });
  }
  if (!items.length) {
    items.push({
      id: ids.bug ? `bug-${ids.bug}` : "advisory",
      severity: sev,
      score: null,
      summary,
      url: infoUrl || "https://github.com/RetireJS/retire.js",
      source: "retire.js",
    });
  }
  return items;
}

const RANK = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, UNKNOWN: 1, NONE: 0 };

// For one detected library (with retire key[s] + version), return matching vuln items.
function matchOne(retireKeys, version) {
  const db = loadRepo();
  const keys = Array.isArray(retireKeys) ? retireKeys : [retireKeys];
  const items = [];
  for (const key of keys) {
    const comp = db[key];
    if (!comp || !comp.vulnerabilities) continue;
    for (const vuln of comp.vulnerabilities) {
      if (inRange(version, vuln)) items.push(...itemsFromVuln(vuln));
    }
  }
  // De-dup by id, then sort by severity.
  const seen = new Set();
  const unique = items.filter((it) => (seen.has(it.id) ? false : (seen.add(it.id), true)));
  unique.sort((a, b) => (RANK[b.severity] || 0) - (RANK[a.severity] || 0));
  return unique;
}

// Given the enumerated JS libraries, return CVE-style groups (matching the CVE UI shape)
// for those with retire.js coverage and a version. Clean libraries are omitted.
export function scanJsLibraries(jsLibraries = []) {
  const groups = [];
  for (const lib of jsLibraries) {
    if (!lib.retire || !lib.version) continue;
    const cves = matchOne(lib.retire, lib.version);
    if (!cves.length) continue;
    groups.push({
      product: `${lib.name} (JS library)`,
      group: "js",
      version: lib.version,
      confidence: "version match",
      source: "retire.js",
      note: "Matched against the retire.js database by version range — high confidence (not just a version banner).",
      error: null,
      cves,
    });
  }
  return groups;
}
