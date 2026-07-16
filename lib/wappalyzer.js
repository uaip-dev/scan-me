import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Wappalyzer-style technology detection using the open webappanalyzer dataset
// (data/wappalyzer/). We implement the passive subset of the pattern language —
// headers, cookies, meta, html, scriptSrc, url, version extraction, implies, requires.
// The `dom`, `js`, and `scripts` (runtime) patterns are skipped: we don't execute
// JavaScript or build a full DOM, so they can't be evaluated passively.
//
// Refresh the dataset with: npm run update:wappalyzer

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIR = path.join(__dirname, "..", "data", "wappalyzer");
const TECH_FILE = path.join(DIR, "technologies.json");
const CAT_FILE = path.join(DIR, "categories.json");

let TECHS = null;
let CATS = null;
let warned = false;

const toArr = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);

// A Wappalyzer pattern is "regex\;version:\1\;confidence:50" (backslash-semicolon
// separated after JSON parsing). Split it into a compiled regex + version/confidence tags.
function parsePattern(str) {
  const parts = String(str).split("\\;");
  let version = null;
  let confidence = 100;
  for (let i = 1; i < parts.length; i++) {
    const p = parts[i];
    if (p.startsWith("version:")) version = p.slice(8);
    else if (p.startsWith("confidence:")) confidence = parseInt(p.slice(11), 10) || 0;
  }
  let re = null;
  try {
    re = new RegExp(parts[0], "i");
  } catch {
    re = null;
  }
  return { re, version, confidence };
}

// Resolve a version template ("\1", "\1?a:b", or a literal) against a regex match.
function resolveVersion(tpl, m) {
  if (!tpl) return null;
  const ref = /^\\(\d)(?:\?([^:]*):(.*))?$/.exec(tpl);
  let out = tpl;
  if (ref) {
    const g = m[parseInt(ref[1], 10)];
    if (ref[2] !== undefined) out = g ? ref[2] : ref[3];
    else out = g || "";
  }
  out = (out || "").trim();
  return out || null;
}

function compile(name, t) {
  const pats = (arr) => toArr(arr).map(parsePattern).filter((p) => p.re);
  return {
    name,
    cats: toArr(t.cats),
    headers: Object.entries(t.headers || {})
      .map(([h, p]) => ({ name: h.toLowerCase(), ...parsePattern(p) }))
      .filter((p) => p.re),
    cookies: Object.entries(t.cookies || {})
      .map(([c, p]) => ({ name: c.toLowerCase(), ...parsePattern(p || "") }))
      .filter((p) => p.re),
    meta: Object.entries(t.meta || {})
      .flatMap(([k, p]) => toArr(p).map((one) => ({ name: k.toLowerCase(), ...parsePattern(one) })))
      .filter((p) => p.re),
    html: pats(t.html),
    scriptSrc: pats(t.scriptSrc),
    url: pats(t.url),
    implies: toArr(t.implies).map((x) => String(x).split("\\;")[0]),
    requires: toArr(t.requires).map((x) => String(x).split("\\;")[0]),
    requiresCategory: toArr(t.requiresCategory).map(Number),
  };
}

function load() {
  if (TECHS) return true;
  try {
    const raw = JSON.parse(fs.readFileSync(TECH_FILE, "utf8"));
    CATS = JSON.parse(fs.readFileSync(CAT_FILE, "utf8"));
    TECHS = Object.entries(raw).map(([name, t]) => compile(name, t));
    return true;
  } catch (e) {
    if (!warned) {
      console.warn(`Wappalyzer dataset not loaded (${e.message}); skipping extended fingerprinting.`);
      warned = true;
    }
    TECHS = [];
    CATS = {};
    return false;
  }
}

function catNames(ids) {
  return ids.map((id) => (CATS[id] && CATS[id].name) || null).filter(Boolean);
}

// Extract the passive inputs Wappalyzer needs from a fetched response.
function parseCookies(setCookie, headerCookie) {
  const map = {};
  const all = [...toArr(setCookie)];
  if (headerCookie) all.push(...String(headerCookie).split(/,(?=[^;,]+=)/));
  for (const c of all) {
    const seg = String(c).split(";")[0];
    const i = seg.indexOf("=");
    if (i > 0) map[seg.slice(0, i).trim().toLowerCase()] = seg.slice(i + 1).trim();
  }
  return map;
}

function parseMeta(html) {
  const map = {};
  const re = /<meta\b[^>]*>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const tag = m[0];
    const name = (/\b(?:name|property|http-equiv)\s*=\s*["']([^"']+)["']/i.exec(tag) || [])[1];
    const content = (/\bcontent\s*=\s*["']([^"']*)["']/i.exec(tag) || [])[1];
    if (name && content != null) map[name.toLowerCase()] = content;
  }
  return map;
}

function parseScriptSrc(html) {
  const out = [];
  const re = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(html)) !== null) out.push(m[1]);
  return out;
}

// Analyze a fetched response and return detected technologies:
//   [{ name, version, confidence, categories: [names], category }]
export function analyzeWappalyzer({ url = "", headers = {}, body = "", setCookie = [] } = {}) {
  if (!load() || !TECHS.length) return [];

  const cookies = parseCookies(setCookie, headers["set-cookie"]);
  const meta = parseMeta(body);
  const scriptSrc = parseScriptSrc(body);

  const detected = new Map(); // name -> { version, confidence }

  const record = (name, version, confidence) => {
    const prev = detected.get(name);
    if (!prev) detected.set(name, { version: version || null, confidence: Math.min(confidence, 100) });
    else {
      if (!prev.version && version) prev.version = version;
      prev.confidence = Math.min(prev.confidence + confidence, 100);
    }
  };

  for (const tech of TECHS) {
    let matched = false;
    let version = null;
    let confidence = 0;

    const tryPat = (p, value) => {
      if (value == null || !p.re) return;
      const m = p.re.exec(value);
      if (m) {
        matched = true;
        confidence = Math.max(confidence, p.confidence);
        if (!version) version = resolveVersion(p.version, m);
      }
    };

    for (const p of tech.headers) tryPat(p, headers[p.name]);
    for (const p of tech.cookies) if (p.name in cookies) tryPat(p, cookies[p.name] || " ");
    for (const p of tech.meta) tryPat(p, meta[p.name]);
    for (const p of tech.url) tryPat(p, url);
    for (const p of tech.html) tryPat(p, body);
    for (const p of tech.scriptSrc) for (const src of scriptSrc) tryPat(p, src);

    if (matched) record(tech.name, version, confidence || 100);
  }

  // Filter out techs whose `requires` / `requiresCategory` aren't satisfied.
  const byName = new Map(TECHS.map((t) => [t.name, t]));
  const detectedCats = new Set();
  for (const name of detected.keys()) for (const c of byName.get(name)?.cats || []) detectedCats.add(c);
  for (const name of [...detected.keys()]) {
    const t = byName.get(name);
    if (!t) continue;
    const reqOk = t.requires.every((r) => detected.has(r));
    const reqCatOk = t.requiresCategory.every((c) => detectedCats.has(c));
    if (!reqOk || !reqCatOk) detected.delete(name);
  }

  // Resolve implies (transitively, bounded).
  for (let pass = 0; pass < 5; pass++) {
    let added = false;
    for (const name of [...detected.keys()]) {
      for (const imp of byName.get(name)?.implies || []) {
        if (!detected.has(imp)) {
          detected.set(imp, { version: null, confidence: 100 });
          added = true;
        }
      }
    }
    if (!added) break;
  }

  return [...detected.entries()].map(([name, d]) => {
    const cats = catNames(byName.get(name)?.cats || []);
    return {
      name,
      version: d.version || null,
      confidence: d.confidence,
      categories: cats,
      category: cats[0] || "Other",
    };
  });
}
