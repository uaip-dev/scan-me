import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import crypto from "node:crypto";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.join(__dirname, "..", "data");
const FILE = path.join(DATA_DIR, "history.json");
const MAX_RECORDS = 500;

function ensure() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(FILE)) fs.writeFileSync(FILE, "[]");
}

function readAll() {
  ensure();
  try {
    return JSON.parse(fs.readFileSync(FILE, "utf8")) || [];
  } catch {
    return [];
  }
}

function writeAll(records) {
  ensure();
  const trimmed = records.slice(0, MAX_RECORDS);
  fs.writeFileSync(FILE, JSON.stringify(trimmed, null, 2));
}

// Save a full scan result; returns the stored record (with id).
export function saveScan(result) {
  const records = readAll();
  const record = {
    id: crypto.randomUUID(),
    domain: safeDomain(result.target),
    target: result.target,
    scannedAt: result.scannedAt,
    grade: result.grade,
    score: result.score,
    result,
  };
  records.unshift(record);
  writeAll(records);
  return record;
}

// Most recent scan for a domain within `withinMs`, or null.
export function recentByDomain(domain, withinMs) {
  const now = Date.now();
  return (
    readAll().find(
      (r) => r.domain === domain && now - new Date(r.scannedAt).getTime() < withinMs
    ) || null
  );
}

// Lightweight list for the sidebar (no full result payload); latest 10 only.
const HISTORY_LIMIT = 10;
export function listHistory() {
  return readAll()
    .slice(0, HISTORY_LIMIT)
    .map(({ id, domain, target, scannedAt, grade, score }) => ({
      id,
      domain,
      target,
      scannedAt,
      grade,
      score,
    }));
}

export function getById(id) {
  return readAll().find((r) => r.id === id) || null;
}

export function clearHistory() {
  writeAll([]);
}

export function exportJson() {
  return JSON.stringify(readAll(), null, 2);
}

export function exportCsv() {
  const rows = readAll();
  const header = ["id", "domain", "target", "scannedAt", "grade", "score", "cve_count", "technologies"];
  const lines = [header.join(",")];
  for (const r of rows) {
    const cveCount = (r.result?.cve || []).reduce((n, g) => n + (g.cves?.length || 0), 0);
    const techs = (r.result?.technologies || []).map((t) => t.name + (t.version ? " " + t.version : "")).join("; ");
    lines.push(
      [r.id, r.domain, r.target, r.scannedAt, r.grade, r.score, cveCount, techs]
        .map(csvCell)
        .join(",")
    );
  }
  return lines.join("\n");
}

function csvCell(v) {
  const s = String(v ?? "");
  return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

function safeDomain(target) {
  try {
    return new URL(target).hostname.toLowerCase();
  } catch {
    return String(target);
  }
}
