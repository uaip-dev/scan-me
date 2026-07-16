// Refresh the bundled Wappalyzer-style dataset from the open webappanalyzer project.
// Usage: npm run update:wappalyzer
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(__dirname, "..", "data", "wappalyzer");
const BASE = "https://raw.githubusercontent.com/enthec/webappanalyzer/main/src";
const letters = ["_", ..."abcdefghijklmnopqrstuvwxyz".split("")];

async function getJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
  return res.text();
}

const merged = {};
for (const L of letters) {
  const txt = await getJson(`${BASE}/technologies/${encodeURIComponent(L)}.json`);
  Object.assign(merged, JSON.parse(txt));
  process.stdout.write(`${L} `);
}
const categories = await getJson(`${BASE}/categories.json`);

fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, "technologies.json"), JSON.stringify(merged));
fs.writeFileSync(path.join(OUT, "categories.json"), categories);
console.log(`\nUpdated Wappalyzer dataset: ${Object.keys(merged).length} technologies.`);
