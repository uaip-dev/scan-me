import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "./lib/scan.js";
import { normalizeUrl, ALLOW_PRIVATE } from "./lib/validate.js";
import {
  saveScan,
  recentByDomain,
  listHistory,
  getById,
  clearHistory,
  exportJson,
  exportCsv,
} from "./lib/store.js";
import { getUaipMeta } from "./lib/uaip.js";
import { securityHeaders, rateLimit } from "./lib/security.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3000;
const CACHE_WINDOW_MS = 60 * 60 * 1000; // 1 hour per domain
// Deep render (real browser via @uaip/locator) is OFF unless explicitly enabled.
// The hosted image ships no Chromium, so attempting it only fails — this keeps
// it from ever being invoked. Local dev can set ENABLE_DEEP_RENDER=1 after
// `npx playwright install chromium`.
const ENABLE_DEEP = /^(1|true|yes)$/i.test(process.env.ENABLE_DEEP_RENDER || "");

// Cloud Run terminates TLS at the edge — trust X-Forwarded-* so req.ip is the
// real client (used by the rate limiter) and HSTS/secure detection is correct.
app.set("trust proxy", true);
app.use(securityHeaders); // hardening headers on every response
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

app.post("/api/scan", rateLimit, async (req, res) => {
  const { url, force, deep } = req.body || {};
  if (!url || typeof url !== "string") {
    return res.status(400).json({ error: "Missing 'url' in request body." });
  }

  let domain;
  try {
    domain = normalizeUrl(url).hostname.toLowerCase();
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  // Deep render only runs when explicitly enabled on this instance (default off).
  const wantDeep = ENABLE_DEEP && !!deep;
  // A deep render is expensive and different from a cached passive scan, so a deep
  // request always runs fresh (like force).
  if (!force && !wantDeep) {
    const recent = recentByDomain(domain, CACHE_WINDOW_MS);
    if (recent) {
      const ageMin = Math.round((Date.now() - new Date(recent.scannedAt).getTime()) / 60000);
      return res.json({ ...recent.result, cached: true, cachedAgeMinutes: ageMin, recordId: recent.id });
    }
  }

  try {
    const result = await runScan(url, { deep: wantDeep });
    const record = saveScan(result);
    res.json({ ...result, cached: false, recordId: record.id });
  } catch (err) {
    res.status(400).json({ error: err.message || "Scan failed." });
  }
});

// Live metadata for the companion tool @uaip/locator (from the npm registry).
app.get("/api/uaip", async (_req, res) => {
  res.json(await getUaipMeta());
});

app.get("/api/history", (_req, res) => res.json(listHistory()));

app.get("/api/history/:id", (req, res) => {
  const rec = getById(req.params.id);
  if (!rec) return res.status(404).json({ error: "Not found." });
  res.json({ ...rec.result, cached: true, recordId: rec.id });
});

app.delete("/api/history", (_req, res) => {
  clearHistory();
  res.json({ ok: true });
});

app.get("/api/export", (req, res) => {
  const fmt = (req.query.format || "json").toLowerCase();
  if (fmt === "csv") {
    res.setHeader("Content-Type", "text/csv");
    res.setHeader("Content-Disposition", 'attachment; filename="scan-history.csv"');
    return res.send(exportCsv());
  }
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Content-Disposition", 'attachment; filename="scan-history.json"');
  res.send(exportJson());
});

app.listen(PORT, () => {
  console.log(`Scan Me running at http://localhost:${PORT}`);
  if (ALLOW_PRIVATE) {
    console.warn(
      "⚠️  ALLOW_PRIVATE is on — SSRF guard disabled. localhost & private IPs can be scanned. Use only for local testing."
    );
  }
});
