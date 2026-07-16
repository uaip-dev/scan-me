// Security middleware for the public scanner:
//   1. hardening response headers (same posture as app.uaip.dev — a security
//      tool should pass its own header check), and
//   2. a lightweight in-memory per-IP rate limiter for the scan endpoint, so
//      the tool can't be used to hammer third parties (or run up our egress).

// The scanner's own frontend is 100% same-origin (no external scripts, styles,
// fonts or images), so the CSP can be strict.
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self'",
  "object-src 'none'",
].join("; ");

export function securityHeaders(_req, res, next) {
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), browsing-topics=()");
  res.setHeader("Content-Security-Policy", CSP);
  next();
}

// Fixed-window rate limiter keyed by client IP. The service runs at
// max-instances=1, so this in-memory state is authoritative (it would need a
// shared store to be correct across multiple instances).
const WINDOW_MS = 60_000;
const MAX_HITS = 15; // scans per IP per minute
const buckets = new Map(); // ip -> number[] (hit timestamps)

export function rateLimit(req, res, next) {
  const ip = req.ip || req.socket?.remoteAddress || "unknown";
  const now = Date.now();
  const recent = (buckets.get(ip) || []).filter((t) => now - t < WINDOW_MS);
  if (recent.length >= MAX_HITS) {
    const retry = Math.ceil((WINDOW_MS - (now - recent[0])) / 1000);
    res.setHeader("Retry-After", String(retry));
    return res
      .status(429)
      .json({ error: `Rate limit exceeded — ${MAX_HITS} scans/min. Retry in ${retry}s.` });
  }
  recent.push(now);
  buckets.set(ip, recent);
  next();
}

// Periodic sweep so idle IPs don't accumulate in memory. Unref'd so it never
// keeps the process alive on its own.
const sweep = setInterval(() => {
  const now = Date.now();
  for (const [ip, arr] of buckets) {
    const live = arr.filter((t) => now - t < WINDOW_MS);
    if (live.length) buckets.set(ip, live);
    else buckets.delete(ip);
  }
}, WINDOW_MS);
if (typeof sweep.unref === "function") sweep.unref();
