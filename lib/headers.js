// Security header analysis and A–F grading, inspired by securityheaders.com.

const CHECKS = [
  {
    key: "strict-transport-security",
    name: "Strict-Transport-Security",
    weight: 20,
    why: "Forces browsers to use HTTPS, preventing protocol-downgrade and cookie-hijacking attacks.",
    rec: "max-age=31536000; includeSubDomains; preload",
    grade: (v) => {
      if (!v) return 0;
      const m = /max-age=(\d+)/i.exec(v);
      const age = m ? Number(m[1]) : 0;
      if (age >= 15552000) return 1; // 180 days
      if (age > 0) return 0.6;
      return 0.3;
    },
  },
  {
    key: "content-security-policy",
    name: "Content-Security-Policy",
    weight: 25,
    why: "Restricts which resources can load, the strongest defense against XSS and injection.",
    rec: "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
    grade: (v) => {
      if (!v) return 0;
      if (/unsafe-inline|unsafe-eval/i.test(v)) return 0.6;
      return 1;
    },
  },
  {
    key: "x-frame-options",
    name: "X-Frame-Options",
    weight: 12,
    why: "Prevents clickjacking by blocking the page from being framed. (CSP frame-ancestors is the modern equivalent.)",
    rec: "DENY (or SAMEORIGIN)",
    grade: (v) => (v ? 1 : 0),
  },
  {
    key: "x-content-type-options",
    name: "X-Content-Type-Options",
    weight: 10,
    why: "Stops browsers MIME-sniffing responses away from the declared content-type.",
    rec: "nosniff",
    grade: (v) => (v && /nosniff/i.test(v) ? 1 : 0),
  },
  {
    key: "referrer-policy",
    name: "Referrer-Policy",
    weight: 10,
    why: "Controls how much referrer information leaks to other sites.",
    rec: "strict-origin-when-cross-origin (or no-referrer)",
    grade: (v) => (v ? 1 : 0),
  },
  {
    key: "permissions-policy",
    name: "Permissions-Policy",
    weight: 8,
    why: "Disables powerful browser features (camera, mic, geolocation) the site doesn't need.",
    rec: "geolocation=(), camera=(), microphone=()",
    grade: (v) => (v ? 1 : 0),
  },
  {
    key: "cross-origin-opener-policy",
    name: "Cross-Origin-Opener-Policy",
    weight: 8,
    why: "Isolates the browsing context, mitigating cross-origin leak / Spectre-style attacks.",
    rec: "same-origin",
    grade: (v) => (v ? 1 : 0),
  },
  {
    key: "cross-origin-resource-policy",
    name: "Cross-Origin-Resource-Policy",
    weight: 7,
    why: "Blocks other origins from embedding your resources.",
    rec: "same-origin (or same-site)",
    grade: (v) => (v ? 1 : 0),
  },
];

export function analyzeHeaders(headers) {
  // headers: plain object with lowercase keys
  const findings = [];
  let earned = 0;
  let total = 0;

  for (const c of CHECKS) {
    const value = headers[c.key] || null;
    const score = c.grade(value);
    earned += score * c.weight;
    total += c.weight;
    findings.push({
      name: c.name,
      present: !!value,
      value,
      score,
      status: score >= 1 ? "pass" : score > 0 ? "warn" : "fail",
      why: c.why,
      recommended: c.rec,
    });
  }

  const pct = total ? earned / total : 0;
  return { findings, score: Math.round(pct * 100), grade: letterGrade(pct) };
}

function letterGrade(pct) {
  if (pct >= 0.9) return "A";
  if (pct >= 0.75) return "B";
  if (pct >= 0.55) return "C";
  if (pct >= 0.4) return "D";
  if (pct >= 0.2) return "E";
  return "F";
}
