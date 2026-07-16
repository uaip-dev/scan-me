# Scan Me — Website Security Scanner (Plan)

A simple, self-hosted web tool that scans a target website and reports on security
headers, exposed software versions, TLS config, and known CVEs — similar in spirit to
securityheaders.com, but with version fingerprinting and CVE correlation.

**Scope decided:** Node.js stack · Passive-only scanning (safe/legal) · Local / self-hosted.

Passive-only means we only inspect what a normal HTTP client sees: response headers, TLS
certificate, and server-advertised versions. No port scanning, no fuzzing, no intrusive
probing — so it's safe to run against any site.

---

## 1. Architecture

```
Browser (form: enter URL)
        │
        ▼
Next.js app  ──►  POST /api/scan
        │
        ▼
Scan engine (server-side)
   ├── Fetch target (headers + body)
   ├── Header analyzer      → grade A–F
   ├── TLS inspector        → cert, protocol, expiry
   ├── Tech/version fingerprint → server, framework, CMS
   └── CVE lookup           → query NVD / CIRCL by product+version
        │
        ▼
JSON result  ──►  Results page (score card + findings)
```

Single Next.js app (App Router) holds both the UI and the API routes — no separate
backend needed for a local tool. All scanning runs server-side to avoid browser CORS limits.

**Stack**

- Next.js (React UI + API routes)
- `node-fetch` / native `fetch` for requests
- Node `tls` module for certificate inspection
- Optional: `wappalyzer`-style fingerprint rules for tech detection
- No database required for v1 (stateless scans). Add SQLite later if you want scan history.

---

## 2. Features (v1)

### a. Security header analysis
Check presence and quality of the key headers, then compute a letter grade (A–F) like
securityheaders.com:

- `Strict-Transport-Security` (HSTS)
- `Content-Security-Policy`
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Referrer-Policy`
- `Permissions-Policy`
- `Cross-Origin-Opener-Policy` / `-Embedder-Policy` / `-Resource-Policy`

For each: present/missing, the value, a short explanation of the risk, and a recommended value.

### b. Exposed version / info disclosure
Flag headers that leak software versions (an attacker's first step to matching CVEs):

- `Server` (e.g. `Apache/2.4.49`)
- `X-Powered-By` (e.g. `PHP/7.4.3`, `Express`)
- `X-AspNet-Version`, `X-Generator`, cookie hints, etc.

### c. Tech fingerprinting
Detect CMS/framework/server from headers, cookies, HTML meta tags, and script paths
(WordPress, Drupal, nginx, Express, etc.) with a version where available.

### d. TLS / certificate check
Report protocol version, cert issuer, subject, valid-from/expiry, days remaining, and flag
weak/expired configs.

### e. CVE correlation
Take detected `product + version` pairs and query a public CVE API to list known
vulnerabilities, sorted by CVSS severity, each linking back to the CVE record.

**CVE data source options (all free):**

- **NVD API 2.0** — official NIST source; keyword/CPE search, no signup (rate-limited; an
  optional free API key raises limits). Best canonical source.
- **CIRCL Vulnerability-Lookup** — public JSON API aggregating NVD, GitHub Advisories,
  CSAF/CERT feeds. Convenient single endpoint. (Supersedes the older CIRCL `cve-search` API.)
- **Vulners API** — CVE + CVSS + exploit availability (needs a free key).

Recommendation: start with **NVD API 2.0** as primary, fall back to **CIRCL** for broader
correlation. Cache results locally to respect rate limits.

### f. Report UI
A results page with an overall score badge, a header checklist (pass/fail with
explanations), an info-disclosure section, a TLS card, and a CVE table (severity, ID, link).

---

## 3. Build phases

**Phase 1 — Skeleton (½ day)**
Next.js app, URL-input form, `/api/scan` route returning raw fetched headers. Validate and
normalize the input URL (force scheme, block localhost/private IPs to prevent SSRF).

**Phase 2 — Header analyzer + grade (1 day)**
Rules engine for each header, scoring model, and a clean results card. This alone already
matches securityheaders.com's core value.

**Phase 3 — Version exposure + fingerprinting (1 day)**
Parse `Server`/`X-Powered-By`/cookies/HTML, produce `product@version` list, plus TLS check.

**Phase 4 — CVE correlation (1–2 days)**
Wire up NVD (+ CIRCL fallback), map fingerprints to CPE/keyword queries, cache, render CVE
table. This is the trickiest part — version→CPE matching is imprecise, so surface confidence.

**Phase 5 — Polish**
Loading states, error handling for unreachable hosts, export to JSON/PDF, optional SQLite
scan history.

---

## 4. Important constraints & gotchas

- **SSRF protection:** even for a local tool, block requests to `localhost`, `127.0.0.1`,
  and private IP ranges so the scanner can't be pointed at internal services.
- **Rate limits:** NVD limits unauthenticated requests (~5 req / 30s). Cache CVE lookups
  and get a free API key.
- **Legal note:** passive scanning (just fetching a page) is generally fine, but keep a
  "scan sites you own or have permission for" disclaimer. This stays true as long as you
  don't add active probing.
- **Version→CVE accuracy:** banner versions can be spoofed or stripped; present CVE matches
  as "potential" with a confidence indicator, not definitive.
- **If you later go public:** add rate limiting, a queue, abuse prevention, and a stronger
  legal disclaimer — but that's out of scope for the local v1.

---

## 5. Suggested first step

Scaffold the Next.js app and implement Phase 1 + 2 (header grading) as a working MVP — it's
the highest-value slice and needs no external APIs. CVE correlation can layer on top once
the fingerprinting is solid.

---

### Sources
- [NVD Vulnerability APIs](https://nvd.nist.gov/developers/vulnerabilities)
- [CIRCL Vulnerability-Lookup](https://vulnerability.circl.lu/)
- [cve-search public API](https://www.cve-search.org/api/)
