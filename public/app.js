const form = document.getElementById("scanForm");
const results = document.getElementById("results");
const loading = document.getElementById("loading");
const errorBox = document.getElementById("error");
const scanBtn = document.getElementById("scanBtn");
const forceEl = document.getElementById("force");
const deepEl = document.getElementById("deep");
const historyList = document.getElementById("historyList");
const clearBtn = document.getElementById("clearBtn");

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = document.getElementById("url").value.trim();
  if (!url) return;

  errorBox.hidden = true;
  results.hidden = true;
  loading.hidden = false;
  scanBtn.disabled = true;

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, force: forceEl.checked, deep: false }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Scan failed.");
    render(data);
    results.hidden = false;
    loadHistory();
  } catch (err) {
    errorBox.textContent = err.message;
    errorBox.hidden = false;
  } finally {
    loading.hidden = true;
    scanBtn.disabled = false;
  }
});

clearBtn.addEventListener("click", async () => {
  if (!confirm("Clear all scan history?")) return;
  await fetch("/api/history", { method: "DELETE" });
  loadHistory();
});

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
}

async function loadHistory() {
  try {
    const res = await fetch("/api/history");
    const items = await res.json();
    if (!items.length) {
      historyList.innerHTML = `<p class="history-empty">No scans yet.</p>`;
      return;
    }
    historyList.innerHTML = items
      .map(
        (it) => `
        <div class="hist-item" data-id="${esc(it.id)}">
          <div class="hist-grade grade ${esc(it.grade)}">${esc(it.grade)}</div>
          <div class="hist-meta">
            <div class="hist-domain">${esc(it.domain)}</div>
            <div class="hist-time">${new Date(it.scannedAt).toLocaleString()} · ${it.score}/100</div>
          </div>
        </div>`
      )
      .join("");
    historyList.querySelectorAll(".hist-item").forEach((el) => {
      el.addEventListener("click", () => viewScan(el.dataset.id));
    });
  } catch {
    historyList.innerHTML = `<p class="history-empty">Could not load history.</p>`;
  }
}

async function viewScan(id) {
  loading.hidden = false;
  results.hidden = true;
  try {
    const res = await fetch("/api/history/" + id);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Not found.");
    render(data);
    results.hidden = false;
    window.scrollTo({ top: 0, behavior: "smooth" });
  } catch (err) {
    errorBox.textContent = err.message;
    errorBox.hidden = false;
  } finally {
    loading.hidden = true;
  }
}

function render(d) {
  const badge = document.getElementById("gradeBadge");
  badge.textContent = d.grade;
  badge.className = "grade " + d.grade;
  document.getElementById("targetName").textContent = d.target;
  document.getElementById("scoreText").textContent = `Header score: ${d.score}/100 · HTTP ${d.httpStatus}`;
  document.getElementById("scannedAt").textContent = "Scanned " + new Date(d.scannedAt).toLocaleString();

  const cb = document.getElementById("cachedBadge");
  if (d.cached) {
    cb.textContent =
      d.cachedAgeMinutes != null
        ? `Cached result (${d.cachedAgeMinutes} min old) — tick "Force rescan" to refresh`
        : "Stored result";
    cb.hidden = false;
  } else {
    cb.hidden = true;
  }

  // Host / Location
  renderHost(d);

  // Deep render
  renderDeep(d);

  // Headers
  document.getElementById("headersList").innerHTML = d.headers
    .map(
      (h) => `
      <div class="hrow">
        <div class="top">
          <span class="badge ${h.status}">${h.status}</span>
          <span class="hname">${esc(h.name)}</span>
        </div>
        ${h.value ? `<div class="hval">${esc(h.value)}</div>` : ""}
        <div class="hwhy">${esc(h.why)}</div>
        ${h.status !== "pass" ? `<div class="hrec">Recommended: <code>${esc(h.recommended)}</code></div>` : ""}
      </div>`
    )
    .join("");

  // Technologies
  const techEl = document.getElementById("techList");
  if (d.technologies && d.technologies.length) {
    techEl.innerHTML =
      `<div class="tech-grid">` +
      d.technologies
        .map(
          (t) => `<div class="tech-card">
            <div class="tname">${esc(t.name)}${t.version ? ` <span class="ver">${esc(t.version)}</span>` : ""}</div>
            <div class="tcat">${esc(t.category)}</div>
          </div>`
        )
        .join("") +
      `</div>`;
  } else {
    techEl.innerHTML = `<p class="muted">No technologies fingerprinted.</p>`;
  }

  // Disclosures
  const disc = document.getElementById("disclosures");
  if (d.disclosures.length) {
    disc.innerHTML =
      `<p class="cve-note">These leak stack/version info that helps attackers match exploits.</p>` +
      d.disclosures
        .map((x) => `<div class="kv"><span>${esc(x.header)}</span><span class="bad">${esc(x.value)}</span></div>`)
        .join("");
  } else {
    disc.innerHTML = `<p class="ok">No obvious version/stack disclosure detected. 👍</p>`;
  }

  // TLS
  const tls = d.tls;
  const tlsEl = document.getElementById("tlsInfo");
  if (!tls.supported) {
    tlsEl.innerHTML = `<p class="bad">${esc(tls.error || "No TLS.")}</p>`;
  } else {
    const rows = [
      ["Protocol", `${esc(tls.protocol)}${tls.weakProtocol ? ' <span class="bad">(weak)</span>' : ""}`],
      ["Certificate valid", tls.authorized ? '<span class="ok">yes</span>' : `<span class="bad">no — ${esc(tls.authorizationError || "invalid")}</span>`],
      ["Issuer", esc(tls.issuer)],
      ["Subject", esc(tls.subject)],
      ["Expires", `${esc(tls.validTo)} ${tls.daysRemaining !== null ? `(${tls.daysRemaining} days)` : ""}`.trim()],
    ];
    if (tls.expired) rows.push(["Status", '<span class="bad">EXPIRED</span>']);
    tlsEl.innerHTML = rows.map(([k, v]) => `<div class="kv"><span>${k}</span><span>${v}</span></div>`).join("");
  }

  // Components & plugins
  renderComponents(d);

  // Companion tool
  renderUaip(d);

  // CVE
  const cveEl = document.getElementById("cveInfo");
  if (!d.cve.length) {
    cveEl.innerHTML = `<p class="muted">No products with versions were detected to correlate against.</p>`;
  } else {
    cveEl.innerHTML = d.cve
      .map((g) => {
        const title = `${esc(g.product)}${g.version ? " " + esc(g.version) : ""}`;
        if (g.note && !g.version) return `<div class="cve-group"><h3>${title}</h3><p class="cve-note">${esc(g.note)}</p></div>`;
        if (g.error) return `<div class="cve-group"><h3>${title}</h3><p class="bad">${esc(g.error)}</p></div>`;
        if (!g.cves.length) return `<div class="cve-group"><h3>${title}</h3><p class="ok">No matching CVEs found.</p></div>`;
        const items = g.cves
          .map(
            (c) => `<div class="cve-item">
              <span class="sev ${c.severity}">${c.severity}${c.score != null ? " " + c.score : ""}</span>
              <div><a href="${esc(c.url)}" target="_blank" rel="noopener">${esc(c.id)}</a>
              <div class="muted">${esc(c.summary)}</div></div>
            </div>`
          )
          .join("");
        const src = g.source ? ` <span class="badge pass">${esc(g.source)}</span>` : "";
        return `<div class="cve-group"><h3>${title} <span class="badge warn">${esc(g.confidence)}</span>${src}</h3>
          <p class="cve-note">${esc(g.note)}</p>${items}</div>`;
      })
      .join("");
  }
}

function renderDeep(d) {
  const panel = document.getElementById("deepPanel");
  const el = document.getElementById("deepInfo");
  if (!panel || !el) return;
  const dp = d.deep;
  // Deep render is excluded from this hosted product — always keep this panel
  // hidden. This also suppresses cached results that still carry old deep data.
  panel.hidden = true;
  return;
  panel.hidden = false;

  if (!dp.available) {
    el.innerHTML =
      `<p class="muted">Deep render unavailable: ${esc(dp.reason || "unknown error")}</p>`;
    return;
  }

  const rows = [];
  if (dp.title) rows.push(["Rendered title", esc(dp.title)]);
  rows.push(["Interactive elements", `${dp.elementCount} (${dp.interactableCount} interactable)`]);
  rows.push(["Forms / buttons / links", `${dp.forms} / ${dp.buttons} / ${dp.links}`]);
  if (dp.hasLoginForm) rows.push(["Login form", '<span class="badge warn">password field present</span>']);

  let html = rows.map(([k, v]) => `<div class="kv"><span>${k}</span><span>${v}</span></div>`).join("");

  if (dp.pageLabels && dp.pageLabels.length) {
    html +=
      `<div class="comp-group"><h3>Page type</h3>` +
      dp.pageLabels
        .map(
          (l) =>
            `<div class="comp-row"><span class="cname">${esc(l.label)} <span class="tcat">${esc(l.category)}</span></span>` +
            `<span class="badge pass">${Math.round((l.confidence || 0) * 100)}%</span></div>`
        )
        .join("") +
      `</div>`;
  }

  if (dp.securityInputs && dp.securityInputs.length) {
    html +=
      `<div class="comp-group"><h3>Security-relevant inputs</h3>` +
      dp.securityInputs
        .map(
          (s) =>
            `<div class="comp-row"><span class="cname">${esc(s.label)}</span><span class="badge warn">${s.count}</span></div>`
        )
        .join("") +
      `</div>`;
  }

  html +=
    `<p class="cve-note">Rendered in a real browser via <strong>@uaip/locator</strong>` +
    (dp.durationMs ? ` in ${(dp.durationMs / 1000).toFixed(1)}s` : "") +
    ` — reveals the interactive surface a passive fetch can't (SPA content, JS-injected forms).</p>`;
  el.innerHTML = html;
}

function renderHost(d) {
  const el = document.getElementById("hostInfo");
  if (!el) return;
  const h = d.host;
  if (!h) {
    el.innerHTML = `<p class="muted">No host information.</p>`;
    return;
  }

  const loc = [h.city, h.region, h.country].filter(Boolean).join(", ");
  const rows = [];
  rows.push(["IP address", esc(h.ip || "—")]);
  if (h.ips && h.ips.length > 1) rows.push(["All IPs", esc(h.ips.join(", "))]);
  if (h.reverseDns) rows.push(["Reverse DNS", esc(h.reverseDns)]);
  if (loc) rows.push(["Location", `${h.countryCode ? esc(h.countryCode) + " · " : ""}${esc(loc)}`]);
  if (h.asn) rows.push(["ASN", `AS${esc(h.asn)}${h.asnOrg ? " — " + esc(h.asnOrg) : ""}`]);
  if (h.isp) rows.push(["ISP", esc(h.isp)]);
  if (h.provider) {
    rows.push([
      "Provider",
      `${esc(h.provider)}${h.behindCdn ? ' <span class="badge warn">CDN edge</span>' : ""}`,
    ]);
  }

  let html = rows.map(([k, v]) => `<div class="kv"><span>${k}</span><span>${v}</span></div>`).join("");
  if (h.behindCdn) {
    html += `<p class="cve-note">This IP is a CDN/edge node — location and ASN reflect the CDN, not the origin server.</p>`;
  }
  if (h.error) {
    html += `<p class="muted">Geo/ASN enrichment unavailable: ${esc(h.error)}</p>`;
  }
  el.innerHTML = html || `<p class="muted">No host information.</p>`;
}

// How many CVEs were found for a given displayed product name (for the badge).
function cveCountFor(d, productName) {
  const g = (d.cve || []).find((x) => x.product === productName);
  return g && g.cves ? g.cves.length : 0;
}

function compRow(d, label, version) {
  const ver = version
    ? `<span class="ver">${esc(version)}</span>`
    : `<span class="ver muted">version unknown</span>`;
  let badge = "";
  if (version) {
    const n = cveCountFor(d, label);
    badge = n
      ? `<span class="badge fail">${n} CVE${n > 1 ? "s" : ""}</span>`
      : `<span class="badge pass">checked</span>`;
  } else {
    badge = `<span class="badge warn">no version</span>`;
  }
  return `<div class="comp-row"><span class="cname">${esc(label)} ${ver}</span>${badge}</div>`;
}

function renderComponents(d) {
  const el = document.getElementById("componentsInfo");
  const c = d.components || {};
  const js = c.jsLibraries || [];
  const wp = c.wordpress;
  const parts = [];

  if (js.length) {
    parts.push(
      `<div class="comp-group"><h3>Client-side JS libraries</h3>` +
        js.map((l) => compRow(d, `${l.name} (JS library)`, l.version)).join("") +
        `</div>`
    );
  }

  if (wp) {
    const rows = [];
    rows.push(compRow(d, "WordPress core", wp.core));
    (wp.plugins || []).forEach((p) => rows.push(compRow(d, `${p.name} (WP plugin)`, p.version)));
    (wp.themes || []).forEach((t) => rows.push(compRow(d, `${t.name} (WP theme)`, t.version)));
    parts.push(
      `<div class="comp-group"><h3>WordPress ${wp.core ? esc(wp.core) : ""} — ` +
        `${(wp.plugins || []).length} plugin(s), ${(wp.themes || []).length} theme(s)</h3>` +
        rows.join("") +
        `</div>`
    );
  }

  if (!parts.length) {
    el.innerHTML = `<p class="muted">No client-side libraries or CMS plugins were enumerable from the page markup.</p>`;
    return;
  }
  el.innerHTML =
    `<p class="cve-note">Enumerated passively from page markup. Versioned items are correlated against CVEs below; ` +
    `"version unknown" items can't be reliably matched.</p>` +
    parts.join("");
}

// Companion tool metadata (@uaip/locator), fetched live from the npm registry once.
let uaipMeta = null;
async function loadUaip() {
  try {
    const r = await fetch("/api/uaip");
    uaipMeta = await r.json();
  } catch {
    uaipMeta = { available: false };
  }
}

function renderUaip(d) {
  const el = document.getElementById("uaipInfo");
  if (!el) return;
  const m = uaipMeta || {};
  const npm = m.npm || "https://www.npmjs.com/package/@uaip/locator";
  const repo = m.repo || "https://github.com/uaip-dev/uaip-locator";
  const ver = m.version ? ` <span class="ver">v${esc(m.version)}</span>` : "";
  const cmd = `npx @uaip/locator crawl ${d.target || ""} --out ./tests`;

  el.innerHTML =
    `<p class="cve-note">You've checked this site's security posture — now generate a Playwright ` +
    `end-to-end test suite for it with our companion tool <strong>@uaip/locator</strong>${ver}.</p>` +
    (m.description ? `<p class="muted">${esc(m.description)}</p>` : "") +
    `<div class="cmd-box"><code id="uaipCmd">${esc(cmd)}</code>` +
    `<button class="mini" id="uaipCopy" type="button">Copy</button></div>` +
    `<p class="muted"><a href="${esc(npm)}" target="_blank" rel="noopener">npm</a> · ` +
    `<a href="${esc(repo)}" target="_blank" rel="noopener">GitHub</a>` +
    (m.available === false ? ` · <span class="bad">registry offline — showing default command</span>` : "") +
    `</p>`;

  const btn = document.getElementById("uaipCopy");
  if (btn) {
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(cmd);
        btn.textContent = "Copied";
        setTimeout(() => (btn.textContent = "Copy"), 1500);
      } catch {
        btn.textContent = "Copy failed";
      }
    });
  }
}

loadUaip();
loadHistory();
